// Package quorum accumulates STUN responses and computes consensus on the
// host's public IP address. It tracks results by distinct ASN, not raw
// response count, and detects ambiguity and regional bias.
package quorum

import (
	"net/netip"
)

// Confidence indicates the quality of the resolution result.
type Confidence int

const (
	High   Confidence = iota // Strong agreement across diverse ASNs
	Medium                   // Acceptable agreement but below ideal thresholds
	Low                      // Weak or ambiguous result
)

// String returns a human-readable label for the confidence level.
func (c Confidence) String() string {
	switch c {
	case High:
		return "high"
	case Medium:
		return "medium"
	case Low:
		return "low"
	default:
		return "unknown"
	}
}

// Result is the outcome of quorum evaluation.
type Result struct {
	IP             netip.Addr // The resolved public IP
	Confidence     Confidence // Quality of the result
	ConfirmingASNs int        // Number of distinct ASNs agreeing on IP
	TotalASNs      int        // Total distinct ASNs that responded
	Ambiguous      bool       // True when top two IPs are within 20% vote share
	RegionalBias   bool       // True when disagreeing ASNs cluster in a single country
}

// ipEntry tracks per-IP voting state.
type ipEntry struct {
	asns      map[uint32]bool   // distinct ASNs confirming this IP
	countries map[string]uint32 // ASN count by country for bias detection
}

// Response represents a single STUN response to feed into the tally.
type Response struct {
	IP      netip.Addr
	ASN     uint32
	Country string // ISO 3166-1 alpha-2 of the STUN server
}

// Tally accumulates STUN responses and computes consensus.
// It is not safe for concurrent use; the caller must synchronize.
type Tally struct {
	entries   map[netip.Addr]*ipEntry // keyed by IP directly (netip.Addr is comparable)
	seenASNs  map[uint32]bool         // all ASNs that responded (for any IP)
	seenAddrs map[string]bool         // server addrs already counted (dedup)
}

// NewTally creates an empty Tally.
func NewTally() *Tally {
	return &Tally{
		entries:   make(map[netip.Addr]*ipEntry),
		seenASNs:  make(map[uint32]bool),
		seenAddrs: make(map[string]bool),
	}
}

// Add records a STUN response. The serverAddr is used for deduplication:
// a server's response is only counted once even if queried multiple times.
// Returns false if the response was a duplicate and was not counted.
func (t *Tally) Add(serverAddr string, resp Response) bool {
	if t.seenAddrs[serverAddr] {
		return false
	}
	t.seenAddrs[serverAddr] = true

	// Reject invalid IPs
	if !isPublicIP(resp.IP) {
		return false
	}

	e, ok := t.entries[resp.IP]
	if !ok {
		e = &ipEntry{
			asns:      make(map[uint32]bool),
			countries: make(map[string]uint32),
		}
		t.entries[resp.IP] = e
	}

	e.asns[resp.ASN] = true
	if resp.Country != "" {
		e.countries[resp.Country]++
	}

	t.seenASNs[resp.ASN] = true
	return true
}

// Evaluate checks whether a quorum has been reached. It accepts
// minASNs (minimum distinct confirming ASNs) and minRatio (minimum
// fraction of responding ASNs that must agree). It returns the result
// and whether the exit condition has been met.
func (t *Tally) Evaluate(minASNs int, minRatio float64) (Result, bool) {
	totalASNs := len(t.seenASNs)
	if totalASNs == 0 {
		return Result{Confidence: Low}, false
	}

	// Find the top two candidates
	type candidate struct {
		addr     netip.Addr
		asnCount int
	}
	var best, second candidate

	for addr, e := range t.entries {
		count := len(e.asns)
		if count > best.asnCount {
			second = best
			best = candidate{addr: addr, asnCount: count}
		} else if count > second.asnCount {
			second = candidate{addr: addr, asnCount: count}
		}
	}

	if best.asnCount == 0 {
		return Result{Confidence: Low}, false
	}

	ratio := float64(best.asnCount) / float64(totalASNs)

	// Check ambiguity: top two within 20% of each other
	ambiguous := false
	if second.asnCount > 0 {
		secondRatio := float64(second.asnCount) / float64(totalASNs)
		if ratio-secondRatio < 0.20 {
			ambiguous = true
		}
	}

	// Check regional bias: do disagreeing ASNs cluster in a single country?
	regionalBias := t.checkRegionalBias(best.addr)

	// Determine confidence
	confidence := Low
	if ratio >= minRatio && best.asnCount >= minASNs && !ambiguous {
		confidence = High
	} else if ratio >= 0.5 && best.asnCount >= 3 {
		confidence = Medium
	}

	result := Result{
		IP:             best.addr,
		Confidence:     confidence,
		ConfirmingASNs: best.asnCount,
		TotalASNs:      totalASNs,
		Ambiguous:      ambiguous,
		RegionalBias:   regionalBias,
	}

	met := best.asnCount >= minASNs && ratio >= minRatio
	return result, met
}

// TotalResponses returns the total number of unique server responses recorded.
func (t *Tally) TotalResponses() int {
	return len(t.seenAddrs)
}

// checkRegionalBias returns true when ASNs disagreeing with the leading
// candidate cluster predominantly in a single country.
func (t *Tally) checkRegionalBias(leadingIP netip.Addr) bool {
	countryCounts := make(map[string]int)
	totalDisagreeing := 0

	for addr, e := range t.entries {
		if addr == leadingIP {
			continue
		}
		for country, count := range e.countries {
			countryCounts[country] += int(count)
			totalDisagreeing += int(count)
		}
	}

	if totalDisagreeing < 2 {
		return false
	}

	// Check if any single country accounts for >70% of disagreeing responses
	for _, count := range countryCounts {
		if float64(count)/float64(totalDisagreeing) > 0.70 {
			return true
		}
	}

	return false
}

// isPublicIP returns true if the IP is a globally routable unicast address.
// It rejects private, loopback, link-local, multicast, and reserved ranges.
func isPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}

	// Reject documentation/example ranges and other special-use blocks
	if addr.Is4() {
		raw := addr.As4()
		// 192.0.2.0/24 (TEST-NET-1)
		if raw[0] == 192 && raw[1] == 0 && raw[2] == 2 {
			return false
		}
		// 198.51.100.0/24 (TEST-NET-2)
		if raw[0] == 198 && raw[1] == 51 && raw[2] == 100 {
			return false
		}
		// 203.0.113.0/24 (TEST-NET-3)
		if raw[0] == 203 && raw[1] == 0 && raw[2] == 113 {
			return false
		}
		// 100.64.0.0/10 (CGNAT)
		if raw[0] == 100 && raw[1] >= 64 && raw[1] <= 127 {
			return false
		}
		// 0.0.0.0/8
		if raw[0] == 0 {
			return false
		}
		// 240.0.0.0/4 (reserved)
		if raw[0] >= 240 {
			return false
		}
	}

	return true
}
