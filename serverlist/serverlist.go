// Package serverlist defines the canonical format for prepared STUN server
// lists used by the resolver. Format is newline-delimited JSON (NDJSON).
package serverlist

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
)

// Tier constants define quality classes for STUN servers.
const (
	Preferred  = 1 // Not in the high-censorship list.
	Restricted = 2 // In the high-censorship list.
)

var highCensorshipCountries = map[string]bool{
	"BY": true,
	"CN": true,
	"CU": true,
	"IR": true,
	"KP": true,
	"RU": true,
	"SY": true,
	"TM": true,
}

// TierForCountry returns the tier for a server hosted in the given country.
func TierForCountry(country string) int {
	if highCensorshipCountries[country] {
		return Restricted
	}
	return Preferred
}

// Server represents a single STUN server entry in the prepared list.
type Server struct {
	Addr    string `json:"addr"`    // host:port
	ASN     uint32 `json:"asn"`     // autonomous system number
	Country string `json:"country"` // ISO 3166-1 alpha-2
	Tier    int    `json:"tier"`    // 1-2
}

var embeddedServers = []Server{
	{Addr: "stun.l.google.com:19302", ASN: 15169, Country: "US", Tier: Preferred},
	{Addr: "stun1.l.google.com:19302", ASN: 15169, Country: "US", Tier: Preferred},
	{Addr: "stun2.l.google.com:19302", ASN: 15169, Country: "US", Tier: Preferred},
	{Addr: "stun3.l.google.com:19302", ASN: 15169, Country: "US", Tier: Preferred},
	{Addr: "stun4.l.google.com:19302", ASN: 15169, Country: "US", Tier: Preferred},
	{Addr: "stun.cloudflare.com:3478", ASN: 13335, Country: "US", Tier: Preferred},
	{Addr: "stun.freeswitch.org:3478", ASN: 14061, Country: "US", Tier: Preferred},
	{Addr: "global.stun.twilio.com:3478", ASN: 16509, Country: "US", Tier: Preferred},
	{Addr: "stun.fbsbx.com:3478", ASN: 32934, Country: "US", Tier: Preferred},
	{Addr: "stun.voip.blackberry.com:3478", ASN: 8075, Country: "US", Tier: Preferred},
	{Addr: "stun.bethesda.net:3478", ASN: 16509, Country: "US", Tier: Preferred},
}

// Embedded returns a copy of the built-in STUN server list.
func Embedded() []Server {
	cloned := make([]Server, len(embeddedServers))
	copy(cloned, embeddedServers)
	return cloned
}

// MergeUnique appends extras to base while deduplicating by address.
func MergeUnique(base, extras []Server) []Server {
	merged := make([]Server, 0, len(base)+len(extras))
	seen := make(map[string]struct{}, len(base)+len(extras))

	for _, s := range base {
		if _, ok := seen[s.Addr]; ok {
			continue
		}
		seen[s.Addr] = struct{}{}
		merged = append(merged, s)
	}
	for _, s := range extras {
		if _, ok := seen[s.Addr]; ok {
			continue
		}
		seen[s.Addr] = struct{}{}
		merged = append(merged, s)
	}

	return merged
}

// Load reads a prepared server list from the given file path.
func Load(path string) ([]Server, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("serverlist: opening file: %w", err)
	}
	defer f.Close()

	return Read(f)
}

// Read parses servers from an NDJSON reader.
func Read(r io.Reader) ([]Server, error) {
	var servers []Server
	scanner := bufio.NewScanner(r)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var s Server
		if err := json.Unmarshal(line, &s); err != nil {
			return nil, fmt.Errorf("serverlist: line %d: %w", lineNum, err)
		}
		if s.Addr == "" {
			return nil, fmt.Errorf("serverlist: line %d: missing addr", lineNum)
		}
		servers = append(servers, s)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("serverlist: reading: %w", err)
	}

	return servers, nil
}

// Write serializes servers to NDJSON format on the given writer.
// Servers are sorted by tier ascending, then ASN ascending before writing.
func Write(w io.Writer, servers []Server) error {
	sorted := make([]Server, len(servers))
	copy(sorted, servers)
	Sort(sorted)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, s := range sorted {
		if err := enc.Encode(s); err != nil {
			return fmt.Errorf("serverlist: writing: %w", err)
		}
	}
	return nil
}

// Sort sorts servers by tier ascending, then ASN ascending.
func Sort(servers []Server) {
	sort.Slice(servers, func(i, j int) bool {
		if servers[i].Tier != servers[j].Tier {
			return servers[i].Tier < servers[j].Tier
		}
		return servers[i].ASN < servers[j].ASN
	})
}
