// Package dns resolves the host's public IP using DNS-based reflection
// mechanisms. It supports four hardcoded sources:
//
//   - Google: TXT query for o-o.myaddr.l.google.com @ 216.239.32.0
//   - OpenDNS: A query for myip.opendns.com @ 208.67.222.222
//   - Cloudflare CHAOS: TXT query for whoami.cloudflare class CH @ 1.1.1.1
//   - Cloudflare standard: TXT query for whoami.cloudflare.com @ ns1.cloudflare.com
//
// All queries use UDP port 53 with TCP fallback on truncation.
package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	mdns "codeberg.org/miekg/dns"
)

// TimeoutError indicates the DNS query exceeded its timeout.
type TimeoutError struct {
	Err error
}

func (e *TimeoutError) Error() string {
	if e == nil || e.Err == nil {
		return "dns: request timed out"
	}
	return fmt.Sprintf("dns: request timed out: %v", e.Err)
}

func (e *TimeoutError) Unwrap() error { return e.Err }

// NetworkError indicates the query could not be exchanged over the network.
type NetworkError struct {
	Err error
}

func (e *NetworkError) Error() string {
	if e == nil || e.Err == nil {
		return "dns: network error"
	}
	return fmt.Sprintf("dns: network error: %v", e.Err)
}

func (e *NetworkError) Unwrap() error { return e.Err }

// MalformedResponseError indicates the server returned an unusable response.
type MalformedResponseError struct {
	Err error
}

func (e *MalformedResponseError) Error() string {
	if e == nil || e.Err == nil {
		return "dns: malformed response"
	}
	return fmt.Sprintf("dns: malformed response: %v", e.Err)
}

func (e *MalformedResponseError) Unwrap() error { return e.Err }

var errNoIP = errors.New("no IP in response")

// Synthetic ASN values for DNS sources. These are in the 4200000000+ range
// which is well above the IANA 32-bit ASN maximum of 4199999999, ensuring
// no collision with real ASNs.
const (
	ASNGoogle             uint32 = 4200000001
	ASNOpenDNS            uint32 = 4200000002
	ASNCloudflareCHAOS    uint32 = 4200000003
	ASNCloudflareStandard uint32 = 4200000004
	ASNAkamai             uint32 = 4200000005
)

// Source describes a DNS-based IP reflection endpoint.
type Source struct {
	Name        string // Human-readable identifier.
	ServerAddr  string // DNS server address, without a port.
	RecordName  string // DNS query name.
	RecordType  uint16 // DNS record type (A, AAAA, TXT).
	RecordClass uint16 // DNS class (IN=1 or CH=3).
	ASN         uint32 // Synthetic ASN for quorum integration.
}

var defaultSources = []Source{
	{
		Name:        "google",
		ServerAddr:  "ns1.google.com",
		RecordName:  "o-o.myaddr.l.google.com.",
		RecordType:  mdns.TypeTXT,
		RecordClass: mdns.ClassINET,
		ASN:         ASNGoogle,
	},
	{
		Name:        "opendns",
		ServerAddr:  "resolver1.opendns.com",
		RecordName:  "myip.opendns.com.",
		RecordType:  mdns.TypeA,
		RecordClass: mdns.ClassINET,
		ASN:         ASNOpenDNS,
	},
	{
		Name:        "cloudflare-chaos",
		ServerAddr:  "1.1.1.1",
		RecordName:  "whoami.cloudflare.",
		RecordType:  mdns.TypeTXT,
		RecordClass: mdns.ClassCHAOS,
		ASN:         ASNCloudflareCHAOS,
	},
	{
		Name:        "cloudflare-standard",
		ServerAddr:  "ns1.cloudflare.com",
		RecordName:  "whoami.cloudflare.com.",
		RecordType:  mdns.TypeTXT,
		RecordClass: mdns.ClassINET,
		ASN:         ASNCloudflareStandard,
	},
	{
		Name:        "akamai",
		ServerAddr:  "ns1-1.akamaitech.net.",
		RecordName:  "whoami.akamai.net.",
		RecordType:  mdns.TypeA,
		RecordClass: mdns.ClassINET,
		ASN:         ASNAkamai,
	},
}

// Sources returns a copy of the hardcoded DNS reflection sources.
func Sources() []Source {
	cloned := make([]Source, len(defaultSources))
	copy(cloned, defaultSources)
	return cloned
}

// Query sends a DNS query over UDP port 53 and returns the reflected public
// IP from the response. It uses the IN class by default.
func Query(serverAddr, recordName string, recordType uint16, timeout time.Duration) (netip.Addr, error) {
	return query(serverAddr, recordName, recordType, mdns.ClassINET, timeout)
}

// QuerySource queries one of the hardcoded DNS reflection sources.
func QuerySource(src Source, timeout time.Duration) (netip.Addr, error) {
	return query(src.ServerAddr, src.RecordName, src.RecordType, src.RecordClass, timeout)
}

// query performs a DNS query against the given server on port 53 and
// extracts an IP address from the response. It tries UDP first and
// falls back to TCP if the response is truncated.
func query(serverAddr, recordName string, recordType, recordClass uint16, timeout time.Duration) (netip.Addr, error) {
	msg, err := newQuery(recordName, recordType, recordClass)
	if err != nil {
		return netip.Addr{}, &NetworkError{Err: err}
	}

	addr := ensureDNSPort(serverAddr)

	resp, err := exchange(msg, addr, "udp", timeout)
	if err != nil {
		return netip.Addr{}, err
	}
	if resp.Truncated {
		resp, err = exchange(msg, addr, "tcp", timeout)
		if err != nil {
			return netip.Addr{}, err
		}
	}

	if resp.ID != msg.ID {
		return netip.Addr{}, &MalformedResponseError{Err: errors.New("transaction ID mismatch")}
	}
	if resp.Rcode != mdns.RcodeSuccess {
		return netip.Addr{}, &MalformedResponseError{Err: fmt.Errorf("rcode %s", mdns.RcodeToString[resp.Rcode])}
	}

	ip, err := extractIP(resp)
	if err != nil {
		return netip.Addr{}, &MalformedResponseError{Err: err}
	}
	return ip, nil
}

func newQuery(recordName string, recordType, recordClass uint16) (*mdns.Msg, error) {
	msg := mdns.NewMsg(recordName, recordType)
	if msg == nil {
		return nil, fmt.Errorf("unsupported record type %d", recordType)
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	msg.ID = id
	if len(msg.Question) != 1 {
		return nil, errors.New("unexpected question count")
	}
	header := msg.Question[0].Header()
	if header == nil {
		return nil, errors.New("missing question header")
	}
	header.Class = recordClass
	return msg, nil
}

func randomID() (uint16, error) {
	var raw [2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(raw[:]), nil
}

func exchange(msg *mdns.Msg, addr, network string, timeout time.Duration) (*mdns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := mdns.Exchange(ctx, msg, network, addr)
	if err != nil {
		if classifyTimeout(err) {
			return nil, &TimeoutError{Err: err}
		}
		return nil, &NetworkError{Err: classifyNetwork(err)}
	}
	if resp == nil {
		return nil, &MalformedResponseError{Err: errors.New("empty response")}
	}
	return resp, nil
}

func ensureDNSPort(serverAddr string) string {
	if _, _, err := net.SplitHostPort(serverAddr); err == nil {
		return serverAddr
	}
	return net.JoinHostPort(serverAddr, "53")
}

// extractIP parses the answer section for an IP address. It handles A, AAAA,
// and TXT record types.
func extractIP(resp *mdns.Msg) (netip.Addr, error) {
	for _, rr := range resp.Answer {
		switch r := rr.(type) {
		case *mdns.A:
			if ip := r.A.Addr; ip.IsValid() {
				return ip, nil
			}
		case *mdns.AAAA:
			if ip := r.AAAA.Addr; ip.IsValid() {
				return ip, nil
			}
		case *mdns.TXT:
			for _, txt := range r.Txt {
				if ip := parseTXTIP(txt); ip.IsValid() {
					return ip, nil
				}
			}
		}
	}
	return netip.Addr{}, errNoIP
}

func parseTXTIP(txt string) netip.Addr {
	txt = strings.TrimSpace(strings.Trim(txt, `"`))
	if txt == "" {
		return netip.Addr{}
	}
	if ip, err := netip.ParseAddr(txt); err == nil {
		return ip
	}
	for _, field := range strings.FieldsFunc(txt, func(r rune) bool {
		return r == ' ' || r == ',' || r == ';' || r == '='
	}) {
		if ip, err := netip.ParseAddr(field); err == nil {
			return ip
		}
	}
	return netip.Addr{}
}

func classifyTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// Some transport paths still surface plain timeout strings.
	return strings.Contains(err.Error(), "timeout") ||
		strings.Contains(err.Error(), "i/o timeout")
}

func classifyNetwork(err error) error {
	if err == nil {
		return nil
	}
	var dnsErr *mdns.Error
	if errors.As(err, &dnsErr) {
		return dnsErr
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr
	}
	return err
}
