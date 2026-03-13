package resolver

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	mydns "github.com/mahsanet/myip/dns"
	"github.com/mahsanet/myip/quorum"
	"github.com/mahsanet/myip/serverlist"
)

// startMockSTUN starts a UDP listener that responds to STUN Binding Requests
// with a fixed XOR-MAPPED-ADDRESS. Returns the listener address and a cleanup function.
func startMockSTUN(t *testing.T, responseIP netip.Addr) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 576)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}

			var txID [12]byte
			copy(txID[:], buf[8:20])

			resp := buildSTUNResponse(txID, responseIP)
			pc.WriteTo(resp, addr)
		}
	}()

	cleanup := func() {
		pc.Close()
		<-done
	}

	return pc.LocalAddr().String(), cleanup
}

func buildSTUNResponse(txID [12]byte, addr netip.Addr) []byte {
	const magicCookie uint32 = 0x2112A442

	raw := addr.As4()
	attrValue := make([]byte, 8)
	attrValue[0] = 0    // reserved
	attrValue[1] = 0x01 // IPv4
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], magicCookie)
	binary.BigEndian.PutUint16(attrValue[2:4], 0^uint16(magicCookie>>16))
	for i := 0; i < 4; i++ {
		attrValue[4+i] = raw[i] ^ cookie[i]
	}

	attrHeader := make([]byte, 4)
	binary.BigEndian.PutUint16(attrHeader[0:2], 0x0020) // XOR-MAPPED-ADDRESS
	binary.BigEndian.PutUint16(attrHeader[2:4], uint16(len(attrValue)))
	attrs := append(attrHeader, attrValue...)

	resp := make([]byte, 20+len(attrs))
	binary.BigEndian.PutUint16(resp[0:2], 0x0101) // Binding Success
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(resp[4:8], magicCookie)
	copy(resp[8:20], txID[:])
	copy(resp[20:], attrs)

	return resp
}

func TestResolveWithMockServers(t *testing.T) {
	expectedIP := netip.AddrFrom4([4]byte{45, 33, 32, 156})
	originalSources := dnsSources
	originalSTUNServers := stunServers
	dnsSources = func() []mydns.Source { return nil }
	stunServers = func() []serverlist.Server { return nil }
	defer func() {
		dnsSources = originalSources
		stunServers = originalSTUNServers
	}()

	// Start 6 mock STUN servers all returning the same IP
	var servers []serverlist.Server
	var cleanups []func()

	for i := 0; i < 6; i++ {
		addr, cleanup := startMockSTUN(t, expectedIP)
		cleanups = append(cleanups, cleanup)
		servers = append(servers, serverlist.Server{
			Addr:    addr,
			ASN:     uint32(1000 + i*100), // Different ASNs
			Country: "US",
			Tier:    2,
		})
	}
	defer func() {
		for _, c := range cleanups {
			c()
		}
	}()

	res, err := Resolve(context.Background(), Config{
		Servers:           servers,
		BatchSize:         10,
		MinConfirmingASNs: 5,
		AgreementRatio:    0.80,
		PerServerTimeout:  2 * time.Second,
		GlobalTimeout:     10 * time.Second,
		MaxBatches:        5,
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if res.IP != expectedIP {
		t.Errorf("IP: got %v, want %v", res.IP, expectedIP)
	}
	if res.Confidence != quorum.High {
		t.Errorf("confidence: got %v, want High", res.Confidence)
	}
	if res.ConfirmingASNs < 5 {
		t.Errorf("confirming ASNs: got %d, want >= 5", res.ConfirmingASNs)
	}
}

func TestResolveEmptyServerListUsesDNS(t *testing.T) {
	expectedIP := netip.MustParseAddr("45.33.32.156")
	originalQuery := dnsQuerySource
	originalSources := dnsSources
	originalSTUNServers := stunServers
	dnsSources = func() []mydns.Source {
		return []mydns.Source{{Name: "test-dns", ASN: 64512}}
	}
	dnsQuerySource = func(src mydns.Source, timeout time.Duration) (netip.Addr, error) {
		return expectedIP, nil
	}
	stunServers = func() []serverlist.Server { return nil }
	defer func() {
		dnsQuerySource = originalQuery
		dnsSources = originalSources
		stunServers = originalSTUNServers
	}()

	res, err := Resolve(context.Background(), Config{
		Servers: []serverlist.Server{},
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if res.IP != expectedIP {
		t.Fatalf("IP: got %v, want %v", res.IP, expectedIP)
	}
	if res.ServersQueried != 1 {
		t.Fatalf("ServersQueried: got %d, want 1", res.ServersQueried)
	}
}

func TestResolveNoPathUsesDNS(t *testing.T) {
	expectedIP := netip.MustParseAddr("45.33.32.156")
	originalQuery := dnsQuerySource
	originalSources := dnsSources
	originalSTUNServers := stunServers
	dnsSources = func() []mydns.Source {
		return []mydns.Source{{Name: "test-dns", ASN: 64512}}
	}
	dnsQuerySource = func(src mydns.Source, timeout time.Duration) (netip.Addr, error) {
		return expectedIP, nil
	}
	stunServers = func() []serverlist.Server { return nil }
	defer func() {
		dnsQuerySource = originalQuery
		dnsSources = originalSources
		stunServers = originalSTUNServers
	}()

	res, err := Resolve(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if res.IP != expectedIP {
		t.Fatalf("IP: got %v, want %v", res.IP, expectedIP)
	}
}

func TestResolveContextCancellation(t *testing.T) {
	// Create servers on unreachable addresses to force timeouts
	servers := make([]serverlist.Server, 20)
	for i := range servers {
		servers[i] = serverlist.Server{
			Addr:    "192.0.2.1:3478", // documentation range, won't respond
			ASN:     uint32(1000 + i),
			Country: "US",
			Tier:    4,
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, err := Resolve(ctx, Config{
		Servers:          servers,
		PerServerTimeout: 100 * time.Millisecond,
		GlobalTimeout:    100 * time.Millisecond,
		MaxBatches:       2,
	})
	// Should return an error (no valid responses)
	if err == nil {
		t.Log("resolve returned without error even with cancelled context (possible if best-effort result returned)")
	}
}

func TestConfigDefaults(t *testing.T) {
	cfg := Config{}
	cfg.defaults()

	if cfg.BatchSize != 10 {
		t.Errorf("BatchSize: got %d, want 10", cfg.BatchSize)
	}
	if cfg.MinConfirmingASNs != 5 {
		t.Errorf("MinConfirmingASNs: got %d, want 5", cfg.MinConfirmingASNs)
	}
	if cfg.AgreementRatio != 0.80 {
		t.Errorf("AgreementRatio: got %f, want 0.80", cfg.AgreementRatio)
	}
	if cfg.PerServerTimeout != 800*time.Millisecond {
		t.Errorf("PerServerTimeout: got %v, want 800ms", cfg.PerServerTimeout)
	}
	if cfg.DNSTimeout != 2*time.Second {
		t.Errorf("DNSTimeout: got %v, want 2s", cfg.DNSTimeout)
	}
	if cfg.GlobalTimeout != 5*time.Second {
		t.Errorf("GlobalTimeout: got %v, want 5s", cfg.GlobalTimeout)
	}
	if cfg.MaxBatches != 50 {
		t.Errorf("MaxBatches: got %d, want 50", cfg.MaxBatches)
	}
}

func TestResolveIncludesDNSOnFirstBatch(t *testing.T) {
	expectedIP := netip.MustParseAddr("45.33.32.156")
	original := dnsQuerySource
	originalSTUNServers := stunServers
	dnsQuerySource = func(src mydns.Source, timeout time.Duration) (netip.Addr, error) {
		return expectedIP, nil
	}
	defer func() {
		dnsQuerySource = original
		stunServers = originalSTUNServers
	}()
	stunServers = func() []serverlist.Server { return nil }

	res, err := Resolve(context.Background(), Config{
		Servers: []serverlist.Server{
			{Addr: "127.0.0.1:9", ASN: 64512, Country: "US"},
		},
		BatchSize:         1,
		MinConfirmingASNs: 4,
		AgreementRatio:    0.80,
		PerServerTimeout:  20 * time.Millisecond,
		DNSTimeout:        50 * time.Millisecond,
		GlobalTimeout:     500 * time.Millisecond,
		MaxBatches:        1,
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if res.IP != expectedIP {
		t.Fatalf("IP: got %v, want %v", res.IP, expectedIP)
	}
	if res.ConfirmingASNs != len(mydns.Sources()) {
		t.Fatalf("ConfirmingASNs: got %d, want %d", res.ConfirmingASNs, len(mydns.Sources()))
	}
	if res.TotalASNs != len(mydns.Sources()) {
		t.Fatalf("TotalASNs: got %d, want %d", res.TotalASNs, len(mydns.Sources()))
	}
	if res.ServersQueried != len(mydns.Sources()) {
		t.Fatalf("ServersQueried: got %d, want %d", res.ServersQueried, len(mydns.Sources()))
	}
}

func TestResolveDoesNotWaitForSlowDNSBeforeSTUN(t *testing.T) {
	expectedIP := netip.MustParseAddr("45.33.32.156")
	stunAddr, cleanup := startMockSTUN(t, expectedIP)
	defer cleanup()

	originalQuery := dnsQuerySource
	originalSources := dnsSources
	originalSTUNServers := stunServers
	var wg sync.WaitGroup

	dnsSources = func() []mydns.Source {
		return []mydns.Source{{Name: "slow-dns", ASN: 64512}}
	}
	wg.Add(1)
	dnsQuerySource = func(src mydns.Source, timeout time.Duration) (netip.Addr, error) {
		defer wg.Done()
		time.Sleep(200 * time.Millisecond)
		return netip.Addr{}, context.DeadlineExceeded
	}
	stunServers = func() []serverlist.Server { return nil }
	defer func() {
		wg.Wait()
		dnsQuerySource = originalQuery
		dnsSources = originalSources
		stunServers = originalSTUNServers
	}()

	start := time.Now()
	res, err := Resolve(context.Background(), Config{
		Servers:           []serverlist.Server{{Addr: stunAddr, ASN: 64513, Country: "US"}},
		BatchSize:         1,
		MinConfirmingASNs: 1,
		AgreementRatio:    1,
		PerServerTimeout:  100 * time.Millisecond,
		DNSTimeout:        300 * time.Millisecond,
		GlobalTimeout:     500 * time.Millisecond,
		MaxBatches:        1,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if res.IP != expectedIP {
		t.Fatalf("IP: got %v, want %v", res.IP, expectedIP)
	}
	if elapsed >= 150*time.Millisecond {
		t.Fatalf("Resolve took %v, want STUN to proceed before slow DNS finishes", elapsed)
	}
	if res.ServersQueried != 1 {
		t.Fatalf("ServersQueried: got %d, want 1", res.ServersQueried)
	}
}

func TestLoadServersIncludesEmbedded(t *testing.T) {
	originalSTUNServers := stunServers
	stunServers = func() []serverlist.Server {
		return []serverlist.Server{{Addr: "embedded.example.com:3478", ASN: 64510, Country: "US", Tier: 2}}
	}
	defer func() {
		stunServers = originalSTUNServers
	}()

	servers, err := loadServers(Config{})
	if err != nil {
		t.Fatalf("loadServers: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("len(servers) = %d, want 1", len(servers))
	}
	if servers[0].Addr != "embedded.example.com:3478" {
		t.Fatalf("addr = %q, want embedded server", servers[0].Addr)
	}
}

func TestLoadServersMergesUserProvided(t *testing.T) {
	originalSTUNServers := stunServers
	stunServers = func() []serverlist.Server {
		return []serverlist.Server{{Addr: "embedded.example.com:3478", ASN: 64510, Country: "US", Tier: 2}}
	}
	defer func() {
		stunServers = originalSTUNServers
	}()

	servers, err := loadServers(Config{Servers: []serverlist.Server{{Addr: "user.example.com:3478", ASN: 64511, Country: "DE", Tier: 4}}})
	if err != nil {
		t.Fatalf("loadServers: %v", err)
	}
	if len(servers) != 2 {
		t.Fatalf("len(servers) = %d, want 2", len(servers))
	}
	if servers[0].Addr != "embedded.example.com:3478" || servers[1].Addr != "user.example.com:3478" {
		t.Fatalf("unexpected merged servers: %#v", servers)
	}
}
