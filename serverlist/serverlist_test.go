package serverlist

import (
	"bytes"
	"strings"
	"testing"
)

func TestTierForCountry(t *testing.T) {
	tests := []struct {
		country string
		want    int
	}{
		{"US", Preferred},
		{"DE", Preferred},
		{"IR", Restricted},
		{"CN", Restricted},
		{"", Preferred},
		{"BR", Preferred},
	}
	for _, tt := range tests {
		if got := TierForCountry(tt.country); got != tt.want {
			t.Errorf("TierForCountry(%q) = %d, want %d", tt.country, got, tt.want)
		}
	}
}

func TestReadWrite(t *testing.T) {
	servers := []Server{
		{Addr: "stun1.example.com:3478", ASN: 15169, Country: "US", Tier: 1},
		{Addr: "stun2.example.com:3478", ASN: 174, Country: "US", Tier: 1},
		{Addr: "stun3.example.com:3478", ASN: 99999, Country: "IR", Tier: 2},
	}

	var buf bytes.Buffer
	if err := Write(&buf, servers); err != nil {
		t.Fatalf("Write: %v", err)
	}

	// Write should sort: tier 1 first, then tier 2.
	got, err := Read(&buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if len(got) != 3 {
		t.Fatalf("got %d servers, want 3", len(got))
	}

	if got[0].Tier != 1 {
		t.Errorf("first server tier: got %d, want 1", got[0].Tier)
	}
	if got[1].Tier != 1 {
		t.Errorf("second server tier: got %d, want 1", got[1].Tier)
	}
	if got[2].Tier != 2 {
		t.Errorf("third server tier: got %d, want 2", got[2].Tier)
	}
}

func TestReadEmpty(t *testing.T) {
	got, err := Read(strings.NewReader(""))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got %d servers, want 0", len(got))
	}
}

func TestReadMissingAddr(t *testing.T) {
	input := `{"asn":123,"country":"US","tier":2}` + "\n"
	_, err := Read(strings.NewReader(input))
	if err == nil {
		t.Fatal("expected error for missing addr")
	}
}

func TestReadMalformed(t *testing.T) {
	input := "not json\n"
	_, err := Read(strings.NewReader(input))
	if err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestSort(t *testing.T) {
	servers := []Server{
		{Addr: "a", ASN: 200, Tier: 2},
		{Addr: "b", ASN: 100, Tier: 1},
		{Addr: "c", ASN: 300, Tier: 2},
		{Addr: "d", ASN: 50, Tier: 1},
	}
	Sort(servers)

	// Expected order: tier 1 (ASN 50), tier 1 (ASN 100), tier 2 (ASN 200), tier 2 (ASN 300)
	expected := []struct {
		tier int
		asn  uint32
	}{
		{1, 50},
		{1, 100},
		{2, 200},
		{2, 300},
	}

	for i, e := range expected {
		if servers[i].Tier != e.tier || servers[i].ASN != e.asn {
			t.Errorf("pos %d: got tier=%d asn=%d, want tier=%d asn=%d",
				i, servers[i].Tier, servers[i].ASN, e.tier, e.asn)
		}
	}
}

func TestEmbeddedReturnsCopy(t *testing.T) {
	servers := Embedded()
	if len(servers) == 0 {
		t.Fatal("expected embedded servers")
	}

	servers[0].Addr = "modified"
	if Embedded()[0].Addr == "modified" {
		t.Fatal("Embedded returned underlying slice")
	}
}

func TestEmbeddedIncludesNonGoogleProviders(t *testing.T) {
	servers := Embedded()
	seen := make(map[string]bool, len(servers))
	for _, s := range servers {
		seen[s.Addr] = true
	}

	for _, addr := range []string{
		"stun.cloudflare.com:3478",
		"stun.freeswitch.org:3478",
		"global.stun.twilio.com:3478",
	} {
		if !seen[addr] {
			t.Fatalf("missing embedded provider %q", addr)
		}
	}
}

func TestMergeUnique(t *testing.T) {
	base := []Server{
		{Addr: "stun.l.google.com:19302", ASN: 15169, Country: "US", Tier: Preferred},
		{Addr: "stun.example.com:3478", ASN: 64512, Country: "US", Tier: Restricted},
	}
	extras := []Server{
		{Addr: "stun.example.com:3478", ASN: 64513, Country: "CA", Tier: Preferred},
		{Addr: "stun.extra.example.com:3478", ASN: 64514, Country: "IR", Tier: Restricted},
	}

	merged := MergeUnique(base, extras)
	if len(merged) != 3 {
		t.Fatalf("len(merged) = %d, want 3", len(merged))
	}
	if merged[1].ASN != 64512 {
		t.Fatalf("duplicate should keep base entry, got ASN %d", merged[1].ASN)
	}
	if merged[2].Addr != "stun.extra.example.com:3478" {
		t.Fatalf("unexpected final addr %q", merged[2].Addr)
	}
}
