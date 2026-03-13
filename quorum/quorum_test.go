package quorum

import (
	"net/netip"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"203.0.113.1", false},  // documentation
		{"198.51.100.1", false}, // documentation
		{"192.0.2.1", false},    // documentation
		{"10.0.0.1", false},     // private
		{"172.16.0.1", false},   // private
		{"192.168.1.1", false},  // private
		{"127.0.0.1", false},    // loopback
		{"0.0.0.0", false},      // unspecified
		{"224.0.0.1", false},    // multicast
		{"169.254.1.1", false},  // link-local
		{"100.64.0.1", false},   // CGNAT
		{"240.0.0.1", false},    // reserved
		{"2001:4860:4860::8888", true},
		{"::1", false},     // loopback
		{"fe80::1", false}, // link-local
	}

	for _, tt := range tests {
		addr := netip.MustParseAddr(tt.ip)
		if got := isPublicIP(addr); got != tt.want {
			t.Errorf("isPublicIP(%s) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestIsPublicIPInvalid(t *testing.T) {
	if isPublicIP(netip.Addr{}) {
		t.Error("zero-value Addr should not be public")
	}
}

func TestTallyBasicQuorum(t *testing.T) {
	tally := NewTally()
	publicIP := netip.MustParseAddr("8.8.8.8")

	// Add 5 responses from different ASNs all agreeing
	for i := uint32(1); i <= 5; i++ {
		tally.Add(
			"server"+string(rune('A'+i))+":3478",
			Response{IP: publicIP, ASN: i * 1000, Country: "US"},
		)
	}

	result, met := tally.Evaluate(5, 0.80)
	if !met {
		t.Error("expected exit condition met")
	}
	if result.IP != publicIP {
		t.Errorf("IP: got %v, want %v", result.IP, publicIP)
	}
	if result.Confidence != High {
		t.Errorf("confidence: got %v, want High", result.Confidence)
	}
	if result.ConfirmingASNs != 5 {
		t.Errorf("confirming ASNs: got %d, want 5", result.ConfirmingASNs)
	}
	if result.TotalASNs != 5 {
		t.Errorf("total ASNs: got %d, want 5", result.TotalASNs)
	}
	if result.Ambiguous {
		t.Error("should not be ambiguous")
	}
}

func TestTallyAmbiguity(t *testing.T) {
	tally := NewTally()
	ip1 := netip.MustParseAddr("8.8.8.8")
	ip2 := netip.MustParseAddr("1.1.1.1")

	// 3 ASNs say ip1
	for i := uint32(1); i <= 3; i++ {
		tally.Add(
			"serverA"+string(rune('0'+i)),
			Response{IP: ip1, ASN: i * 100, Country: "US"},
		)
	}
	// 3 ASNs say ip2
	for i := uint32(4); i <= 6; i++ {
		tally.Add(
			"serverB"+string(rune('0'+i)),
			Response{IP: ip2, ASN: i * 100, Country: "US"},
		)
	}

	result, met := tally.Evaluate(5, 0.80)
	if met {
		t.Error("should not meet exit condition with split vote")
	}
	if !result.Ambiguous {
		t.Error("expected ambiguous result")
	}
}

func TestTallyDeduplication(t *testing.T) {
	tally := NewTally()
	ip := netip.MustParseAddr("8.8.8.8")

	// Same server address, different ASN -- second should be ignored
	added1 := tally.Add("server:3478", Response{IP: ip, ASN: 100, Country: "US"})
	added2 := tally.Add("server:3478", Response{IP: ip, ASN: 200, Country: "US"})

	if !added1 {
		t.Error("first add should succeed")
	}
	if added2 {
		t.Error("duplicate add should be rejected")
	}
	if tally.TotalResponses() != 1 {
		t.Errorf("total responses: got %d, want 1", tally.TotalResponses())
	}
}

func TestTallyRejectsPrivateIPs(t *testing.T) {
	tally := NewTally()
	added := tally.Add("server:3478", Response{
		IP: netip.MustParseAddr("192.168.1.1"), ASN: 100, Country: "US",
	})
	if added {
		t.Error("private IP should be rejected")
	}
}

func TestTallyRegionalBias(t *testing.T) {
	tally := NewTally()
	ip1 := netip.MustParseAddr("8.8.8.8")
	ip2 := netip.MustParseAddr("1.1.1.1")

	// 5 ASNs agree on ip1 from diverse countries
	for i := uint32(1); i <= 5; i++ {
		tally.Add(
			"goodServer"+string(rune('0'+i)),
			Response{IP: ip1, ASN: i * 100, Country: "US"},
		)
	}

	// 3 ASNs disagree, all from one country
	for i := uint32(6); i <= 8; i++ {
		tally.Add(
			"badServer"+string(rune('0'+i)),
			Response{IP: ip2, ASN: i * 100, Country: "CN"},
		)
	}

	result, _ := tally.Evaluate(5, 0.60)
	if !result.RegionalBias {
		t.Error("expected regional bias flag")
	}
}

func TestTallyEmptyEvaluate(t *testing.T) {
	tally := NewTally()
	result, met := tally.Evaluate(5, 0.80)
	if met {
		t.Error("empty tally should not meet condition")
	}
	if result.Confidence != Low {
		t.Errorf("confidence: got %v, want Low", result.Confidence)
	}
}

func TestTallyMediumConfidence(t *testing.T) {
	tally := NewTally()
	ip := netip.MustParseAddr("8.8.8.8")

	// 3 ASNs agree (meets medium threshold: ratio >= 0.5, count >= 3)
	// but not high (needs 5 ASNs)
	for i := uint32(1); i <= 3; i++ {
		tally.Add(
			"server"+string(rune('0'+i)),
			Response{IP: ip, ASN: i * 100, Country: "US"},
		)
	}

	result, met := tally.Evaluate(5, 0.80)
	if met {
		t.Error("should not meet exit condition with only 3 ASNs")
	}
	if result.Confidence != Medium {
		t.Errorf("confidence: got %v, want Medium", result.Confidence)
	}
}

func TestConfidenceString(t *testing.T) {
	tests := []struct {
		c    Confidence
		want string
	}{
		{High, "high"},
		{Medium, "medium"},
		{Low, "low"},
		{Confidence(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.c.String(); got != tt.want {
			t.Errorf("Confidence(%d).String() = %q, want %q", tt.c, got, tt.want)
		}
	}
}
