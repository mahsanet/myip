package sampler

import (
	"testing"

	"github.com/mahsanet/myip/serverlist"
)

func TestNoBatchDuplicateASN(t *testing.T) {
	servers := []serverlist.Server{
		{Addr: "a:3478", ASN: 100, Country: "US", Tier: 1},
		{Addr: "b:3478", ASN: 100, Country: "US", Tier: 1},
		{Addr: "c:3478", ASN: 200, Country: "DE", Tier: 2},
		{Addr: "d:3478", ASN: 200, Country: "DE", Tier: 2},
		{Addr: "e:3478", ASN: 300, Country: "IR", Tier: 2},
	}

	s := New(servers)

	batch := s.NextBatch(10)
	if batch == nil {
		t.Fatal("expected non-nil batch")
	}

	// Should get exactly 3 servers (one per ASN), even though batchSize is 10
	if len(batch) != 3 {
		t.Errorf("batch size: got %d, want 3", len(batch))
	}

	seen := make(map[uint32]bool)
	for _, srv := range batch {
		if seen[srv.ASN] {
			t.Errorf("duplicate ASN %d in batch", srv.ASN)
		}
		seen[srv.ASN] = true
	}
}

func TestBatchSizeLimit(t *testing.T) {
	servers := []serverlist.Server{
		{Addr: "a:3478", ASN: 100, Tier: 1},
		{Addr: "b:3478", ASN: 200, Tier: 1},
		{Addr: "c:3478", ASN: 300, Tier: 1},
		{Addr: "d:3478", ASN: 400, Tier: 1},
		{Addr: "e:3478", ASN: 500, Tier: 1},
	}

	s := New(servers)
	batch := s.NextBatch(3)
	if len(batch) != 3 {
		t.Errorf("batch size: got %d, want 3", len(batch))
	}
}

func TestExhaustAll(t *testing.T) {
	servers := []serverlist.Server{
		{Addr: "a:3478", ASN: 100, Tier: 1},
		{Addr: "b:3478", ASN: 100, Tier: 2},
		{Addr: "c:3478", ASN: 200, Tier: 2},
	}

	s := New(servers)

	// First batch: one from ASN 100, one from ASN 200
	b1 := s.NextBatch(10)
	if len(b1) != 2 {
		t.Fatalf("batch 1: got %d, want 2", len(b1))
	}
	if s.Remaining() != 1 {
		t.Errorf("remaining: got %d, want 1", s.Remaining())
	}

	// Second batch: the remaining one from ASN 100
	b2 := s.NextBatch(10)
	if len(b2) != 1 {
		t.Fatalf("batch 2: got %d, want 1", len(b2))
	}
	if s.Remaining() != 0 {
		t.Errorf("remaining: got %d, want 0", s.Remaining())
	}

	// Third batch: nil
	b3 := s.NextBatch(10)
	if b3 != nil {
		t.Errorf("batch 3: expected nil, got %v", b3)
	}
}

func TestTierPriority(t *testing.T) {
	servers := []serverlist.Server{
		{Addr: "tier2b:3478", ASN: 400, Tier: 2},
		{Addr: "tier1:3478", ASN: 100, Tier: 1},
		{Addr: "tier2:3478", ASN: 200, Tier: 2},
	}

	s := New(servers)
	batch := s.NextBatch(3)

	// First server should be tier 1
	if batch[0].Tier != 1 {
		t.Errorf("first server tier: got %d, want 1", batch[0].Tier)
	}
}

func TestEmptyServerList(t *testing.T) {
	s := New(nil)
	batch := s.NextBatch(10)
	if batch != nil {
		t.Errorf("expected nil batch from empty sampler")
	}
	if s.Remaining() != 0 {
		t.Errorf("remaining: got %d, want 0", s.Remaining())
	}
}

func TestZeroBatchSize(t *testing.T) {
	servers := []serverlist.Server{
		{Addr: "a:3478", ASN: 100, Tier: 1},
	}
	s := New(servers)
	batch := s.NextBatch(0)
	if batch != nil {
		t.Errorf("expected nil batch for batchSize=0")
	}
}
