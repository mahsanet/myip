// Package sampler builds ASN-spread batches of STUN servers, ensuring at
// most one server per ASN per batch. It prioritises lower-censorship
// (lower tier) servers from well-represented ASNs.
package sampler

import (
	"sort"

	"github.com/mahsanet/myip/serverlist"
)

// asnQueue holds the servers for a single ASN, ordered by tier.
type asnQueue struct {
	asn     uint32
	servers []serverlist.Server
	cursor  int
}

// next returns the next server from this queue, or false if exhausted.
func (q *asnQueue) next() (serverlist.Server, bool) {
	if q.cursor >= len(q.servers) {
		return serverlist.Server{}, false
	}
	s := q.servers[q.cursor]
	q.cursor++
	return s, true
}

// remaining returns how many servers are left in this queue.
func (q *asnQueue) remaining() int {
	return len(q.servers) - q.cursor
}

// Sampler builds batches of STUN servers with at most one server per ASN
// per batch.
type Sampler struct {
	queues []*asnQueue
}

// New creates a Sampler from a server list. Servers are grouped by ASN,
// sorted within each group by tier ascending, and the ASN queues are
// ordered by tier of their first element ascending then by queue depth
// descending.
func New(servers []serverlist.Server) *Sampler {
	// Group by ASN
	groups := make(map[uint32][]serverlist.Server)
	for _, s := range servers {
		groups[s.ASN] = append(groups[s.ASN], s)
	}

	queues := make([]*asnQueue, 0, len(groups))
	for asn, ss := range groups {
		// Sort within group: tier ascending
		sort.Slice(ss, func(i, j int) bool {
			return ss[i].Tier < ss[j].Tier
		})
		queues = append(queues, &asnQueue{asn: asn, servers: ss})
	}

	// Sort queues: best tier first, then deeper queues first
	sort.Slice(queues, func(i, j int) bool {
		tierI := queues[i].servers[0].Tier
		tierJ := queues[j].servers[0].Tier
		if tierI != tierJ {
			return tierI < tierJ
		}
		return len(queues[i].servers) > len(queues[j].servers)
	})

	return &Sampler{queues: queues}
}

// NextBatch returns a batch of up to batchSize servers, with at most one
// server per ASN. Returns fewer than batchSize if fewer ASNs have remaining
// servers. Returns nil when no servers remain.
func (s *Sampler) NextBatch(batchSize int) []serverlist.Server {
	if batchSize <= 0 {
		return nil
	}

	var batch []serverlist.Server
	var usedIdx []int

	for i, q := range s.queues {
		if len(batch) >= batchSize {
			break
		}
		srv, ok := q.next()
		if !ok {
			continue
		}
		batch = append(batch, srv)
		usedIdx = append(usedIdx, i)
	}

	// Remove exhausted queues (backwards to preserve indices)
	var toRemove []int
	for _, i := range usedIdx {
		if s.queues[i].remaining() == 0 {
			toRemove = append(toRemove, i)
		}
	}
	for j := len(toRemove) - 1; j >= 0; j-- {
		idx := toRemove[j]
		s.queues = append(s.queues[:idx], s.queues[idx+1:]...)
	}

	if len(batch) == 0 {
		return nil
	}
	return batch
}

// Remaining returns the total number of servers that have not yet been
// returned in any batch.
func (s *Sampler) Remaining() int {
	total := 0
	for _, q := range s.queues {
		total += q.remaining()
	}
	return total
}
