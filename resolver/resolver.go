// Package resolver orchestrates the full public IP resolution algorithm.
// It loads a prepared STUN server list, builds ASN-spread batches, fires
// parallel STUN queries, accumulates results via quorum voting, and
// returns a high-confidence result.
//
// This is the primary library entry point for external consumers.
package resolver

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	mydns "github.com/mahsanet/myip/dns"
	"github.com/mahsanet/myip/quorum"
	"github.com/mahsanet/myip/sampler"
	"github.com/mahsanet/myip/serverlist"
	"github.com/mahsanet/myip/stun"
)

var (
	dnsQuerySource = mydns.QuerySource
	dnsSources     = mydns.Sources
	stunServers    = serverlist.Embedded
)

// Config controls the resolution process.
type Config struct {
	// ServerListPath is the path to the prepared NDJSON server list.
	ServerListPath string

	// Servers allows passing a pre-loaded server list. If non-nil,
	// ServerListPath is ignored.
	Servers []serverlist.Server

	// BatchSize is the number of STUN servers to query per batch.
	// Default: 10.
	BatchSize int

	// MinConfirmingASNs is the minimum number of distinct ASNs that must
	// agree on the IP before the exit condition is met. Default: 5.
	MinConfirmingASNs int

	// AgreementRatio is the minimum fraction of responding ASNs that must
	// agree. Default: 0.80.
	AgreementRatio float64

	// PerServerTimeout is the timeout for each individual STUN query.
	// Default: 800ms.
	PerServerTimeout time.Duration

	// DNSTimeout is the timeout for each individual DNS reflection query.
	// Default: 2s.
	DNSTimeout time.Duration

	// GlobalTimeout is the maximum wall-clock time for the entire
	// resolution. Default: 5s.
	GlobalTimeout time.Duration

	// MaxBatches is the maximum number of batches to process before
	// returning the best available result. Default: 50.
	MaxBatches int

	// Verbose is an optional writer for diagnostic output.
	// If nil, no diagnostic output is produced.
	Verbose io.Writer

	// Logger is an optional structured logger for diagnostic output.
	// If nil, a logger may still be derived from Verbose for compatibility.
	Logger *slog.Logger
}

func (c Config) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	if c.Verbose != nil {
		return slog.New(slog.NewTextHandler(c.Verbose, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		}))
	}
	return nil
}

// defaults fills in zero-valued Config fields with sensible defaults.
func (c *Config) defaults() {
	if c.BatchSize <= 0 {
		c.BatchSize = 10
	}
	if c.MinConfirmingASNs <= 0 {
		c.MinConfirmingASNs = 5
	}
	if c.AgreementRatio <= 0 {
		c.AgreementRatio = 0.80
	}
	if c.PerServerTimeout <= 0 {
		c.PerServerTimeout = 800 * time.Millisecond
	}
	if c.DNSTimeout <= 0 {
		c.DNSTimeout = 2 * time.Second
	}
	if c.GlobalTimeout <= 0 {
		c.GlobalTimeout = 5 * time.Second
	}
	if c.MaxBatches <= 0 {
		c.MaxBatches = 50
	}
}

// Resolution is the result returned by Resolve.
type Resolution struct {
	IP             netip.Addr        `json:"ip"`
	Confidence     quorum.Confidence `json:"confidence"`
	ConfirmingASNs int               `json:"confirming_asns"`
	TotalASNs      int               `json:"total_asns"`
	Ambiguous      bool              `json:"ambiguous"`
	RegionalBias   bool              `json:"regional_bias"`
	ServersQueried int               `json:"servers_queried"`
	Elapsed        time.Duration     `json:"elapsed"`
}

// Resolve determines the host's public IP address by querying DNS reflection
// sources and any configured STUN servers, then applying quorum voting.
func Resolve(ctx context.Context, cfg Config) (*Resolution, error) {
	cfg.defaults()
	start := time.Now()
	logger := cfg.logger()

	// Load built-in and user-provided server lists.
	servers, err := loadServers(cfg)
	if err != nil {
		return nil, err
	}
	if logger != nil {
		logger.Info("starting IP resolution",
			"methods", []string{"dns", "stun"},
			"dns_sources", len(dnsSources()),
			"stun_servers", len(servers),
			"batch_size", cfg.BatchSize,
			"min_confirming_asns", cfg.MinConfirmingASNs,
			"agreement_ratio", cfg.AgreementRatio,
		)
	}
	// Apply global timeout
	ctx, cancel := context.WithTimeout(ctx, cfg.GlobalTimeout)
	defer cancel()

	samp := sampler.New(servers)
	tally := quorum.NewTally()
	dnsDone := startDNSQueries(ctx, cfg.DNSTimeout, logger)
	dnsApplied := false

	addResults := func(results []batchResult) {
		for _, r := range results {
			tally.Add(r.serverAddr, quorum.Response{
				IP:      r.ip,
				ASN:     r.asn,
				Country: r.country,
			})
		}
	}

	applyDNSResults := func(wait bool) {
		if dnsApplied {
			return
		}

		var results []batchResult
		if wait {
			select {
			case results = <-dnsDone:
			case <-ctx.Done():
				return
			}
		} else {
			select {
			case results = <-dnsDone:
			default:
				return
			}
		}

		dnsApplied = true
		addResults(results)
	}

	applyDNSResults(false)
	qResult, met := tally.Evaluate(cfg.MinConfirmingASNs, cfg.AgreementRatio)
	if met {
		if logger != nil {
			logger.Info("IP resolved from DNS quorum",
				"ip", qResult.IP.String(),
				"confirming_asns", qResult.ConfirmingASNs,
				"total_asns", qResult.TotalASNs,
				"servers_queried", tally.TotalResponses(),
			)
		}
		return &Resolution{
			IP:             qResult.IP,
			Confidence:     qResult.Confidence,
			ConfirmingASNs: qResult.ConfirmingASNs,
			TotalASNs:      qResult.TotalASNs,
			Ambiguous:      qResult.Ambiguous,
			RegionalBias:   qResult.RegionalBias,
			ServersQueried: tally.TotalResponses(),
			Elapsed:        time.Since(start),
		}, nil
	}

	for batch := 0; batch < cfg.MaxBatches; batch++ {
		// Check context before starting a new batch
		if ctx.Err() != nil {
			break
		}

		applyDNSResults(false)
		qResult, met = tally.Evaluate(cfg.MinConfirmingASNs, cfg.AgreementRatio)
		if met {
			if logger != nil {
				logger.Info("IP resolved from DNS quorum",
					"ip", qResult.IP.String(),
					"confirming_asns", qResult.ConfirmingASNs,
					"total_asns", qResult.TotalASNs,
					"servers_queried", tally.TotalResponses(),
				)
			}
			return &Resolution{
				IP:             qResult.IP,
				Confidence:     qResult.Confidence,
				ConfirmingASNs: qResult.ConfirmingASNs,
				TotalASNs:      qResult.TotalASNs,
				Ambiguous:      qResult.Ambiguous,
				RegionalBias:   qResult.RegionalBias,
				ServersQueried: tally.TotalResponses(),
				Elapsed:        time.Since(start),
			}, nil
		}

		batchServers := samp.NextBatch(cfg.BatchSize)
		if batchServers == nil {
			break // No more servers
		}

		if logger != nil {
			logger.Info("querying STUN batch",
				"batch", batch+1,
				"servers", len(batchServers),
			)
		}

		// Query all servers in the batch concurrently.
		results := queryBatch(ctx, batchServers, cfg.PerServerTimeout, logger)

		// Feed results into the tally
		addResults(results)
		applyDNSResults(false)

		// Evaluate exit condition after the full batch
		qResult, met := tally.Evaluate(cfg.MinConfirmingASNs, cfg.AgreementRatio)
		if met {
			if logger != nil {
				logger.Info("IP resolved from quorum",
					"ip", qResult.IP.String(),
					"confirming_asns", qResult.ConfirmingASNs,
					"total_asns", qResult.TotalASNs,
					"servers_queried", tally.TotalResponses(),
				)
			}
			return &Resolution{
				IP:             qResult.IP,
				Confidence:     qResult.Confidence,
				ConfirmingASNs: qResult.ConfirmingASNs,
				TotalASNs:      qResult.TotalASNs,
				Ambiguous:      qResult.Ambiguous,
				RegionalBias:   qResult.RegionalBias,
				ServersQueried: tally.TotalResponses(),
				Elapsed:        time.Since(start),
			}, nil
		}

		if logger != nil {
			logger.Info("best result so far",
				"ip", qResult.IP.String(),
				"confirming_asns", qResult.ConfirmingASNs,
				"total_asns", qResult.TotalASNs,
			)
		}
	}

	// Return the best available result even if exit condition wasn't met
	qResult, _ = tally.Evaluate(cfg.MinConfirmingASNs, cfg.AgreementRatio)
	if !qResult.IP.IsValid() {
		applyDNSResults(true)
		qResult, _ = tally.Evaluate(cfg.MinConfirmingASNs, cfg.AgreementRatio)
	}
	if !qResult.IP.IsValid() {
		return nil, fmt.Errorf("resolver: no valid responses received")
	}
	if logger != nil {
		logger.Info("returning best available result",
			"ip", qResult.IP.String(),
			"confidence", qResult.Confidence.String(),
			"confirming_asns", qResult.ConfirmingASNs,
			"total_asns", qResult.TotalASNs,
			"servers_queried", tally.TotalResponses(),
		)
	}

	return &Resolution{
		IP:             qResult.IP,
		Confidence:     qResult.Confidence,
		ConfirmingASNs: qResult.ConfirmingASNs,
		TotalASNs:      qResult.TotalASNs,
		Ambiguous:      qResult.Ambiguous,
		RegionalBias:   qResult.RegionalBias,
		ServersQueried: tally.TotalResponses(),
		Elapsed:        time.Since(start),
	}, nil
}

func startDNSQueries(ctx context.Context, timeout time.Duration, logger *slog.Logger) <-chan []batchResult {
	done := make(chan []batchResult, 1)
	go func() {
		done <- queryDNSSources(ctx, timeout, logger)
	}()
	return done
}

// batchResult holds the outcome of a single STUN query within a batch.
type batchResult struct {
	serverAddr string
	ip         netip.Addr
	asn        uint32
	country    string
}

// queryBatch concurrently queries all servers in a batch, bounded to
// len(batch) goroutines. It waits for all queries to complete or the
// context to be cancelled.
func queryBatch(ctx context.Context, batch []serverlist.Server, timeout time.Duration, logger *slog.Logger) []batchResult {
	var (
		mu      sync.Mutex
		results []batchResult
		wg      sync.WaitGroup
	)

	for _, srv := range batch {
		wg.Add(1)
		go func(s serverlist.Server) {
			defer wg.Done()

			// Respect context cancellation
			if ctx.Err() != nil {
				return
			}

			// Use the shorter of perServerTimeout and remaining context time
			queryTimeout := timeout
			if deadline, ok := ctx.Deadline(); ok {
				remaining := time.Until(deadline)
				if remaining < queryTimeout {
					queryTimeout = remaining
				}
			}
			if queryTimeout <= 0 {
				return
			}

			if logger != nil {
				logger.Info("querying resolver endpoint",
					"method", "stun",
					"server", s.Addr,
					"asn", s.ASN,
					"country", s.Country,
					"tier", s.Tier,
					"timeout_ms", queryTimeout.Milliseconds(),
				)
			}

			ip, err := stun.Query(s.Addr, queryTimeout)
			if err != nil {
				if logger != nil {
					logger.Info("resolver endpoint failed",
						"method", "stun",
						"server", s.Addr,
						"error", err.Error(),
					)
				}
				return // Skip failed queries silently
			}
			if logger != nil {
				logger.Info("resolver endpoint succeeded",
					"method", "stun",
					"server", s.Addr,
					"ip", ip.String(),
					"asn", s.ASN,
				)
			}

			mu.Lock()
			results = append(results, batchResult{
				serverAddr: s.Addr,
				ip:         ip,
				asn:        s.ASN,
				country:    s.Country,
			})
			mu.Unlock()
		}(srv)
	}

	wg.Wait()
	return results
}

// queryDNSSources concurrently queries all hardcoded DNS reflection sources.
func queryDNSSources(ctx context.Context, timeout time.Duration, logger *slog.Logger) []batchResult {
	var (
		mu      sync.Mutex
		results []batchResult
		wg      sync.WaitGroup
	)

	for _, src := range dnsSources() {
		wg.Add(1)
		go func(src mydns.Source) {
			defer wg.Done()

			if ctx.Err() != nil {
				return
			}

			queryTimeout := timeout
			if deadline, ok := ctx.Deadline(); ok {
				remaining := time.Until(deadline)
				if remaining < queryTimeout {
					queryTimeout = remaining
				}
			}
			if queryTimeout <= 0 {
				return
			}

			if logger != nil {
				logger.Info("querying resolver endpoint",
					"method", "dns",
					"server", src.ServerAddr,
					"source", src.Name,
					"record", src.RecordName,
					"timeout_ms", queryTimeout.Milliseconds(),
				)
			}

			ip, err := dnsQuerySource(src, queryTimeout)
			if err != nil {
				if logger != nil {
					logger.Info("resolver endpoint failed",
						"method", "dns",
						"server", src.ServerAddr,
						"source", src.Name,
						"error", err.Error(),
					)
				}
				return
			}

			if !ip.IsValid() {
				if logger != nil {
					logger.Info("resolver endpoint returned invalid IP",
						"method", "dns",
						"server", src.ServerAddr,
						"source", src.Name,
					)
				}
				return
			}
			if logger != nil {
				logger.Info("resolver endpoint succeeded",
					"method", "dns",
					"server", src.ServerAddr,
					"source", src.Name,
					"ip", ip.Unmap().String(),
					"asn", src.ASN,
				)
			}

			mu.Lock()
			results = append(results, batchResult{
				serverAddr: "dns:" + src.Name,
				ip:         ip.Unmap(),
				asn:        src.ASN,
			})
			mu.Unlock()
		}(src)
	}

	wg.Wait()
	return results
}

// loadServers loads the server list from the config.
func loadServers(cfg Config) ([]serverlist.Server, error) {
	servers := stunServers()
	if cfg.Servers != nil {
		return serverlist.MergeUnique(servers, cfg.Servers), nil
	}
	if cfg.ServerListPath == "" {
		return servers, nil
	}
	loaded, err := serverlist.Load(cfg.ServerListPath)
	if err != nil {
		return nil, fmt.Errorf("resolver: %w", err)
	}
	return serverlist.MergeUnique(servers, loaded), nil
}
