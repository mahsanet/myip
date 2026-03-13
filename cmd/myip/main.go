// Command myip resolves the host's public IP address by querying STUN
// servers with ASN-spread batching and quorum voting.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/mahsanet/myip/quorum"
	"github.com/mahsanet/myip/resolver"
)

func main() {
	var (
		serverList  = flag.String("stunlist", "", "path to prepared NDJSON server list to add to the built-in STUN set")
		timeout     = flag.Duration("timeout", 5*time.Second, "global timeout")
		batchSize   = flag.Int("batch-size", 10, "STUN servers per batch")
		minASNs     = flag.Int("min-asns", 5, "minimum confirming ASNs")
		ratio       = flag.Float64("ratio", 0.80, "minimum agreement ratio")
		serverTmout = flag.Duration("server-timeout", 800*time.Millisecond, "per-server STUN query timeout")
		maxBatches  = flag.Int("max-batches", 50, "maximum number of batches")
		jsonOut     = flag.Bool("json", false, "output full result as JSON")
		verbose     = flag.Bool("verbose", false, "print per-batch progress to stderr")
	)

	flag.Parse()

	cfg := resolver.Config{
		ServerListPath:    *serverList,
		BatchSize:         *batchSize,
		MinConfirmingASNs: *minASNs,
		AgreementRatio:    *ratio,
		PerServerTimeout:  *serverTmout,
		GlobalTimeout:     *timeout,
		MaxBatches:        *maxBatches,
	}

	if *verbose {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		}))
	}

	res, err := resolver.Resolve(context.Background(), cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if *jsonOut {
		out := struct {
			IP             string `json:"ip"`
			Confidence     string `json:"confidence"`
			ConfirmingASNs int    `json:"confirming_asns"`
			TotalASNs      int    `json:"total_asns"`
			Ambiguous      bool   `json:"ambiguous"`
			RegionalBias   bool   `json:"regional_bias"`
			ServersQueried int    `json:"servers_queried"`
			ElapsedMs      int64  `json:"elapsed_ms"`
		}{
			IP:             res.IP.String(),
			Confidence:     res.Confidence.String(),
			ConfirmingASNs: res.ConfirmingASNs,
			TotalASNs:      res.TotalASNs,
			Ambiguous:      res.Ambiguous,
			RegionalBias:   res.RegionalBias,
			ServersQueried: res.ServersQueried,
			ElapsedMs:      res.Elapsed.Milliseconds(),
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding JSON: %v\n", err)
			os.Exit(1)
		}
	} else {
		fmt.Println(res.IP.String())
	}

	// Exit codes
	switch {
	case res.Confidence == quorum.Low:
		os.Exit(2)
	case res.Confidence == quorum.High || res.Confidence == quorum.Medium:
		os.Exit(0)
	}
}
