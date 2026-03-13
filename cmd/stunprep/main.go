// Command stunprep prepares a STUN server list by enriching a plain text
// file of STUN server addresses with ASN, country, and censorship-based tier data.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/mahsanet/myip/serverlist"
	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

var countryPaths = [][]any{
	{"country", "iso_code"},
	{"registered_country", "iso_code"},
	{"country_code"},
}

var asnPaths = [][]any{
	{"traits", "autonomous_system_number"},
	{"autonomous_system_number"},
	{"asn"},
}

func main() {
	var (
		inputFile  = flag.String("input", "", "path to plain text file of STUN servers (host:port per line, required)")
		outputFile = flag.String("output", "", "output file path (default: stdout)")
		mmdbPath   = flag.String("mmdb", "", "path to MaxMind MMDB file with ASN and country data (required)")
		workers    = flag.Int("workers", 20, "DNS resolution worker count")
		verbose    = flag.Bool("verbose", false, "log skipped entries to stderr")
	)

	flag.Parse()

	if *inputFile == "" || *mmdbPath == "" {
		fmt.Fprintln(os.Stderr, "error: -input and -mmdb are required")
		flag.Usage()
		os.Exit(1)
	}

	// Load MMDB database
	db, err := maxminddb.Open(*mmdbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading MMDB database: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	// Read input file
	entries, err := readInputFile(*inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading input: %v\n", err)
		os.Exit(1)
	}

	if *verbose {
		fmt.Fprintf(os.Stderr, "loaded %d STUN server entries\n", len(entries))
	}

	// Process entries with worker pool
	servers := processEntries(entries, db, *workers, *verbose)

	if *verbose {
		fmt.Fprintf(os.Stderr, "resolved %d servers\n", len(servers))
	}

	// Write output
	var out *os.File
	if *outputFile != "" {
		out, err = os.Create(*outputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating output: %v\n", err)
			os.Exit(1)
		}
		defer out.Close()
	} else {
		out = os.Stdout
	}

	if err := serverlist.Write(out, servers); err != nil {
		fmt.Fprintf(os.Stderr, "error writing output: %v\n", err)
		os.Exit(1)
	}
}

// readInputFile reads a plain text file of STUN server addresses.
func readInputFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entries = append(entries, line)
	}
	return entries, scanner.Err()
}

// work represents a single STUN server to process.
type work struct {
	addr string
}

// processEntries resolves DNS, looks up ASN/country, and assigns tiers
// using a bounded worker pool.
func processEntries(entries []string, db *maxminddb.Reader, workerCount int, verbose bool) []serverlist.Server {
	jobs := make(chan work, len(entries))
	for _, e := range entries {
		jobs <- work{addr: e}
	}
	close(jobs)

	var (
		mu      sync.Mutex
		servers []serverlist.Server
		wg      sync.WaitGroup
	)

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				srv, err := processEntry(j.addr, db)
				if err != nil {
					if verbose {
						fmt.Fprintf(os.Stderr, "skipping %s: %v\n", j.addr, err)
					}
					continue
				}
				mu.Lock()
				servers = append(servers, srv)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return servers
}

// processEntry handles a single STUN server entry.
func processEntry(addr string, db *maxminddb.Reader) (serverlist.Server, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Try adding default STUN port
		host = addr
		port = "3478"
		// Validate it's a reasonable hostname
		if strings.Contains(host, " ") {
			return serverlist.Server{}, fmt.Errorf("malformed address: %q", addr)
		}
	}

	// Resolve hostname to IP
	ips, err := net.LookupHost(host)
	if err != nil {
		return serverlist.Server{}, fmt.Errorf("DNS resolution failed: %w", err)
	}
	if len(ips) == 0 {
		return serverlist.Server{}, fmt.Errorf("no IPs resolved for %s", host)
	}

	ip, err := netip.ParseAddr(ips[0])
	if err != nil {
		return serverlist.Server{}, fmt.Errorf("invalid IP %q for %s: %w", ips[0], host, err)
	}

	result := db.Lookup(ip)
	if result.Err() != nil || !result.Found() {
		// Without country information, default to the non-blocklisted tier.
		return serverlist.Server{
			Addr:    net.JoinHostPort(host, port),
			ASN:     0,
			Country: "",
			Tier:    serverlist.Preferred,
		}, nil
	}

	var asn uint32
	for _, path := range asnPaths {
		if err := result.DecodePath(&asn, path...); err == nil && asn != 0 {
			break
		}
	}

	var country string
	for _, path := range countryPaths {
		if err := result.DecodePath(&country, path...); err == nil && country != "" {
			country = strings.ToUpper(strings.TrimSpace(country))
			if country != "" {
				break
			}
		}
	}

	tier := serverlist.TierForCountry(country)

	return serverlist.Server{
		Addr:    net.JoinHostPort(host, port),
		ASN:     asn,
		Country: country,
		Tier:    tier,
	}, nil
}
