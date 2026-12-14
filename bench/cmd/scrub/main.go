// Command scrub copies the committable, known-safe artifacts out of an engine
// run directory into a results tree and fails loud if a copied file still
// contains a secret.
//
// Usage:
//
//	scrub -src runs/<id> [-dest bench/results] [-id <name>] [-include-pocs]
//
// By default it copies only run.json, findings.sarif and report.md, and never
// proxy.jsonl, trace/, .env or pocs/. It exits non-zero (committing nothing) if
// any copied file contains an sk-or- OpenRouter key or another known secret.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/hoangharry-tm/ZeroTrust.sh/bench/scrub"
)

func main() {
	src := flag.String("src", "", "engine run directory to scrub (required)")
	dest := flag.String("dest", "bench/results", "results root to copy allowlisted artifacts into")
	id := flag.String("id", "", "destination subdirectory name (default: run.json run_id, else src base)")
	includePOCs := flag.Bool("include-pocs", false, "also copy pocs/*.json (off by default; PoCs may carry creds)")
	flag.Parse()

	if *src == "" {
		fmt.Fprintln(os.Stderr, "scrub: -src is required")
		os.Exit(2)
	}

	res, err := scrub.Scrub(scrub.Options{
		SrcDir:      *src,
		DestRoot:    *dest,
		ID:          *id,
		IncludePOCs: *includePOCs,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "scrub:", err)
		os.Exit(1)
	}

	fmt.Printf("scrubbed into %s\n", res.DestDir)
	fmt.Printf("  copied:  %v\n", res.Copied)
	if len(res.Skipped) > 0 {
		fmt.Printf("  skipped (sensitive, by design): %v\n", res.Skipped)
	}
}
