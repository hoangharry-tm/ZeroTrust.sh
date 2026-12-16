// Command score reads completed ZeroTrust.sh run directories and emits a
// benchmark result: a JSON blob and a human-readable Markdown report.
//
// Usage:
//
//	score -manifest bench/manifest.json [-ledger ledger.json] [-json out.json] [-md out.md]
//	score -scan runs/ [-ledger ledger.json] [-json out.json] [-md out.md]
//	score ... -groundtruth private/groundtruth.json   (repeatable)
//
// -groundtruth (or "ground_truth_files" in the manifest) loads external
// ground-truth files that augment the committed targets; use it for a private
// corpus whose routes must not live in tracked source. A name that collides with
// a committed target is an error. Those profiles are left out of the results
// JSON "ground_truth" echo unless -include-external-groundtruth is set.
//
// A manifest is the reliable source of each run's (model, target, context_mode,
// round); -scan infers those from directory names instead. With neither -json
// nor -md, the Markdown report is written to stdout.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/bench/score"
)

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "score:", err)
		os.Exit(1)
	}
}

func run() error {
	manifestPath := flag.String("manifest", "", "path to a manifest JSON describing the runs to score")
	scanDir := flag.String("scan", "", "scan a directory for run.json files, inferring cell metadata from paths")
	ledgerPath := flag.String("ledger", "", "optional JSON mapping run id/dir/cell to REAL usd spend")
	jsonOut := flag.String("json", "", "write the JSON results blob to this path")
	mdOut := flag.String("md", "", "write the Markdown report to this path (default: stdout)")
	var gtFiles stringList
	includeExt := flag.Bool("include-external-groundtruth", false, "echo external ground-truth profiles into the results JSON (private debugging only; default omits them)")
	flag.Var(&gtFiles, "groundtruth", "external ground-truth JSON that augments the committed targets (repeatable)")
	flag.Parse()

	if (*manifestPath == "") == (*scanDir == "") {
		return fmt.Errorf("provide exactly one of -manifest or -scan")
	}

	var inputs []score.RunInput
	var ledger map[string]float64
	var manifest *score.Manifest

	paths := append([]string(nil), gtFiles...)
	if *manifestPath != "" {
		m, err := score.LoadManifest(*manifestPath)
		if err != nil {
			return err
		}
		manifest = m
		paths = append(m.GroundTruthPaths(filepath.Dir(*manifestPath)), paths...)
	}
	targets, err := score.LoadTargets(score.DefaultTargets, paths...)
	if err != nil {
		return err
	}

	switch {
	case manifest != nil:
		in, err := score.InputsFromManifestIn(targets, manifest, filepath.Dir(*manifestPath))
		if err != nil {
			return err
		}
		inputs = in
		ledger = manifest.Ledger
	case *scanDir != "":
		in, err := score.ScanInputsIn(targets, *scanDir)
		if err != nil {
			return err
		}
		inputs = in
	}

	if *ledgerPath != "" {
		led, err := score.LoadLedger(*ledgerPath)
		if err != nil {
			return err
		}
		if ledger == nil {
			ledger = map[string]float64{}
		}
		for k, v := range led {
			ledger[k] = v // -ledger overrides manifest ledger on conflict
		}
	}

	if len(inputs) == 0 {
		return fmt.Errorf("no runs found to score")
	}

	res := score.Score(score.ScoreOptions{Targets: targets, Ledger: ledger, IncludeExternalGroundTruth: *includeExt}, inputs)

	if *jsonOut != "" {
		f, err := os.Create(*jsonOut)
		if err != nil {
			return err
		}
		if err := score.WriteJSON(f, res); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "score: wrote JSON results to %s\n", *jsonOut)
	}

	if *mdOut != "" {
		f, err := os.Create(*mdOut)
		if err != nil {
			return err
		}
		if err := score.WriteMarkdown(f, res); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "score: wrote Markdown report to %s\n", *mdOut)
	} else if *jsonOut == "" {
		if err := score.WriteMarkdown(os.Stdout, res); err != nil {
			return err
		}
	}

	fmt.Fprintf(os.Stderr, "score: %d run(s) · false-report rate %.0f%% (%d FP / %d known-route confirmed, %d unexpected) · %d refutations\n",
		res.Overall.Runs, res.Overall.FalseReportRate*100,
		res.Overall.TotalFalsePositives, res.Overall.FRRDenominator, res.Overall.TotalUnexpected, res.Overall.Refutations)
	return nil
}
