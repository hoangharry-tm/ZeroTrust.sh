// Copyright 2026 Minh Hoang Ton
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Command goldscore is the golden-set regression benchmark for the pinned
// real-CVE corpora under benchmark/data/. Where the sibling `score` command
// scores the OWASP Benchmark's own machine-readable ground truth, this command
// scores each corpus against benchmark/data/goldenset.json — a checked-in map
// from corpus name to the specific, named CVE it was pinned for (expected CWE +
// file + function/line).
//
// It does NOT run any scan; it reads whatever findings are already persisted in
// Postgres for a given project_id and reports, per expected finding, whether a
// matching (CWE + file basename, non-suppressed) finding exists — PASS / MISSING
// — plus an aggregate recall. This is the go-test equivalent for scan quality:
// run a scan, then run this to get an immediate regression signal.
//
// Matching rationale: the findings table stores file paths at inconsistent
// roots (some relative to a package subdir, some absolute) and normalizes some
// line numbers, so the hard match gate is CWE number + file basename. The
// expected `function`/`line` are printed for traceability and an informational
// line-proximity note, never as a pass gate.
//
// Usage:
//
//	# score one corpus's known CVE against a specific persisted run:
//	go run ./benchmark/cmd/goldscore \
//	    -db "postgres://zerotrust:zerotrust@localhost:5544/zerotrust?sslmode=disable" \
//	    -golden benchmark/data/goldenset.json \
//	    -corpus grafana-v8.3.0-CVE-2021-43798 \
//	    -project test-scan-pkgapi-fixed2
//
//	# list every corpus and its verification status:
//	go run ./benchmark/cmd/goldscore -golden benchmark/data/goldenset.json -list
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// goldenSet is the top-level checked-in ground-truth document.
type goldenSet struct {
	Corpora []corpus `json:"corpora"`
}

// corpus is one pinned benchmark project and its expected findings.
type corpus struct {
	Name     string     `json:"name"`
	CVE      string     `json:"cve"`
	Verified bool       `json:"verified"`
	Expected []expected `json:"expected"`
}

// expected is one known vulnerability location a correct scan must flag.
type expected struct {
	CWE      string `json:"cwe"`
	File     string `json:"file"`
	Function string `json:"function"`
	Line     int    `json:"line"`
	Note     string `json:"note"`
}

// findingRow is the subset of a persisted findings row the scorer needs.
type findingRow struct {
	filePath  string
	cwe       string
	lineStart int
	severity  string
}

var cweNumRE = regexp.MustCompile(`CWE-(\d+)`)

func cweNum(s string) (int, bool) {
	m := cweNumRE.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

func main() {
	dbDSN := flag.String("db", "postgres://zerotrust:zerotrust@localhost:5544/zerotrust?sslmode=disable", "Postgres DSN")
	goldenPath := flag.String("golden", "benchmark/data/goldenset.json", "path to the golden-set ground-truth JSON")
	corpusName := flag.String("corpus", "", "corpus name to score (must match a golden-set entry)")
	projectID := flag.String("project", "", "project_id in the findings table whose scan results to score")
	list := flag.Bool("list", false, "list all corpora and their verification status, then exit")
	flag.Parse()

	gs, err := loadGolden(*goldenPath)
	if err != nil {
		log.Fatalf("loading golden set: %v", err)
	}

	if *list {
		listCorpora(gs)
		return
	}

	if *corpusName == "" || *projectID == "" {
		log.Fatalf("both -corpus and -project are required (or use -list); see -h")
	}

	var target *corpus
	for i := range gs.Corpora {
		if gs.Corpora[i].Name == *corpusName {
			target = &gs.Corpora[i]
			break
		}
	}
	if target == nil {
		log.Fatalf("corpus %q not found in golden set %s", *corpusName, *goldenPath)
	}
	if len(target.Expected) == 0 {
		fmt.Printf("corpus %q is UNVERIFIED (no ground-truth entries populated) — nothing to score.\n", target.Name)
		return
	}

	findings, err := loadFindings(*dbDSN, *projectID)
	if err != nil {
		log.Fatalf("loading findings for project %q: %v", *projectID, err)
	}

	scoreCorpus(*target, *projectID, findings)
}

func loadGolden(p string) (goldenSet, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return goldenSet{}, err
	}
	var gs goldenSet
	if err := json.Unmarshal(b, &gs); err != nil {
		return goldenSet{}, err
	}
	return gs, nil
}

func loadFindings(dsn, projectID string) ([]findingRow, error) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	defer pool.Close()

	rows, err := pool.Query(ctx,
		`select file_path, cwe, line_start, severity from findings where project_id = $1`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []findingRow
	for rows.Next() {
		var f findingRow
		if err := rows.Scan(&f.filePath, &f.cwe, &f.lineStart, &f.severity); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// scoreCorpus reports PASS/MISSING for each expected finding and an aggregate
// recall for the corpus.
func scoreCorpus(c corpus, projectID string, findings []findingRow) {
	fmt.Printf("=== golden-set scoring: %s (%s) ===\n", c.Name, c.CVE)
	fmt.Printf("project_id=%s  persisted findings=%d\n\n", projectID, len(findings))

	found := 0
	for _, e := range c.Expected {
		wantCWE, ok := cweNum(e.CWE)
		match, matchedRow := findMatch(e, wantCWE, ok, findings)
		if match {
			found++
			prox := ""
			if e.Line > 0 && matchedRow.lineStart > 0 {
				prox = fmt.Sprintf("  (expected ~L%d, matched L%d)", e.Line, matchedRow.lineStart)
			}
			fmt.Printf("  PASS     %-8s %s :: %s%s\n", e.CWE, e.File, e.Function, prox)
		} else {
			fmt.Printf("  MISSING  %-8s %s :: %s  (line ~%d)\n", e.CWE, e.File, e.Function, e.Line)
		}
	}

	recall := 0.0
	if len(c.Expected) > 0 {
		recall = float64(found) / float64(len(c.Expected))
	}
	status := "FAIL"
	if found == len(c.Expected) {
		status = "PASS"
	}
	fmt.Printf("\n%s: %d/%d expected findings detected — recall=%.3f\n", status, found, len(c.Expected), recall)
	if status != "PASS" {
		os.Exit(1)
	}
}

// findMatch returns whether any non-suppressed finding matches the expected
// entry on CWE number + file basename, and the matched row (for proximity).
func findMatch(e expected, wantCWE int, cweParsed bool, findings []findingRow) (bool, findingRow) {
	wantBase := path.Base(e.File)
	for _, f := range findings {
		if strings.EqualFold(f.severity, "SUPPRESSED") {
			continue
		}
		if cweParsed {
			gotCWE, ok := cweNum(f.cwe)
			if !ok || gotCWE != wantCWE {
				continue
			}
		}
		if path.Base(f.filePath) == wantBase {
			return true, f
		}
	}
	return false, findingRow{}
}

func listCorpora(gs goldenSet) {
	fmt.Printf("%-38s %-10s %s\n", "corpus", "verified", "expected-findings")
	for _, c := range gs.Corpora {
		fmt.Printf("%-38s %-10t %d\n", c.Name, c.Verified, len(c.Expected))
	}
}
