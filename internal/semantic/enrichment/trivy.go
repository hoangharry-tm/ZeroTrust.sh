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

package enrichment

// trivy.go implements L3.1.T4 (Trivy CVE subprocess wrapper) and L3.1.T5
// (CVE auto-flag logic).
//
// Trivy is invoked as a subprocess with `fs` subcommand against the project
// root. It scans dependency manifests (go.sum, requirements.txt, pom.xml,
// package-lock.json, etc.) and emits a JSON report of known CVEs from the OSV,
// NVD, and GitHub Advisory databases.
//
// Source code never leaves the machine — Trivy operates entirely on manifests.
// In offline mode (--offline-scan --skip-db-update) all network calls are
// suppressed; Trivy uses its locally cached vulnerability DB.
//
// Auto-flag thresholds (L3.1.T5):
//
//	CVSS ≥ 9.0  → AutoFlagged, maps to SeverityBlock
//	CVSS 7.0–8.9 → AutoFlagged, maps to SeverityHigh
//	CVSS 4.0–6.9 → AutoFlagged, maps to SeverityMedium
//	CVSS < 4.0   → not auto-flagged (below threshold; CodeT5+ still classifies)

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/hoangharry-tm/zerotrust/internal/shared/config"
	"github.com/hoangharry-tm/zerotrust/internal/shared/finding"
)

// trivyFSResult is the top-level JSON structure returned by `trivy fs --format json`.
type trivyFSResult struct {
	Results []trivyResult `json:"Results"`
}

type trivyResult struct {
	// Target is the manifest file path (e.g. "go.sum", "requirements.txt").
	Target          string           `json:"Target"`
	Vulnerabilities []trivyVulnEntry `json:"Vulnerabilities"`
}

type trivyVulnEntry struct {
	VulnerabilityID  string    `json:"VulnerabilityID"`
	PkgName          string    `json:"PkgName"`
	InstalledVersion string    `json:"InstalledVersion"`
	FixedVersion     string    `json:"FixedVersion"`
	CVSS             trivyCVSS `json:"CVSS"`
}

// trivyCVSS holds per-source CVSS scores from the Trivy JSON output.
// We prefer nvd.V3Score, then ghsa, then the highest available.
type trivyCVSS struct {
	NVD  trivyCVSSEntry `json:"nvd"`
	Ghsa trivyCVSSEntry `json:"ghsa"`
}

type trivyCVSSEntry struct {
	V3Score float64 `json:"V3Score"`
}

// ErrTrivyDBNotInitialized is returned by RunTrivy when offline mode is
// requested but Trivy's vulnerability database has never been downloaded.
// Callers should either re-run without offline mode to bootstrap the DB, or
// skip CVE enrichment and log a warning.
var ErrTrivyDBNotInitialized = errors.New("trivy: vulnerability DB not initialised; run once without --offline-scan to bootstrap")

// trivyDBNotInitMsg is the exact substring Trivy emits to stderr on first-run
// with --skip-db-update. String inspection is confined to this constant and
// the single call site in runTrivy that converts it to ErrTrivyDBNotInitialized.
const trivyDBNotInitMsg = "--skip-db-update cannot be specified on the first run"

// manifestFilenames are the dependency-manifest filenames findManifestRoot
// looks for. Non-exhaustive by design — covers the common ecosystems.
var manifestFilenames = []string{
	// Go
	"go.mod", "go.sum",
	// Java
	"pom.xml", "build.gradle", "build.gradle.kts",
	// Python
	"requirements.txt", "Pipfile", "Pipfile.lock", "pyproject.toml",
	// JS/Node
	"package.json", "package-lock.json", "yarn.lock",
	// Rust
	"Cargo.toml",
}

// dirHasManifest reports whether dir directly contains any recognized
// dependency-manifest file.
func dirHasManifest(dir string) bool {
	for _, name := range manifestFilenames {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// findManifestRoot searches upward from projectRoot for the nearest ancestor
// directory containing a recognizable dependency manifest (go.sum, pom.xml,
// package.json, etc.).
//
// Rationale: `trivy fs` only finds CVEs for manifests that live within the
// directory tree it is pointed at. When projectRoot is a subdirectory of a
// larger module/repo (e.g. scanning "myrepo/pkg/api" when go.sum lives at
// "myrepo/go.sum"), trivy silently finds nothing — indistinguishable from a
// clean scan. Walking up to the manifest lets us scan the directory that
// actually has dependency data.
//
// The walk is capped at 15 parent directories and stops early at a
// filesystem root or the first ancestor containing a ".git" directory — a
// ".git" is a reasonable heuristic for "this is the repo boundary, stop
// searching further up" (walking past the repo root into unrelated parent
// directories on disk would be surprising and could pick up an unrelated
// manifest).
//
// If projectRoot itself has a manifest, it is returned unchanged (no walk
// needed). If no manifest is found anywhere in the bounded walk, projectRoot
// is returned unchanged as the final fallback — today's behavior — but the
// caller logs a WARN so the "0 CVEs" result is no longer silently
// indistinguishable from "nothing vulnerable."
func findManifestRoot(projectRoot string) string {
	const maxLevels = 15

	if dirHasManifest(projectRoot) {
		return projectRoot
	}

	dir := projectRoot
	for range maxLevels {
		parent := filepath.Dir(dir)
		if parent == dir {
			// Reached filesystem root.
			break
		}
		if dirHasManifest(parent) {
			slog.Info(
				"trivy: manifest root differs from scan target",
				slog.String("scan_target", projectRoot),
				slog.String("manifest_root", parent),
			)
			return parent
		}
		if _, err := os.Stat(filepath.Join(parent, ".git")); err == nil {
			// parent is a repo boundary with no manifest anywhere in
			// [projectRoot, parent] — stop climbing further.
			break
		}
		dir = parent
	}

	slog.Warn(
		"trivy: no dependency manifest found in project root or any ancestor — CVE enrichment will find nothing",
		slog.String("project_root", projectRoot),
	)
	return projectRoot
}

// RunTrivy executes the Trivy binary against projectRoot and returns all CVE
// matches keyed by lowercase package name.
//
// Returns ErrTrivyDBNotInitialized when offlineMode is true but the local
// vulnerability database has not been bootstrapped yet. The caller should
// re-run without offline mode once to initialise the DB.
func (e *Enricher) RunTrivy(ctx context.Context, projectRoot string) (map[string][]CVEMatch, error) {
	scanRoot := findManifestRoot(projectRoot)
	slog.Debug("running trivy", slog.String("project_root", projectRoot), slog.String("scan_root", scanRoot), slog.Bool("offline", e.offlineMode))
	args := []string{"fs", "--format", "json", "--quiet"}
	if e.offlineMode {
		args = append(args, "--offline-scan", "--skip-db-update")
	}
	args = append(args, scanRoot)

	cmd := exec.CommandContext(ctx, e.trivyPath, args...) //nolint:gosec // binary path from config
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if stdout.Len() == 0 {
			if strings.Contains(stderr.String(), trivyDBNotInitMsg) {
				slog.Warn("trivy DB not initialised; run once without --offline-scan")
				return nil, ErrTrivyDBNotInitialized
			}
			slog.Error("trivy run failed", "err", err)
			return nil, fmt.Errorf("trivy: run failed: %w\nstderr: %s", err, stderr.String())
		}
		// Trivy exits 1 when vulnerabilities are found — non-zero with JSON output
		// is the CVE-found case; fall through to parse.
	}

	result, err := parseTrivyOutput(stdout.Bytes())
	if err != nil {
		slog.Error("trivy output parse failed", "err", err)
		return nil, err
	}
	slog.Info("trivy scan complete", slog.Int("packages_with_cves", len(result)))
	return result, nil
}

// parseTrivyOutput decodes Trivy JSON and returns CVE matches keyed by package name.
func parseTrivyOutput(data []byte) (map[string][]CVEMatch, error) {
	if len(data) == 0 {
		return make(map[string][]CVEMatch), nil
	}

	var report trivyFSResult
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("trivy: parse JSON: %w", err)
	}

	out := make(map[string][]CVEMatch)
	for _, result := range report.Results {
		for _, vuln := range result.Vulnerabilities {
			cvss := bestCVSS(vuln.CVSS)
			match := CVEMatch{
				CVE:     vuln.VulnerabilityID,
				CVSS:    cvss,
				Package: vuln.PkgName,
				Version: vuln.InstalledVersion,
				FixedIn: vuln.FixedVersion,
			}
			fullKey := strings.ToLower(vuln.PkgName)
			out[fullKey] = append(out[fullKey], match)
			shortKey := fullKey
			if i := strings.LastIndexAny(fullKey, ":/"); i >= 0 {
				shortKey = fullKey[i+1:]
			}
			if shortKey != fullKey {
				out[shortKey] = append(out[shortKey], match)
			}
		}
	}
	for k, v := range out {
		slog.Debug(
			"enrichment: trivy_pkg_indexed",
			"key", k,
			"cve_count", len(v),
		)
	}
	return out, nil
}

// bestCVSS returns the highest-confidence CVSS v3 score from the trivy CVSS block.
// NVD is preferred; GitHub Advisory is used as fallback.
func bestCVSS(c trivyCVSS) float64 {
	if c.NVD.V3Score > 0 {
		return c.NVD.V3Score
	}
	return c.Ghsa.V3Score
}

// AutoFlagSeverity maps a CVSS score to the SSVC-inspired SeverityLabel for a
// CVE auto-flagged surface. Surfaces below tuning.AutoFlagCVSS are not auto-flagged
// and this function should not be called for them.
//
// Mapping (L3.1.T5):
//
//	≥ 9.0 → SeverityBlock
//	7.0–8.9 → SeverityHigh
//	4.0–6.9 → SeverityMedium  (below threshold — included for completeness)
//	< 4.0   → SeverityLow     (below threshold — included for completeness)
func AutoFlagSeverity(cvss float64) finding.SeverityLabel {
	switch {
	case cvss >= 9.0:
		return finding.SeverityBlock
	case cvss >= 7.0:
		return finding.SeverityHigh
	case cvss >= 4.0:
		return finding.SeverityMedium
	default:
		return finding.SeverityLow
	}
}

// pkgTokenIndex maps a lowercase token (an alnum run extracted from a
// package key) to the set of cvesByPkg keys containing that token. It lets
// ApplyCVEMatches turn "is any package fuzzily related to this surface"
// from an O(P) scan into an O(1) index probe plus a scan bounded to the
// small candidate set sharing a token, instead of the full package universe.
type pkgTokenIndex map[string][]string

// tokenize splits s on runs of non-alphanumeric characters, returning the
// lowercase alnum tokens. Used both to index cvesByPkg keys and to extract
// candidate tokens from a surface's path/code.
func tokenize(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

// buildPkgTokenIndex builds the token index once per ApplyCVEMatches call
// (O(P) total, not per-surface) so every surface's fuzzy fallback can probe
// it in O(1) per token instead of scanning all of cvesByPkg.
func buildPkgTokenIndex(cvesByPkg map[string][]CVEMatch) pkgTokenIndex {
	idx := make(pkgTokenIndex)
	for pkg := range cvesByPkg {
		for _, tok := range tokenize(pkg) {
			if len(tok) < 3 {
				continue
			}
			idx[tok] = append(idx[tok], pkg)
		}
	}
	return idx
}

// collectCVEMatches matches a set of candidate strings (path segments,
// function name, code tokens — whatever the caller wants matched) against
// cvesByPkg, appending newly-seen CVEs into matches/seen.
//
// Strategy (in order, cheapest first):
//  1. Direct map lookup: cvesByPkg already indexes both the full qualified
//     package name and the shortened "artifact" name (see
//     parseTrivyOutput). Most surfaces resolve here in O(1) per candidate.
//  2. Bounded fuzzy fallback: for candidates with no direct hit, look up
//     the token index to get the small set of package keys sharing at
//     least one exact token with the candidate, and only substring-match
//     against that bounded set — never the full package universe.
func collectCVEMatches(candidates []string, cvesByPkg map[string][]CVEMatch, tokenIdx pkgTokenIndex, minLen int, matches *[]CVEMatch, seen map[string]struct{}) {
	appendCVEs := func(cves []CVEMatch) {
		for _, cve := range cves {
			if _, already := seen[cve.CVE]; !already {
				*matches = append(*matches, cve)
				seen[cve.CVE] = struct{}{}
			}
		}
	}

	fuzzyCandidatesSeen := make(map[string]struct{})
	for _, cand := range candidates {
		if len(cand) < minLen {
			continue
		}

		// 1. Direct map lookup — O(1), covers the common exact/short-key case.
		if cves, ok := cvesByPkg[cand]; ok {
			appendCVEs(cves)
			continue
		}

		// 2. Bounded fallback: only consider packages sharing an exact
		// token with this candidate (via the precomputed index), not the
		// full package universe.
		for _, tok := range tokenize(cand) {
			for _, pkg := range tokenIdx[tok] {
				if _, already := fuzzyCandidatesSeen[pkg]; already {
					continue
				}
				fuzzyCandidatesSeen[pkg] = struct{}{}

				artifact := pkg
				if i := strings.LastIndex(pkg, ":"); i >= 0 {
					artifact = pkg[i+1:]
				}
				if len(pkg) >= 40 || strings.Contains(pkg, ":") {
					// Skip long fully-qualified coordinates in the fuzzy
					// fallback — they rarely appear verbatim in source and
					// the artifact-name check above already covers them.
					continue
				}
				if strings.Contains(cand, artifact) || strings.Contains(artifact, cand) || strings.Contains(cand, pkg) {
					appendCVEs(cvesByPkg[pkg])
				}
			}
		}
	}
}

// ApplyCVEMatches enriches a surface slice with CVE data from a Trivy result map
// and sets AutoFlagged on surfaces whose highest CVSS score is ≥ tuning.AutoFlagCVSS.
//
// The match is by package name: a surface is matched to a CVE when the surface's
// source file is in a module directory that contains the vulnerable package
// (best-effort heuristic; exact module→CVE mapping requires Joern and is done
// in the full Enrich implementation).
//
// Matching strategy: cvesByPkg (built by parseTrivyOutput) is already a hash
// index keyed by both the full qualified package name and a shortened
// "artifact" name. Rather than scanning every entry in cvesByPkg for every
// surface (O(surfaces × packages)), each surface's extracted tokens are
// looked up directly against that index — O(1) per token in the common
// case — with a fallback limited to packages sharing an exact token with
// the surface (see collectCVEMatches), not the full package universe.
//
// Parameters:
//   - surfaces: the EnrichedSurface slice to mutate in-place.
//   - cvesByPkg: the map returned by RunTrivy.
func ApplyCVEMatches(surfaces []EnrichedSurface, cvesByPkg map[string][]CVEMatch) {
	slog.Debug(
		"enrichment: cve_apply",
		"pkg_count", len(cvesByPkg),
		"surface_count", len(surfaces),
	)

	tokenIdx := buildPkgTokenIndex(cvesByPkg)

	for i := range surfaces {
		s := &surfaces[i]
		dir := strings.ToLower(filepath.Dir(s.File))
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(s.File), filepath.Ext(s.File)))
		fnLower := strings.ToLower(s.FunctionName)

		var parts []string
		parts = append(parts, strings.FieldsFunc(dir, func(r rune) bool {
			return r == '/' || r == '\\' || r == '.'
		})...)
		parts = append(parts, base)
		if fnLower != "" {
			parts = append(parts, fnLower)
		}

		var matches []CVEMatch
		seen := make(map[string]struct{})
		collectCVEMatches(parts, cvesByPkg, tokenIdx, 4, &matches, seen)

		// Fallback: attempt to read file content when Code is empty.
		codeForScan := s.Code
		if codeForScan == "" && s.File != "" {
			if content, err := os.ReadFile(s.File); err == nil {
				codeForScan = string(content[:min(len(content), 4096)])
			}
		}

		// Fallback: if surface code directly references a package (full or
		// short) name, match it. Tokenize the code so each token is a
		// direct O(1) map probe against cvesByPkg instead of scanning every
		// package for every surface.
		codeLower := strings.ToLower(codeForScan)
		collectCVEMatches(tokenize(codeLower), cvesByPkg, tokenIdx, 1, &matches, seen)

		slog.Debug(
			"enrichment: cve_surface_result",
			"surface_id", s.ID,
			"file", s.File,
			"code_len", len(s.Code),
			"code_for_scan_len", len(codeForScan),
			"matches", len(matches),
		)

		if len(matches) == 0 {
			continue
		}

		// Sort by descending CVSS.
		sortCVEMatches(matches)
		s.CVEMatches = matches

		if matches[0].CVSS >= config.C.AutoFlagCVSS {
			s.AutoFlagged = true
		}
	}
}

// sortCVEMatches sorts a CVEMatch slice by descending CVSS score in-place.
// Uses insertion sort — CVE lists per surface are typically tiny (< 10 items).
func sortCVEMatches(matches []CVEMatch) {
	for i := 1; i < len(matches); i++ {
		for j := i; j > 0 && matches[j].CVSS > matches[j-1].CVSS; j-- {
			matches[j], matches[j-1] = matches[j-1], matches[j]
		}
	}
}
