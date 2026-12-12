package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// osvConfig is passed with --config so osv-scanner ignores any
// osv-scanner.toml in the scanned tree, whose IgnoredVulns could hide
// findings.
const osvConfig = "# ZeroTrust.sh: overrides any osv-scanner.toml in the scanned tree.\n"

// osvScanner reports known-vulnerable dependencies from the tree's lockfiles
// and manifests. It queries the OSV and deps.dev APIs, so it needs network
// access from the host (never from the sandbox).
type osvScanner struct{ path string }

func (osvScanner) name() string { return "osv-scanner" }

func (g osvScanner) run(ctx context.Context, srcDir string) (findings, error) {
	bin, err := toolOSV.resolve(ctx, g.path)
	if err != nil {
		return findings{}, err
	}
	work, err := os.MkdirTemp("", "zt-osv-*")
	if err != nil {
		return findings{}, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	cfg := filepath.Join(work, "osv-scanner.toml")
	if err := os.WriteFile(cfg, []byte(osvConfig), 0o600); err != nil {
		return findings{}, err
	}

	// Exit 0 = nothing found, 1 = vulnerabilities found; anything else is an
	// error. --no-call-analysis=all because call analysis builds the target
	// (Rust build scripts, Go package loading), and recon never executes
	// target code.
	out, err := runTool(ctx, work, bin, []int{0, 1},
		"scan", "source",
		"--recursive",
		"--format", "json",
		"--config", cfg,
		"--no-call-analysis=all",
		"--allow-no-lockfiles",
		"--verbosity", "error",
		srcDir,
	)
	if err != nil {
		return findings{}, err
	}
	return parseOSV(out, srcDir)
}

// osvOutput is the subset of osv-scanner v2's JSON report that recon reads.
type osvOutput struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Groups []struct {
				IDs     []string `json:"ids"`
				Aliases []string `json:"aliases"`
			} `json:"groups"`
			Vulnerabilities []struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
			} `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

// parseOSV maps an osv-scanner report to dependency signals: one per
// vulnerability group (osv-scanner's set of alias IDs for one issue), located
// at the lockfile that pins the package.
func parseOSV(out []byte, srcDir string) (findings, error) {
	var rep osvOutput
	if err := json.Unmarshal(out, &rep); err != nil {
		return findings{}, fmt.Errorf("decode osv-scanner report: %w", err)
	}
	var f findings
	for _, res := range rep.Results {
		loc := core.Location{File: relPath(srcDir, res.Source.Path)}
		for _, p := range res.Packages {
			summaries := make(map[string]string, len(p.Vulnerabilities))
			for _, v := range p.Vulnerabilities {
				summaries[v.ID] = v.Summary
			}
			pkg := fmt.Sprintf("%s %s@%s", p.Package.Ecosystem, p.Package.Name, p.Package.Version)
			for _, g := range p.Groups {
				if len(g.IDs) == 0 {
					continue
				}
				msg := pkg
				if s := summaries[g.IDs[0]]; s != "" {
					msg += ": " + s
				}
				if cves := cveAliases(g.Aliases); len(cves) > 0 {
					msg += " [" + strings.Join(cves, ", ") + "]"
				}
				f.signals = append(f.signals, signal{ScannerSignal: core.ScannerSignal{
					Tool:     "osv-scanner",
					RuleID:   g.IDs[0],
					Message:  msg,
					Location: loc,
				}})
			}
		}
	}
	return f, nil
}

func cveAliases(aliases []string) []string {
	var out []string
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			out = append(out, a)
		}
	}
	return out
}
