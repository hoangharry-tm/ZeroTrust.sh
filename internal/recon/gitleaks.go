package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// gitleaks reports hard-coded secrets in the working tree (not git history).
type gitleaks struct{ path string }

// gitleaksConfig is passed with --config so gitleaks uses its built-in rules
// and never a .gitleaks.toml from the scanned tree, whose allowlist could
// hide findings. A .gitleaksignore in the tree is still honoured: gitleaks
// offers no way to disable it (--gitleaks-ignore-path adds a location, it
// does not replace the target's).
const gitleaksConfig = "[extend]\nuseDefault = true\n"

func (gitleaks) name() string { return "gitleaks" }

func (g gitleaks) run(ctx context.Context, srcDir string) (findings, error) {
	bin, err := toolGitleaks.resolve(ctx, g.path)
	if err != nil {
		return findings{}, err
	}
	work, err := os.MkdirTemp("", "zt-gitleaks-*")
	if err != nil {
		return findings{}, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	cfg := filepath.Join(work, "gitleaks.toml")
	if err := os.WriteFile(cfg, []byte(gitleaksConfig), 0o600); err != nil {
		return findings{}, err
	}

	// --redact keeps secret values out of the report entirely, so they never
	// enter this process, the pack, or logs; only rule and location are kept.
	// --exit-code 0 makes "leaks found" a success, so any non-zero exit is a
	// real error. `dir` scans files and never runs git.
	out, err := runTool(ctx, work, bin, []int{0},
		"dir",
		"--config", cfg,
		"--no-banner", "--no-color",
		"--redact",
		"--log-level", "error",
		"--exit-code", "0",
		"--max-target-megabytes", "10",
		"--report-format", "json",
		"--report-path", "-",
		srcDir,
	)
	if err != nil {
		return findings{}, err
	}
	return parseGitleaks(out, srcDir)
}

// glFinding is the subset of a gitleaks JSON finding that recon reads. The
// Secret and Match fields are deliberately not decoded.
type glFinding struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
}

// parseGitleaks maps a gitleaks JSON report to secret signals.
func parseGitleaks(out []byte, srcDir string) (findings, error) {
	var rep []glFinding
	if err := json.Unmarshal(out, &rep); err != nil {
		return findings{}, fmt.Errorf("decode gitleaks report: %w", err)
	}
	var f findings
	for _, g := range rep {
		f.signals = append(f.signals, signal{ScannerSignal: core.ScannerSignal{
			Tool:     "gitleaks",
			RuleID:   g.RuleID,
			Message:  g.Description,
			Location: core.Location{File: relPath(srcDir, g.File), Line: g.StartLine},
		}})
	}
	return f, nil
}
