package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// gitleaks reports hard-coded secrets in the working tree (not git history).
type gitleaks struct{}

func (gitleaks) name() string { return "gitleaks" }

func (gitleaks) run(ctx context.Context, srcDir string) (findings, error) {
	bin, err := toolGitleaks.locate(ctx)
	if err != nil {
		return findings{}, err
	}
	work, err := os.MkdirTemp("", "zt-gitleaks-*")
	if err != nil {
		return findings{}, err
	}
	defer func() { _ = os.RemoveAll(work) }()

	// --redact keeps secret values out of the report entirely, so they never
	// enter this process, the pack, or logs; only rule and location are kept.
	// --exit-code 0 makes "leaks found" a success, so any non-zero exit is a
	// real error. `dir` scans files and never runs git.
	out, err := runTool(ctx, work, bin, []int{0},
		"dir",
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
