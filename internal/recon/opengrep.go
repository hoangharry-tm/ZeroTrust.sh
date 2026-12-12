package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// openGrep runs the owned taint rules (rules/opengrep) with intra- and
// inter-file taint analysis, which needs opengrep >= 2.0.
type openGrep struct{}

func (openGrep) name() string { return "opengrep" }

func (openGrep) run(ctx context.Context, srcDir string) (findings, error) {
	bin, err := toolOpenGrep.locate(ctx)
	if err != nil {
		return findings{}, err
	}
	work, err := os.MkdirTemp("", "zt-opengrep-*")
	if err != nil {
		return findings{}, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	rules, err := writeRules(work, "rules/opengrep")
	if err != nil {
		return findings{}, err
	}

	out, err := runTool(ctx, work, bin, []int{0},
		"scan",
		"--config", rules,
		"--json", "--quiet",
		"--disable-version-check",
		"--taint-intrafile",
		"--enable-interfile",
		"--dataflow-traces",
		// Third-party code, normally untracked anyway. When the target is a
		// git repo opengrep lists files with `git ls-files`; toolEnv keeps the
		// repo's .git/config from running a command through core.fsmonitor.
		"--exclude=node_modules", "--exclude=vendor", "--exclude=.venv", "--exclude=venv",
		srcDir,
	)
	if err != nil {
		return findings{}, err
	}
	return parseOpenGrep(out, srcDir)
}

// ogOutput is the subset of opengrep's (semgrep-compatible) JSON report that
// recon reads.
type ogOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Message  string `json:"message"`
			Metadata struct {
				Class string `json:"zt_class"`
				CWE   string `json:"cwe"`
			} `json:"metadata"`
			DataflowTrace *struct {
				TaintSource json.RawMessage `json:"taint_source"`
			} `json:"dataflow_trace"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Level   string `json:"level"`
		Message string `json:"message"`
	} `json:"errors"`
}

// parseOpenGrep maps an opengrep JSON report to classified signals. Errors the
// report lists at level "error" (a rule or file opengrep could not analyse)
// become one gap: the run is usable but incomplete.
func parseOpenGrep(out []byte, srcDir string) (findings, error) {
	var rep ogOutput
	if err := json.Unmarshal(out, &rep); err != nil {
		return findings{}, fmt.Errorf("decode opengrep report: %w", err)
	}
	var f findings
	for _, r := range rep.Results {
		msg := r.Extra.Message
		if cwe := r.Extra.Metadata.CWE; cwe != "" {
			msg += " (" + cwe + ")"
		}
		s := signal{ScannerSignal: core.ScannerSignal{
			Tool:     "opengrep",
			RuleID:   ruleName(r.CheckID),
			Message:  msg,
			Location: core.Location{File: relPath(srcDir, r.Path), Line: r.Start.Line},
		}}
		if c, err := core.ParseVulnClass(r.Extra.Metadata.Class); err == nil {
			s.class = c
		}
		if r.Extra.DataflowTrace != nil {
			if file, line, ok := firstTraceLoc(r.Extra.DataflowTrace.TaintSource); ok {
				s.source = &core.Location{File: relPath(srcDir, file), Line: line}
			}
		}
		f.signals = append(f.signals, s)
	}

	var errs int
	var first string
	for _, e := range rep.Errors {
		if e.Level != "error" {
			continue
		}
		if errs == 0 {
			first = firstLine([]byte(e.Message))
		}
		errs++
	}
	if errs > 0 {
		f.gaps = append(f.gaps, fmt.Sprintf("opengrep partial: %d analysis error(s), first: %s", errs, first))
	}
	return f, nil
}

// ruleName strips the dotted prefix opengrep derives from the config path
// (e.g. "rules.zt-js-sqli" -> "zt-js-sqli"). Owned rule IDs contain no dots.
func ruleName(checkID string) string {
	return checkID[strings.LastIndex(checkID, ".")+1:]
}

// firstTraceLoc finds the first {"path": ..., "start": {"line": ...}} object
// in a dataflow-trace node. The node's outer shape varies by trace kind
// ("CliLoc" vs nested "CliCall") and has changed across opengrep releases, so
// it is searched rather than decoded into a fixed type.
func firstTraceLoc(raw json.RawMessage) (file string, line int, ok bool) {
	if len(raw) == 0 {
		return "", 0, false
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", 0, false
	}
	var walk func(any) bool
	walk = func(n any) bool {
		switch n := n.(type) {
		case map[string]any:
			p, _ := n["path"].(string)
			if start, isMap := n["start"].(map[string]any); isMap && p != "" {
				if l, isNum := start["line"].(float64); isNum {
					file, line = p, int(l)
					return true
				}
			}
			for _, k := range slices.Sorted(maps.Keys(n)) {
				if walk(n[k]) {
					return true
				}
			}
		case []any:
			for _, c := range n {
				if walk(c) {
					return true
				}
			}
		}
		return false
	}
	ok = walk(v)
	return file, line, ok
}
