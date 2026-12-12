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
// inter-file taint analysis, which needs opengrep >= 2.0. An explicit path
// (from the pipeline's preflight) is used as-is; empty means env-then-PATH.
type openGrep struct{ path string }

func (openGrep) name() string { return "opengrep" }

func (g openGrep) run(ctx context.Context, srcDir string) (findings, error) {
	bin, err := toolOpenGrep.resolve(ctx, g.path)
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
			// Kept raw and decoded best-effort by taintSource: the trace's
			// shape has changed across releases, and a change there must
			// cost the source anchor, not the whole report.
			DataflowTrace json.RawMessage `json:"dataflow_trace"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Type    json.RawMessage `json:"type"`
		Message string          `json:"message"`
	} `json:"errors"`
}

// parseOpenGrep maps an opengrep JSON report to classified signals. Every
// entry in the report's errors list becomes part of one gap, whatever its
// level: opengrep reports a per-file rule timeout as level "warn" with exit 0
// and no results, so filtering by level would let a scan that analysed
// nothing read as complete.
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
		if file, line, ok := taintSource(r.Extra.DataflowTrace); ok {
			s.source = &core.Location{File: relPath(srcDir, file), Line: line}
		}
		f.signals = append(f.signals, s)
	}

	if len(rep.Errors) > 0 {
		byType := map[string]int{}
		for _, e := range rep.Errors {
			byType[errorType(e.Type)]++
		}
		counts := make([]string, 0, len(byType))
		for _, t := range slices.Sorted(maps.Keys(byType)) {
			counts = append(counts, fmt.Sprintf("%s: %d", t, byType[t]))
		}
		f.gaps = append(f.gaps, fmt.Sprintf("opengrep partial: %d file/rule error(s) (%s), first: %s",
			len(rep.Errors), strings.Join(counts, ", "), firstLine([]byte(rep.Errors[0].Message))))
	}
	return f, nil
}

// errorType names an opengrep error. The type is a plain string ("Timeout")
// or, for variants that carry data, an array headed by the name
// (["PartialParsing", [...]]).
func errorType(raw json.RawMessage) string {
	var name string
	if json.Unmarshal(raw, &name) == nil && name != "" {
		return name
	}
	var variant []json.RawMessage
	if json.Unmarshal(raw, &variant) == nil && len(variant) > 0 && json.Unmarshal(variant[0], &name) == nil && name != "" {
		return name
	}
	return "unknown"
}

// ruleName strips the dotted prefix opengrep derives from the config path
// (e.g. "rules.zt-js-sqli" -> "zt-js-sqli"). Owned rule IDs contain no dots.
func ruleName(checkID string) string {
	return checkID[strings.LastIndex(checkID, ".")+1:]
}

// traceNode is one node of an opengrep 2.x dataflow trace. The trace is a
// tree: a top-level list such as [source, through..., sink], where an
// interfile step (e.g. "sink_in_call") nests the callee's nodes in Children.
type traceNode struct {
	Kind     string `json:"kind"` // "source", "through", "sink", "sink_in_call", "parameter", ...
	Location struct {
		Path  string `json:"path"`
		Start struct {
			Line int `json:"line"`
		} `json:"start"`
	} `json:"location"`
	Children []traceNode `json:"children"`
}

// taintSource returns where tainted data entered, from a result's
// dataflow_trace: the first "source" node, depth-first. ok is false when the
// trace is absent, has no source node, or is not in the 2.x tree shape.
func taintSource(raw json.RawMessage) (file string, line int, ok bool) {
	var nodes []traceNode
	if len(raw) == 0 || json.Unmarshal(raw, &nodes) != nil {
		return "", 0, false
	}
	var find func([]traceNode) (traceNode, bool)
	find = func(ns []traceNode) (traceNode, bool) {
		for _, n := range ns {
			if n.Kind == "source" {
				return n, true
			}
			if c, found := find(n.Children); found {
				return c, true
			}
		}
		return traceNode{}, false
	}
	n, found := find(nodes)
	if !found || n.Location.Path == "" || n.Location.Start.Line == 0 {
		return "", 0, false
	}
	return n.Location.Path, n.Location.Start.Line, true
}
