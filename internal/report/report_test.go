package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// sampleInput builds a representative run with one confirmed finding and one
// unconfirmed candidate, used across the report tests.
func sampleInput(t *testing.T) Input {
	t.Helper()
	start := time.Date(2026, 12, 12, 15, 30, 0, 0, time.UTC)
	m := core.NewRunManifest("20261212-153000-a1b2", start)
	m.ContextMode = core.ContextSourceStatic
	m.Provider = "ollama"
	m.Model = "qwen2.5-coder"
	m.StartStage(core.StageSandbox, start)
	m.EndStage(core.StageSandbox, core.StatusComplete, "", start.Add(10*time.Second))
	m.StartStage(core.StageRecon, start.Add(10*time.Second))
	m.EndStage(core.StageRecon, core.StatusPartial, "1 gap(s)", start.Add(20*time.Second))
	m.EndStage(core.StageOracle, core.StatusPartial, "no canaries configured: canary oracle not wired", start.Add(21*time.Second))
	m.EndStage(core.StageAttack, core.StatusComplete, "", start.Add(40*time.Second))
	m.EndStage(core.StageConfirm, core.StatusComplete, "", start.Add(60*time.Second))
	m.EndStage(core.StageReport, core.StatusComplete, "", start.Add(61*time.Second))
	m.Ended = start.Add(61 * time.Second)

	confirmed := core.Finding{
		ID:       "20261212-153000-a1b2-001",
		Class:    core.ClassInjection,
		Title:    "SQL injection in item lookup",
		Severity: core.SeverityHigh,
		CWE:      "CWE-89",
		Location: core.Location{File: "app/db.py", Line: 42, Route: "GET /api/items/{id}"},
		PoC: core.PoC{
			Requests: []core.HTTPRequest{{
				Method:  "GET",
				URL:     "/api/items/1%20OR%201=1",
				Headers: map[string][]string{"Accept": {"application/json"}},
			}},
			Expect: []string{"zt-canary-abc123"},
			Notes:  "union-based extraction of the seeded flag",
		},
		Confirmation: core.Confirmation{
			Verdict: core.VerdictConfirmed,
			Evidence: []core.Evidence{
				{Kind: core.OracleCanary, Description: "seeded canary surfaced in the response", ProxyLogRef: "p-7"},
				{Kind: core.OracleReplay, Description: "reproduced on a freshly reset target, confirmed by the canary oracle"},
			},
		},
		Specialist: "injection",
	}

	return Input{
		RunID:            m.RunID,
		ZeroTrustVersion: "v2.0.0-test",
		Manifest:         m,
		DockerVersion:    "28.5.2",
		ComposeVersion:   "2.18.0",
		Scanners: map[string]ToolInfo{
			"opengrep": {Path: "/tools/opengrep", Version: "2.0.0"},
			"ast-grep": {Path: "/tools/ast-grep", Version: "0.44.0"},
		},
		Provider:       "ollama",
		Model:          "qwen2.5-coder",
		ContextMode:    core.ContextSourceStatic,
		Usage:          TokenUsage{PromptTokens: 1200, OutputTokens: 300, TotalTokens: 1500, USD: 0.0, LLMCalls: 9},
		StopReason:     "",
		ReconGaps:      []string{"gitleaks skipped: not installed"},
		OracleNotes:    []string{"no canaries configured: canary oracle not wired"},
		SafetyChanges:  []string{"removed privileged:true from service web", "stripped published port 8000:8000"},
		EntryService:   "web",
		EntryPort:      8000,
		Confirmed:      []core.Finding{confirmed},
		CandidateCount: 2,
		Unconfirmed: []Unconfirmed{{
			ID:    "20261212-153000-a1b2-002",
			Class: core.ClassSSRF,
			Title: "possible SSRF in avatar fetch",
			Notes: []string{"oob oracle: unconfirmed"},
		}},
	}
}

func TestWriteProducesAllFiles(t *testing.T) {
	dir := t.TempDir()
	in := sampleInput(t)

	// A proxy log to copy.
	proxySrc := filepath.Join(t.TempDir(), "proxy.jsonl")
	if err := os.WriteFile(proxySrc, []byte(`{"id":"p-7"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in.ProxyLogPath = proxySrc

	if err := Write(dir, in); err != nil {
		t.Fatalf("Write: %v", err)
	}

	for _, name := range []string{"run.json", "findings.sarif", "report.md", "proxy.jsonl", filepath.Join("pocs", in.Confirmed[0].ID+".json")} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected file %s: %v", name, err)
		}
	}
}

func TestRunJSONFields(t *testing.T) {
	dir := t.TempDir()
	in := sampleInput(t)
	if err := Write(dir, in); err != nil {
		t.Fatalf("Write: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		RunID            string `json:"run_id"`
		ZeroTrustVersion string `json:"zerotrust_version"`
		Overall          string `json:"overall"`
		Environment      struct {
			DockerVersion  string              `json:"docker_version"`
			ComposeVersion string              `json:"compose_version"`
			Scanners       map[string]ToolInfo `json:"scanners"`
		} `json:"environment"`
		ContextMode string `json:"context_mode"`
		Usage       struct {
			TotalTokens int64   `json:"total_tokens"`
			USD         float64 `json:"usd"`
			LLMCalls    int     `json:"llm_calls"`
		} `json:"usage"`
		Entry struct {
			Service string `json:"service"`
			Port    int    `json:"port"`
		} `json:"entry"`
		ReconGaps      []string `json:"recon_gaps"`
		OracleNotes    []string `json:"oracle_notes"`
		SafetyChanges  []string `json:"safety_rewrite_changes"`
		CandidateCount int      `json:"candidate_count"`
		ConfirmedCount int      `json:"confirmed_count"`
		Unconfirmed    []struct {
			ID    string   `json:"id"`
			Notes []string `json:"notes"`
		} `json:"unconfirmed_candidates"`
		Manifest struct {
			Stages []struct {
				Stage   string `json:"stage"`
				Status  string `json:"status"`
				Started string `json:"started"`
			} `json:"stages"`
		} `json:"manifest"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("run.json is not valid JSON: %v", err)
	}
	if rec.RunID != in.RunID {
		t.Errorf("run_id = %q", rec.RunID)
	}
	if rec.ZeroTrustVersion != "v2.0.0-test" {
		t.Errorf("zerotrust_version = %q", rec.ZeroTrustVersion)
	}
	// Recon partial dominates the complete stages -> overall partial.
	if rec.Overall != string(core.StatusPartial) {
		t.Errorf("overall = %q, want partial", rec.Overall)
	}
	if rec.ContextMode != "source+static" {
		t.Errorf("context_mode = %q", rec.ContextMode)
	}
	if rec.Environment.DockerVersion != "28.5.2" || rec.Environment.ComposeVersion != "2.18.0" {
		t.Errorf("environment versions = %+v", rec.Environment)
	}
	if rec.Environment.Scanners["opengrep"].Version != "2.0.0" {
		t.Errorf("scanner version not recorded: %+v", rec.Environment.Scanners)
	}
	if rec.Usage.TotalTokens != 1500 || rec.Usage.LLMCalls != 9 {
		t.Errorf("usage = %+v", rec.Usage)
	}
	if rec.Entry.Service != "web" || rec.Entry.Port != 8000 {
		t.Errorf("entry = %+v", rec.Entry)
	}
	if rec.CandidateCount != 2 || rec.ConfirmedCount != 1 {
		t.Errorf("counts = %d/%d", rec.CandidateCount, rec.ConfirmedCount)
	}
	if len(rec.Unconfirmed) != 1 || len(rec.Unconfirmed[0].Notes) == 0 {
		t.Errorf("unconfirmed candidate not recorded with notes: %+v", rec.Unconfirmed)
	}
	if len(rec.ReconGaps) == 0 || len(rec.OracleNotes) == 0 || len(rec.SafetyChanges) == 0 {
		t.Errorf("gaps/notes/changes not recorded: %+v %+v %+v", rec.ReconGaps, rec.OracleNotes, rec.SafetyChanges)
	}
	// Stage start times must be recorded (not year 1).
	var sawStart bool
	for _, s := range rec.Manifest.Stages {
		if s.Stage == string(core.StageSandbox) && s.Started != "" && !strings.HasPrefix(s.Started, "0001-") {
			sawStart = true
		}
	}
	if !sawStart {
		t.Error("sandbox stage start time not recorded in run.json")
	}
}

func TestPoCFileHoldsFindingAndEvidence(t *testing.T) {
	dir := t.TempDir()
	in := sampleInput(t)
	if err := Write(dir, in); err != nil {
		t.Fatalf("Write: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "pocs", in.Confirmed[0].ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var f core.Finding
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("poc file is not a Finding: %v", err)
	}
	if len(f.PoC.Requests) != 1 {
		t.Errorf("poc requests = %d", len(f.PoC.Requests))
	}
	if !f.Confirmed() || len(f.Confirmation.Evidence) == 0 {
		t.Errorf("poc file missing confirmation/evidence: %+v", f.Confirmation)
	}
}

func TestReportMarkdownContent(t *testing.T) {
	dir := t.TempDir()
	in := sampleInput(t)
	in.ProxyLogPath = filepath.Join(t.TempDir(), "proxy.jsonl")
	if err := os.WriteFile(in.ProxyLogPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, in); err != nil {
		t.Fatalf("Write: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	md := string(b)
	for _, want := range []string{
		"# ZeroTrust.sh run " + in.RunID,
		"## Stages",
		"GET /api/items/{id}",
		"CWE-89",
		"seeded canary surfaced",
		"union-based extraction", // PoC notes rendered
		"Unconfirmed candidates",
		"credentials and session", // proxy-log warning
		"Compose safety rewrite",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report.md missing %q", want)
		}
	}
}

func TestWriteRejectsNilManifest(t *testing.T) {
	if err := Write(t.TempDir(), Input{}); err == nil {
		t.Error("Write with no manifest should error")
	}
}

func TestCopyProxyLogMissingSourceIsNotError(t *testing.T) {
	dir := t.TempDir()
	in := sampleInput(t)
	in.ProxyLogPath = filepath.Join(t.TempDir(), "does-not-exist.jsonl")
	if err := Write(dir, in); err != nil {
		t.Fatalf("Write should tolerate a missing proxy log: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "proxy.jsonl")); !os.IsNotExist(err) {
		t.Error("no proxy.jsonl should be written when the source is missing")
	}
}
