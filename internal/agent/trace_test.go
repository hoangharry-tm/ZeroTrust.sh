package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/genai"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// readTrace reads and parses every JSONL record from the trace file at path.
func readTrace(t *testing.T, path string) []traceRecord {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test-controlled temp path
	if err != nil {
		t.Fatalf("read trace file: %v", err)
	}
	var recs []traceRecord
	for i, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var rec traceRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parse trace line %d: %v\nline: %s", i, err, line)
		}
		recs = append(recs, rec)
	}
	return recs
}

// ssrfPackWithMarker returns a source-mode pack carrying an SSRF sink whose
// Detail is marker, so the marker rides into the planner's and the specialist's
// fenced request content and must appear in the trace untruncated.
func ssrfPackWithMarker(marker string) core.ContextPack {
	return core.ContextPack{
		Mode: core.ContextSourceStatic,
		Sinks: []core.Sink{{
			Class:    core.ClassSSRF,
			Location: core.Location{File: "app.py", Line: 3},
			Detail:   marker,
		}},
		Routes: []core.Route{{Method: "GET", Path: "/fetch", Handler: core.Location{File: "app.py", Line: 2}}},
	}
}

func TestTraceCapturesFullTranscript(t *testing.T) {
	ctx := context.Background()
	mdl := NewFakeModel("scripted-ssrf", ssrfScript()...)
	oob := &fakeOOB{token: fakeOOBToken}
	budget := BudgetConfig{DefaultPrice: ModelPrice{InputPerMTok: 1.0, OutputPerMTok: 2.0}}
	src := t.TempDir()
	writeFile(t, src, "app.py", "import requests\ndef fetch(u):\n    return requests.get(u).text\n")

	// A deliberately long (>200 char) field that must survive into the trace in
	// full — the teeth test against accidental truncation.
	longMarker := "ZT_LONG_MARKER_" + strings.Repeat("abcdef0123456789", 20) // 335 chars
	if len(longMarker) <= 200 {
		t.Fatalf("marker must be >200 chars for the truncation test, got %d", len(longMarker))
	}

	traceDir := filepath.Join(t.TempDir(), "trace")
	sb := &fakeSandbox{base: "http://target.internal:8080", resp: core.HTTPResponse{Status: 200, Body: []byte("ok")}}
	e, err := NewEngine(EngineConfig{
		Model:    mdl,
		Sandbox:  sb,
		OOB:      oob,
		Target:   core.Target{SourceDir: src},
		Mode:     core.ContextSourceStatic,
		Budget:   budget,
		TraceDir: traceDir,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := e.Attack(ctx, ssrfPackWithMarker(longMarker))
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	for _, g := range res.Gaps {
		if g == gapTraceWriteFailed {
			t.Fatalf("trace write failed: gaps=%v", res.Gaps)
		}
	}

	path := filepath.Join(traceDir, TraceFileName)
	recs := readTrace(t, path)

	// One record per model call, indices monotonic from 0.
	if len(recs) != mdl.Calls() {
		t.Fatalf("trace records = %d, want one per model call (%d)", len(recs), mdl.Calls())
	}
	for i, rec := range recs {
		if rec.CallIndex != i {
			t.Errorf("record %d has call_index %d, want %d", i, rec.CallIndex, i)
		}
		if rec.Timestamp == "" {
			t.Errorf("record %d has no timestamp", i)
		}
		if rec.Model != mdl.Name() {
			t.Errorf("record %d model = %q, want %q", i, rec.Model, mdl.Name())
		}
		// Every call has a full request (contents) and a full response (no errors
		// are scripted here).
		if len(rec.Request.Contents) == 0 {
			t.Errorf("record %d request has no contents", i)
		}
		if rec.Response == nil {
			t.Errorf("record %d has no response", i)
		}
		if rec.Error != "" {
			t.Errorf("record %d unexpected error: %s", i, rec.Error)
		}
	}

	// The first call is the planner; the rest are the ssrf specialist.
	planner := recs[0]
	if planner.Role != traceRolePlanner {
		t.Errorf("first record role = %q, want %q", planner.Role, traceRolePlanner)
	}
	if planner.Class != "" {
		t.Errorf("planner record class = %q, want empty", planner.Class)
	}
	if planner.Agent != "planner" {
		t.Errorf("planner record agent = %q, want %q", planner.Agent, "planner")
	}
	if planner.Request.SystemInstruction == nil {
		t.Error("planner request has no system instruction")
	}
	// Generation config carries the pinned decoding temperature (0), faithfully.
	if gc := planner.Request.GenerationConfig; gc == nil || gc.Temperature == nil {
		t.Fatalf("planner request generation config missing temperature: %+v", planner.Request.GenerationConfig)
	} else if *gc.Temperature != 0 {
		t.Errorf("planner request temperature = %v, want 0", *gc.Temperature)
	}
	// The planner's response carries its submit_plan tool call with arguments.
	if !hasToolCall(planner.Response, toolSubmitPlan) {
		t.Errorf("planner response missing %s tool call: %+v", toolSubmitPlan, planner.Response)
	}

	// At least one specialist record, tagged with its class, and the tools it was
	// offered are recorded in the request.
	var sawSpecialist, sawSubmitFinding bool
	for _, rec := range recs[1:] {
		if rec.Role != traceRoleSpecialist || rec.Class != string(core.ClassSSRF) {
			continue
		}
		sawSpecialist = true
		if rec.Request.SystemInstruction == nil ||
			!contentContains(rec.Request.SystemInstruction, "specialist on a white-box") {
			t.Errorf("specialist record %d missing the exploit contract in its system instruction", rec.CallIndex)
		}
		if len(rec.Request.Tools) == 0 {
			t.Errorf("specialist record %d has no tool declarations in the request", rec.CallIndex)
		}
		if hasToolCall(rec.Response, toolSubmitFinding) {
			sawSubmitFinding = true
			// The tool call's arguments are captured, not dropped.
			if args := toolCallArgs(rec.Response, toolSubmitFinding); args["title"] == nil {
				t.Errorf("submit_finding tool call recorded without its arguments: %+v", args)
			}
		}
	}
	if !sawSpecialist {
		t.Error("no ssrf specialist record in the trace")
	}
	if !sawSubmitFinding {
		t.Error("the specialist's submit_finding call was not captured")
	}

	// Teeth test: the long field is stored in full, nowhere truncated. A prior
	// external capture kept only 200-char previews; this asserts the whole thing.
	raw, err := os.ReadFile(path) //nolint:gosec // test-controlled temp path
	if err != nil {
		t.Fatalf("re-read trace: %v", err)
	}
	if !strings.Contains(string(raw), longMarker) {
		t.Errorf("long (%d char) field not found verbatim in the trace: truncation suspected", len(longMarker))
	}
}

func TestTraceDisabledWritesNothing(t *testing.T) {
	ctx := context.Background()
	mdl := NewFakeModel("scripted-ssrf", ssrfScript()...)
	oob := &fakeOOB{token: fakeOOBToken}
	budget := BudgetConfig{DefaultPrice: ModelPrice{InputPerMTok: 1.0, OutputPerMTok: 2.0}}
	src := t.TempDir()
	writeFile(t, src, "app.py", "import requests\ndef fetch(u):\n    return requests.get(u).text\n")

	// A base dir under which a would-be trace tree must NOT appear when the flag
	// is off.
	base := t.TempDir()
	e, _ := newTestEngine(t, mdl, budget, oob, core.ContextSourceStatic, src)
	if e.tracer != nil {
		t.Fatal("tracer must be nil when TraceDir is empty")
	}

	if _, err := e.Attack(ctx, ssrfPackWithMarker("x")); err != nil {
		t.Fatalf("Attack: %v", err)
	}

	// Nothing was written anywhere under the temp base.
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("read base dir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("trace disabled but files appeared under the run area: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(base, "trace")); !os.IsNotExist(err) {
		t.Errorf("trace dir exists with tracing off (stat err = %v)", err)
	}
}

// hasToolCall reports whether resp recorded a tool call named name.
func hasToolCall(resp *traceResponse, name string) bool {
	if resp == nil {
		return false
	}
	for _, c := range resp.ToolCalls {
		if c.Name == name {
			return true
		}
	}
	return false
}

// toolCallArgs returns the arguments of the first recorded tool call named name.
func toolCallArgs(resp *traceResponse, name string) map[string]any {
	if resp == nil {
		return nil
	}
	for _, c := range resp.ToolCalls {
		if c.Name == name {
			return c.Args
		}
	}
	return nil
}

// contentContains reports whether any text part of c contains sub.
func contentContains(c *genai.Content, sub string) bool {
	if c == nil {
		return false
	}
	for _, p := range c.Parts {
		if p != nil && strings.Contains(p.Text, sub) {
			return true
		}
	}
	return false
}
