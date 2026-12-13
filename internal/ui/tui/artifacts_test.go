package tui

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

const runID = "20261212-153000-a1b2"

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// runDir builds a synthetic run directory for vulnapp-full.
func runDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{
		"run_id": runID, "model": "scripted-model",
		"settings":  map[string]any{"target_dir": "testdata/vulnapp", "budget_usd": 2},
		"confirmed": []map[string]any{{"id": runID + "-003", "class": "xss", "poc_path": "pocs/" + runID + "-003.json"}},
		"unconfirmed_candidates": []map[string]any{
			{"id": runID + "-004", "class": "xss", "verdict": "error", "notes": []string{"browser: victim session check failed"}},
			{"id": runID + "-099", "class": "ssti", "title": "only in run.json", "verdict": "not_evaluated"},
		},
	})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "pocs", runID+"-003.json"), core.Finding{
		ID: runID + "-003", Class: core.ClassXSS,
		Confirmation: core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: []core.Evidence{{
			Kind: core.OracleBrowser, Description: "probe ran",
			Request:  &core.HTTPRequest{Method: "GET", URL: "http://zt-target/reflect?q=%3Cscript%3E", Headers: map[string][]string{"Accept": {"*/*"}}},
			Response: &core.HTTPResponse{Status: 200, Headers: map[string][]string{"Content-Type": {"text/html"}}, Body: []byte("<p>\x1b]52;c;cHduZWQ=\x07hi</p>")},
		}}},
	})
	if err := os.WriteFile(filepath.Join(dir, "pocs", "broken.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := []string{
		`{"id":"p1","request":{"method":"GET","url":"http://zt-target/items?id=1"},"response":{"status":200,"body":"d2lkZ2V0IGZyb20gcHJveHk="}}`,
		`not json at all`,
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte(strings.Join(proxy, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadArtifacts(t *testing.T) {
	a := loadArtifacts(runDir(t), fixture(t, "vulnapp-full"))
	if a.runID != runID || a.model != "scripted-model" || a.budget != 2 {
		t.Fatalf("run.json fields: %+v", a)
	}
	x := a.evidence[runID+"-003"]
	if x == nil || !strings.HasPrefix(x.ReqHead, "GET /reflect?q=%3Cscript%3E\nHost: zt-target") || !strings.Contains(x.RespHead, "HTTP 200 OK") {
		t.Fatalf("poc evidence: %+v", x)
	}
	if strings.ContainsRune(x.RespBody, 0x1b) || !strings.Contains(x.RespBody, "⟦OSC⟧") {
		t.Fatalf("poc response not sanitised: %q", x.RespBody)
	}
	if p := a.proxy["GET /items?id=1"]; p == nil || p.RespBody != "widget from proxy" {
		t.Fatalf("proxy exchange: %+v", p)
	}
	joined := ""
	for _, n := range a.notes {
		joined += n.Text + "\n"
	}
	for _, want := range []string{"pocs/broken.json corrupt", "proxy.jsonl: 1 line(s) corrupt"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing note %q in:\n%s", want, joined)
		}
	}
}

func TestLoadArtifactsMissingAndCorrupt(t *testing.T) {
	empty := t.TempDir()
	a := loadArtifacts(empty, nil)
	if len(a.notes) != 1 || !strings.Contains(a.notes[0].Text, "run.json not found") {
		t.Fatalf("missing run.json: %+v", a.notes)
	}
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "run.json"), []byte("\x1b[2J{"), 0o600); err != nil {
		t.Fatal(err)
	}
	a = loadArtifacts(bad, nil)
	if len(a.notes) != 1 || !strings.Contains(a.notes[0].Text, "run.json corrupt") || strings.ContainsRune(a.notes[0].Text, 0x1b) {
		t.Fatalf("corrupt run.json: %+v", a.notes)
	}
	if a := loadArtifacts("", nil); len(a.notes) != 0 {
		t.Fatalf("no run dir should add no notes: %+v", a.notes)
	}
}

func TestReplayMergesRunDir(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeNone, false)
	m.arts = loadArtifacts(runDir(t), fixture(t, "vulnapp-full"))
	m.done = true
	m.st.merge(m.arts)
	if c := m.st.candByID[runID+"-099"]; c == nil || c.verdictOf() != verdictNotEvaluated || c.Title != "only in run.json" {
		t.Fatalf("run.json-only candidate: %+v", c)
	}
	if c := m.st.candByID[runID+"-004"]; c.verdictOf() != verdictError || len(c.Notes) != 1 {
		t.Fatalf("run.json verdict for -004: %+v", c)
	}
	m.candSel = runID + "-003"
	out := plain(m.render())
	for _, want := range []string{"Host: zt-target", "Content-Type: text/html", "⟦OSC⟧hi", "notes"} {
		if !strings.Contains(out, want) {
			t.Errorf("frame lacks %q:\n%s", want, out)
		}
	}
	// A tool call whose route the proxy saw shows the proxy's response.
	m.leftActive, m.detailSrc = true, paneLeft
	for _, a := range m.st.agents {
		a.Expanded = true
	}
	for _, r := range m.leftRows() {
		if r.kind == lkCall && r.call.Route == "/items?id=1" {
			m.leftSel = r.key()
		}
	}
	if out := plain(m.render()); !strings.Contains(out, "widget from proxy") {
		t.Errorf("tool call detail does not use proxy.jsonl:\n%s", out)
	}
}

// TestRunReplayEndToEnd drives RunReplay through a real program: the replay
// runs to the end at high speed, the final verdicts are merged, and q exits.
func TestRunReplayEndToEnd(t *testing.T) {
	base := runtime.NumGoroutine()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	errc := make(chan error, 1)
	go func() {
		errc <- RunReplay(context.Background(), fixture(t, "vulnapp-full"),
			Options{RunDir: runDir(t), Speed: 1e6, Input: r, Output: io.Discard})
	}()
	time.Sleep(500 * time.Millisecond)
	if _, err := w.WriteString("q"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("RunReplay: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunReplay did not exit on q")
	}
	_ = w.Close()
	_ = r.Close()
	settleGoroutines(t, base)
}

func TestRunReplayContextCancel(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- RunReplay(ctx, fixture(t, "vulnapp-full"), Options{Speed: 1, Input: r, Output: io.Discard})
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-errc:
	case <-time.After(5 * time.Second):
		t.Fatal("RunReplay did not exit when ctx ended")
	}
}
