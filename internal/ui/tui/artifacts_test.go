package tui

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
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
		`{"id":"p1","time":"2026-12-12T15:31:18.96Z","request":{"method":"GET","url":"http://zt-target/items?id=1"},"response":{"status":200,"body":"d2lkZ2V0IGZyb20gcHJveHk="}}`,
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
	// The injection agent's second call, GET /items?id=1, ran while p1 was
	// logged.
	if m := a.calls[planned(a, callRef{"exploit-injection-0", 2})]; m == nil || m.n != 1 || m.x == nil || m.x.RespBody != "widget from proxy" {
		t.Fatalf("proxy exchange: %+v", m)
	}
	joined := ""
	for _, n := range a.notes {
		joined += n.Text + "\n"
	}
	for _, want := range []string{"pocs/broken.json corrupt", "proxy.jsonl: 1 line(s) could not be decoded and were skipped"} {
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
	if len(a.notes) != 1 || !strings.Contains(a.notes[0].Text, "run.json unusable: not valid JSON") || strings.ContainsRune(a.notes[0].Text, 0x1b) {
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
	m.st.merge(&m.arts)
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

// TestViewRunDirEvidenceMatchesReport replays the report fixture's run
// directory through RunReplay, the path `zerotrust view DIR` takes, and
// checks that every confirmed candidate's evidence pane shows the exchange
// report.html shows for it: the oracle's evidence item, with the request or
// response it leaves out taken from the proxy.jsonl entry it cites by
// proxy_log_ref. Candidate #3 (the browser oracle) cites its response that
// way, and #7 cites both its request and response.
func TestViewRunDirEvidenceMatchesReport(t *testing.T) {
	dir := filepath.Join("..", "htmlreport", "testdata", "vulnapp-run")
	f, err := os.Open(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := events.ReadJSONL(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	var last uint64
	for _, e := range evs {
		last = max(last, e.Seq)
	}

	// The expected exchange per confirmed candidate, read straight from the
	// fixture: the first evidence item with a request, a response or a
	// proxy_log_ref, completed from the cited proxy.jsonl entry.
	proxyByID := map[string]core.ProxyLogEntry{}
	pb, err := os.ReadFile(filepath.Join(dir, "proxy.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(string(pb)), "\n") {
		var e core.ProxyLogEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatal(err)
		}
		if _, seen := proxyByID[e.ID]; !seen {
			proxyByID[e.ID] = e
		}
	}
	type want struct {
		reqLine, status, body string
	}
	wants := map[string]want{}
	pocs, err := filepath.Glob(filepath.Join(dir, "pocs", "*.json"))
	if err != nil || len(pocs) == 0 {
		t.Fatalf("no pocs in the fixture: %v", err)
	}
	for _, p := range pocs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var fd core.Finding
		if err := json.Unmarshal(b, &fd); err != nil {
			t.Fatal(err)
		}
		ev := fd.Confirmation.Evidence[0]
		req, resp := ev.Request, ev.Response
		if pe, ok := proxyByID[ev.ProxyLogRef]; ok {
			if req == nil {
				req = &pe.Request
			}
			if resp == nil {
				resp = pe.Response
			}
		}
		if req == nil || resp == nil {
			t.Fatalf("%s: fixture evidence lacks a request or response even with its proxy entry", p)
		}
		bodyLine, _, _ := strings.Cut(string(resp.Body), "\n")
		wants[fd.ID] = want{req.Method + " " + requestURI(req.URL), "HTTP " + strconv.Itoa(resp.Status), bodyLine}
	}

	captured := make(chan *model, 1)
	testHookModel = func(m *model) { captured <- m }
	defer func() { testHookModel = nil }()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	var shown atomic.Uint64
	errc := make(chan error, 1)
	go func() {
		errc <- RunReplay(context.Background(), evs, Options{RunDir: dir, Speed: 1e6, Input: r, Output: io.Discard,
			Shown: func(seq uint64) { shown.Store(seq) }})
	}()
	var m *model
	select {
	case m = <-captured:
	case <-time.After(5 * time.Second):
		t.Fatal("RunReplay never handed over its model")
	}
	waitFor(t, "the replay to show every event", func() bool { return shown.Load() >= last })
	// The drain that carries the end of the replay also merges the run
	// directory, in the same update, before any key is read.
	waitFor(t, "the end-of-replay merge", m.in.doneDrained)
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
	if !m.done {
		t.Fatal("the replay did not finish before q")
	}
	for _, n := range m.arts.notes {
		t.Errorf("unexpected run-directory note: %s", n.Text)
	}

	m.setMode(modeNone, true)
	m.w, m.h = 100, 30
	for id, wt := range wants {
		c := m.st.candByID[id]
		if c == nil {
			t.Fatalf("candidate %s missing from the view", id)
		}
		x := exchangeFor(c, m.arts)
		if x == nil || !strings.HasPrefix(x.ReqHead, wt.reqLine) || !strings.HasPrefix(x.RespHead, wt.status) || !strings.HasPrefix(x.RespBody, body(wt.body)) {
			t.Errorf("#%d %s: evidence pane differs from report.html's\nwant %q / %q / %q\ngot  %+v", c.Num, id, wt.reqLine, wt.status, wt.body, x)
			continue
		}
		m.candSel = id
		out := plain(m.render())
		if !strings.Contains(out, wt.status) {
			t.Errorf("#%d frame lacks the response status %q:\n%s", c.Num, wt.status, out)
		}
	}
}

// TestProxyLogRefEdges: a proxy_log_ref proxy.jsonl lacks is a visible note
// (and the pane falls back to the PoC's request), and a cited entry without
// a response says so instead of showing a blank pane.
func TestProxyLogRefEdges(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	poc := func(id, ref string) {
		writeJSON(t, filepath.Join(dir, "pocs", id+".json"), core.Finding{
			ID:  id,
			PoC: core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "http://zt-target/poc-" + id}}},
			Confirmation: core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: []core.Evidence{
				{Kind: core.OracleCanary, ProxyLogRef: ref}}},
		})
	}
	poc("a", "px-missing")
	poc("b", "px-noresp")
	line := `{"id":"px-noresp","request":{"method":"POST","url":"http://zt-target/held"}}`
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := loadArtifacts(dir, nil)
	if x := a.evidence["a"]; x == nil || !strings.HasPrefix(x.ReqHead, "GET /poc-a") || x.RespHead != "" {
		t.Errorf("missing ref should fall back to the PoC request: %+v", x)
	}
	if x := a.evidence["b"]; x == nil || !strings.HasPrefix(x.ReqHead, "POST /held") || x.RespHead != "(no response recorded)" {
		t.Errorf("cited entry without a response: %+v", x)
	}
	joined := ""
	for _, n := range a.notes {
		joined += n.Text + "\n"
	}
	if !strings.Contains(joined, "pocs/a.json: proxy_log_ref px-missing was not found in proxy.jsonl") {
		t.Errorf("no note for the missing ref:\n%s", joined)
	}
}
