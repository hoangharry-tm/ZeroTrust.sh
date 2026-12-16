package tui

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/htmlreport"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

func mustWriteFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func noteTexts(a artifacts) string {
	var b strings.Builder
	for _, n := range a.notes {
		b.WriteString(n.Text)
		b.WriteByte('\n')
	}
	return b.String()
}

// refOnlyPoC is a pocs file whose evidence is n items that each cite a
// proxy log entry nobody wrote, so none of them carries an exchange.
func refOnlyPoC(id string, n int) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"id":%q,"poc":{"requests":[{"method":"GET","url":"http://zt-target/poc-%s"}]},"confirmation":{"verdict":"confirmed","evidence":[`, id, id)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"kind":"canary","proxy_log_ref":"px-%s-%07d"}`, id, i)
	}
	b.WriteString(`]}}`)
	return b.String()
}

// TestPoCRefNotesAreBounded: PoC files of hundreds of thousands of evidence
// items, each citing a proxy log entry that does not exist, cost one note
// per file and a bounded amount of memory, not a note and a map entry per
// item.
func TestPoCRefNotesAreBounded(t *testing.T) {
	dir := t.TempDir()
	const files, items = 4, 90_000 // about 4 MiB per file
	for i := range files {
		mustWriteFile(t, filepath.Join(dir, "pocs", fmt.Sprintf("%d.json", i)), refOnlyPoC(fmt.Sprint(i), items))
	}
	mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"), `{"id":"px-other","request":{"method":"GET","url":"http://zt-target/"}}`+"\n")

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	a := loadArtifacts(dir, nil)
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(a)

	if len(a.notes) > maxNotes+1 {
		t.Fatalf("%d notes, want at most %d", len(a.notes), maxNotes+1)
	}
	joined := noteTexts(a)
	for i := range files {
		file := fmt.Sprintf("pocs/%d.json: ", i)
		if n := strings.Count(joined, file+fmt.Sprint(runfs.MaxEvidenceItems)+" proxy_log_refs were not found in proxy.jsonl (the first: px-"+fmt.Sprint(i)+"-0000000)"); n != 1 {
			t.Errorf("%s: %d missing-ref notes, want 1:\n%s", file, n, joined)
		}
		if want := runfs.EvidenceNote(fmt.Sprintf("%d.json", i), items); !strings.Contains(joined, want) {
			t.Errorf("%s: no note %q:\n%s", file, want, joined)
		}
		if x := a.evidence[fmt.Sprint(i)]; x == nil || !strings.HasPrefix(x.ReqHead, "GET /poc-") {
			t.Errorf("%s: pane should fall back to the PoC request: %+v", file, x)
		}
	}
	if a.refs != nil || a.pocs != nil {
		t.Error("the proxy_log_ref index and the PoC evidence should be released once resolved")
	}
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 8<<20 {
		t.Errorf("loading kept %d MiB on the heap, want under 8", grew>>20)
	}
}

// TestRunDirNotesAreCapped: past maxNotes, notes are counted on one line.
func TestRunDirNotesAreCapped(t *testing.T) {
	dir := t.TempDir()
	for i := range maxNotes + 50 {
		mustWriteFile(t, filepath.Join(dir, "pocs", fmt.Sprintf("bad-%03d.json", i)), "{not json")
	}
	a := loadArtifacts(dir, nil)
	// 150 corrupt files and the missing run.json: 51 past the cap.
	ns := shownNotes(a, true)
	if len(ns) != maxNotes+1 {
		t.Fatalf("%d notes shown, want %d", len(ns), maxNotes+1)
	}
	if last := ns[maxNotes]; last != "+51 more run-directory notes not shown" {
		t.Errorf("closing note = %q", last)
	}
	// Only maxNotes per hold key are kept: the corrupt files' (the merge
	// holds them) and the missing run.json's (never held).
	if len(a.notes) != maxNotes+1 {
		t.Errorf("%d notes kept, want %d", len(a.notes), maxNotes+1)
	}
}

// shownNotes is the text of every note a frame shows of a: once the run is
// over (settled), or before a replay's first event.
func shownNotes(a artifacts, settled bool) []string {
	m := &model{st: newRunState(), arts: a}
	m.st.settled = settled
	var ns []string
	m.eachNote(func(n note) { ns = append(ns, n.Text) })
	return ns
}

// TestPoCByteBudget: the PoC files share report.html's byte budget; the
// files past it are not read, and a note says from which file on.
func TestPoCByteBudget(t *testing.T) {
	defer func(v int64) { maxPoCTotalBytes = v }(maxPoCTotalBytes)
	dir := t.TempDir()
	for _, id := range []string{"a", "b", "c"} {
		mustWriteFile(t, filepath.Join(dir, "pocs", id+".json"), refOnlyPoC(id, 40)) // about 2 KiB each
	}
	fi, err := os.Stat(filepath.Join(dir, "pocs", "a.json"))
	if err != nil {
		t.Fatal(err)
	}
	maxPoCTotalBytes = 2*fi.Size() + 1 // a and b fit; c's read would cross it
	a := loadArtifacts(dir, nil)
	if a.evidence["a"] == nil || a.evidence["b"] == nil {
		t.Errorf("files within the budget were not read: %v", noteTexts(a))
	}
	if a.evidence["c"] != nil {
		t.Error("c.json was read past the budget")
	}
	if want := fmt.Sprintf("pocs/c.json was not read: it is larger than the 1 bytes left of the %d bytes budget for PoC files; later files are read while they fit", maxPoCTotalBytes); !strings.Contains(noteTexts(a), want) {
		t.Errorf("no note for the file the budget cut:\n%s", noteTexts(a))
	}
	maxPoCTotalBytes = 2 * fi.Size()
	a = loadArtifacts(dir, nil)
	if want := fmt.Sprintf("pocs/: the %d bytes budget for PoC files was used up; 1 file(s) from c.json on were not read", maxPoCTotalBytes); !strings.Contains(noteTexts(a), want) {
		t.Errorf("notes lack %q:\n%s", want, noteTexts(a))
	}
}

// TestRefNoteIsOneLine: a hostile proxy_log_ref or file name cannot start
// a line of its own under the NOTES label, and neither can a proxy log ID
// shown as an exchange's source.
func TestRefNoteIsOneLine(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	forged := "px-1\nNOTE       forged line\r\x1b[2K"
	writeJSON(t, filepath.Join(dir, "pocs", "a.json"), core.Finding{
		ID: "a",
		Confirmation: core.Confirmation{Evidence: []core.Evidence{
			{Kind: core.OracleCanary, ProxyLogRef: forged},
			{Kind: core.OracleCanary, ProxyLogRef: "px-2\nNOTE       forged too"},
		}},
	})
	mustWriteFile(t, filepath.Join(dir, "pocs", "b\nNOTE       forged name.json"), "{not json")
	mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"),
		`{"id":"px-2\nNOTE       forged too","request":{"method":"GET","url":"http://zt-target/x"}}`+"\n")
	a := loadArtifacts(dir, nil)
	if len(a.notes) != 3 { // run.json, b's name, a's missing ref
		t.Fatalf("want 3 notes, got:\n%s", noteTexts(a))
	}
	for _, n := range a.notes {
		if strings.ContainsAny(n.Text, "\n\r\x1b") {
			t.Errorf("note spans lines or keeps a control: %q", n.Text)
		}
	}
	if !strings.Contains(a.notes[1].Text, "pocs/b␤NOTE") {
		t.Errorf("the file name should be shown with its line break visible: %q", a.notes[1].Text)
	}
	if !strings.Contains(a.notes[2].Text, "proxy_log_ref px-1␤NOTE") {
		t.Errorf("the ref should be shown with its line break visible: %q", a.notes[2].Text)
	}
	x := a.evidence["a"]
	if x == nil || strings.ContainsAny(x.Source, "\n\r") || !strings.Contains(x.Source, "request and response from proxy.jsonl px-2␤NOTE") {
		t.Errorf("source caption: %+v", x)
	}

	m := newModel(Options{}, false, nil)
	m.setMode(modeNone, true)
	m.arts = a
	m.st.merge(&m.arts) // a finished view: every note shows
	dv := m.notesDetail(60)
	labels := 0
	for _, l := range dv.main {
		if len(l) > 1 && strings.TrimSpace(l[1].text) != "" {
			labels++
		}
		if strings.HasPrefix(strings.TrimSpace(lineText(l)), "NOTE       forged") {
			t.Errorf("forged line under NOTES: %q", lineText(l))
		}
	}
	if labels != len(a.notes) {
		t.Errorf("%d labelled rows for %d notes", labels, len(a.notes))
	}
}

func lineText(l line) string {
	var b strings.Builder
	for _, s := range l {
		b.WriteString(s.text)
	}
	return b.String()
}

// parityRun is a run directory whose pocs repeat a finding ID and whose
// proxy log repeats an entry ID and has a corrupt first copy of another.
func parityRun(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{
		"run_id": "r1",
		"confirmed": []map[string]any{
			{"id": "a", "class": "injection", "route": "GET /first"},
			{"id": "b", "class": "injection", "route": "GET /b"},
		},
	})
	poc := func(file, id, path, ref string) {
		writeJSON(t, filepath.Join(dir, "pocs", file), core.Finding{
			ID:  id,
			PoC: core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "http://zt-target" + path}}},
			Confirmation: core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: []core.Evidence{
				{Kind: core.OracleCanary, Description: "seen", ProxyLogRef: ref}}},
		})
	}
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	poc("1.json", "a", "/first", "px-1")
	poc("2.json", "a", "/second", "px-1")
	poc("3.json", "b", "/b", "px-2")
	mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"), strings.Join([]string{
		`{"id":"px-1","request":{"method":"GET","url":"http://zt-target/first"},"response":{"status":201}}`,
		`{"id":"px-2","request":5}`,
		`{"id":"px-1","request":{"method":"GET","url":"http://zt-target/second"},"response":{"status":202}}`,
		`{"id":"px-2","request":{"method":"GET","url":"http://zt-target/b"},"response":{"status":203}}`,
	}, "\n")+"\n")
	return dir
}

// TestFirstOccurrenceMatchesReport: for a finding ID two pocs files repeat,
// the TUI and report.html both keep the first file and say so; for a proxy
// log ID that repeats, both use its first entry; and an entry whose first
// copy is corrupt comes from its first valid copy.
func TestFirstOccurrenceMatchesReport(t *testing.T) {
	dir := parityRun(t)
	a := loadArtifacts(dir, nil)
	if x := a.evidence["a"]; x == nil || !strings.HasPrefix(x.ReqHead, "GET /first") || !strings.HasPrefix(x.RespHead, "HTTP 201") {
		t.Errorf("a: want the first file's evidence with the first px-1 entry, got %+v", x)
	}
	if x := a.evidence["b"]; x == nil || !strings.HasPrefix(x.RespHead, "HTTP 203") {
		t.Errorf("b: want the first valid px-2 entry, got %+v", x)
	}
	if !strings.Contains(noteTexts(a), "pocs/2.json repeats finding id a; the first file, 1.json, was kept") {
		t.Errorf("no note for the repeated finding id:\n%s", noteTexts(a))
	}

	path, err := htmlreport.Write(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, want := range []string{"GET /first", "HTTP 201 Created", "HTTP 203 Non-Authoritative Information", "pocs/2.json repeats finding id a; the first file was kept"} {
		if !strings.Contains(page, want) {
			t.Errorf("report.html lacks %q", want)
		}
	}
	for _, bad := range []string{"GET /second", "HTTP 202"} {
		if strings.Contains(page, bad) {
			t.Errorf("report.html shows %q, from a later copy", bad)
		}
	}
}

// TestProxyReadCapIsNoted: past the shared proxy.jsonl read cap the TUI,
// like report.html, stops reading and says so; an entry past the cap is
// then "not found" in both.
func TestProxyReadCapIsNoted(t *testing.T) {
	defer func(v int64) { maxProxyBytes = v }(maxProxyBytes)
	dir := parityRun(t)
	b, err := os.ReadFile(filepath.Join(dir, "proxy.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	maxProxyBytes = int64(bytes.IndexByte(b, '\n') + 1) // only the first entry
	a := loadArtifacts(dir, nil)
	joined := noteTexts(a)
	for _, want := range []string{fmt.Sprintf("proxy.jsonl is larger than its %d bytes read cap; entries past the cap were not read", maxProxyBytes), "pocs/3.json: proxy_log_ref px-2 was not found in proxy.jsonl"} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes lack %q:\n%s", want, joined)
		}
	}
	if x := a.evidence["a"]; x == nil || !strings.HasPrefix(x.RespHead, "HTTP 201") {
		t.Errorf("the entry before the cap should still be used: %+v", x)
	}
}

// TestEvidenceSourceIsShown: the evidence pane names where its exchange
// came from, as report.html captions a response filled from proxy.jsonl.
func TestEvidenceSourceIsShown(t *testing.T) {
	dir := parityRun(t)
	a := loadArtifacts(dir, nil)
	if x := a.evidence["a"]; x == nil || x.Source != "request and response from proxy.jsonl px-1 · oracle evidence, pocs/1.json" {
		t.Fatalf("source = %+v", x)
	}
	m := replayModel(t, nil, 100, 34, modeNone, false)
	m.arts = a
	m.done = true
	m.st.merge(&m.arts)
	m.candSel = "a"
	out := plain(m.render())
	if !strings.Contains(out, "SOURCE     request and response from proxy.jsonl px-1 ·") ||
		!strings.Contains(out, "           oracle evidence, pocs/1.json") {
		t.Errorf("frame lacks the SOURCE row:\n%s", out)
	}
}

// TestRunDirNoteIsCappedOneLine: a run-directory note built from a hostile
// file name and finding ID, made of bidi overrides, escapes and line breaks,
// stays one line of at most 2 KiB with none of them raw. The cap is
// written out, not read from maxNoteText, so raising the constant fails.
func TestRunDirNoteIsCappedOneLine(t *testing.T) {
	const noteCap = 2048
	const hostile = "\u202e\x1b[2J\n"
	dir := t.TempDir()
	longID := strings.Repeat(hostile, 1000) // over maxNoteText once sanitised
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{
		"run_id":    "r1",
		"confirmed": []map[string]any{{"id": longID, "class": "xss"}},
	})
	// 20 repeats of 8 bytes: 165 bytes, 166 with the "2" prefix, under the
	// 255-byte file name limit of Linux file systems. The long ID, not the
	// name, is what pushes a note over the cap.
	name := strings.Repeat(hostile, 20) + ".json"
	mustWriteFile(t, filepath.Join(dir, "pocs", name), "{not json")
	writeJSON(t, filepath.Join(dir, "pocs", "1.json"), core.Finding{ID: longID})
	writeJSON(t, filepath.Join(dir, "pocs", "2"+name), core.Finding{ID: longID})

	a := loadArtifacts(dir, nil)
	var missing, corrupt, repeat bool
	for _, n := range a.notes {
		if len(n.Text) > noteCap {
			t.Errorf("note is %d bytes, over the %d cap: %.80q", len(n.Text), noteCap, n.Text)
		}
		if strings.ContainsAny(n.Text, "\n\r\x1b\u202e") {
			t.Errorf("note keeps a raw control: %.80q", n.Text)
		}
		missing = missing || strings.HasPrefix(n.Text, "no oracle evidence for a confirmed candidate: pocs/")
		corrupt = corrupt || strings.Contains(n.Text, " corrupt: ")
		repeat = repeat || strings.Contains(n.Text, " repeats finding id ")
	}
	if !missing || !corrupt || !repeat {
		t.Errorf("want the missing, corrupt and repeat notes (%v %v %v):\n%s", missing, corrupt, repeat, noteTexts(a))
	}
}

// TestCompactFootKeepsTheProxyID: on a short terminal the evidence pane's
// one-line foot names its source with what matters most first: the proxy
// log entry's ID when proxy.jsonl supplied any part of the exchange
// (request and response, response only, request only, or the last
// exchange on the route), else the pocs file. The 80-column pane then cuts
// the words after it, not the ID.
func TestCompactFootKeepsTheProxyID(t *testing.T) {
	foot := func(m *model, id string) string {
		m.candSel = id
		return lines(plain(m.render()))[computeLayout(80, 24).TopH-1]
	}
	t.Run("fixture", func(t *testing.T) {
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
		m := replayModel(t, evs, 80, 24, modeNone, false)
		m.arts = loadArtifacts(dir, evs)
		m.done = true
		m.st.merge(&m.arts)
		fromProxy, fromFile := 0, 0
		for _, c := range m.st.cands {
			x := m.arts.evidence[c.ID]
			switch {
			case x == nil:
			case strings.Contains(x.Source, "from proxy.jsonl px-"):
				fromProxy++
				id := x.Source[strings.Index(x.Source, "px-"):]
				id = id[:strings.IndexByte(id, ' ')]
				if got := foot(m, c.ID); !strings.Contains(got, "CONFIRMED  "+id+" · ") {
					t.Errorf("%s: the foot does not lead with %s: %q", c.ID, id, got)
				}
			case strings.HasPrefix(x.Source, "oracle evidence, pocs/"):
				fromFile++
				if got := foot(m, c.ID); !strings.Contains(got, "CONFIRMED  pocs/") {
					t.Errorf("%s: the foot does not lead with the pocs file: %q", c.ID, got)
				}
			}
		}
		if fromProxy == 0 || fromFile == 0 {
			t.Fatalf("the fixture lacks evidence filled from proxy.jsonl (%d) or carried whole (%d)", fromProxy, fromFile)
		}
	})
	t.Run("request only and route", func(t *testing.T) {
		dir := t.TempDir()
		confirmedRun(t, dir, "r", "p")
		writeJSON(t, filepath.Join(dir, "pocs", "r.json"), pocFinding("r", "/poc",
			core.Evidence{Kind: core.OracleCanary, Response: &core.HTTPResponse{Status: 200}, ProxyLogRef: "px-req"}))
		mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"), strings.Join([]string{
			`{"id":"px-req","request":{"method":"GET","url":"http://zt-target/r"}}`,
			`{"id":"px-route","request":{"method":"GET","url":"http://zt-target/route"},"response":{"status":200}}`,
		}, "\n")+"\n")
		t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		var evs []events.Event
		for _, c := range [][2]string{{"r", "/r"}, {"p", "/route"}} {
			evs = append(evs,
				events.Event{Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: c[0], Class: "injection", Method: "GET", Route: c[1]},
				events.Event{Kind: events.EventOracleVerdict, Time: t0, Stage: "confirm", CandidateID: c[0], Oracle: "canary", Verdict: "confirmed"})
		}
		m := replayModel(t, evs, 80, 24, modeNone, false)
		m.arts = loadArtifacts(dir, evs)
		m.done = true
		m.st.merge(&m.arts)
		for id, want := range map[string]string{
			"r": "px-req · request from proxy.jsonl",
			// p's pocs file gives no exchange: the proxy log's last
			// exchange on its route is not taken for it.
			"p": "no exchange · see the notes",
		} {
			c := m.st.candidateFor(id)
			if x := exchangeFor(c, m.arts); x == nil || x.brief() != want {
				t.Errorf("%s: brief %+v, want %q", id, x, want)
			}
			if got := foot(m, id); !strings.Contains(got, "CONFIRMED  "+want[:strings.Index(want, " · ")+len(" · ")]) {
				t.Errorf("%s: foot %q does not lead with the ID of %q", id, got, want)
			}
		}
	})
}

// TestProxyCallMatchEdges: matching a tool call to the proxy log entry
// logged while it ran takes a cited entry too, not only the uncited ones,
// ignores an entry logged outside the call, and never takes a line that
// does not decode as a whole entry, which it does not count either, as
// report.html never decodes an uncited line.
func TestProxyCallMatchEdges(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	evs := []events.Event{
		{Kind: events.EventToolCalled, Time: t0, Agent: "x", Tool: "http_request", Method: "GET", Route: "/r"},
		{Kind: events.EventToolReturned, Time: t0.Add(time.Second), Agent: "x", Tool: "http_request", Method: "GET", Route: "/r", HTTPStatus: 200},
	}
	ref := callRef{"x", 1}
	at := func(d time.Duration) string { return t0.Add(d).Format(time.RFC3339Nano) }
	t.Run("cited entry is the last on its route", func(t *testing.T) {
		dir := t.TempDir()
		confirmedRun(t, dir, "a")
		writeJSON(t, filepath.Join(dir, "pocs", "a.json"), pocFinding("a", "/poc", core.Evidence{Kind: core.OracleCanary, ProxyLogRef: "px-cited"}))
		mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"),
			`{"id":"px-old","time":"`+at(-time.Hour)+`","request":{"method":"GET","url":"http://zt-target/r"},"response":{"status":500}}`+"\n"+
				`{"id":"px-cited","time":"`+at(500*time.Millisecond)+`","request":{"method":"GET","url":"http://zt-target/r"},"response":{"status":200}}`+"\n"+
				`{"id":"px-later","time":"`+at(time.Hour)+`","request":{"method":"GET","url":"http://zt-target/r"},"response":{"status":500}}`+"\n")
		a := loadArtifacts(dir, evs)
		if m := a.calls[planned(a, ref)]; m == nil || m.n != 1 || m.x == nil || !strings.Contains(m.x.Source, "px-cited") {
			t.Errorf("call: %+v, want the cited entry px-cited alone", m)
		}
	})
	t.Run("undecodable later copy is not routed", func(t *testing.T) {
		dir := t.TempDir()
		confirmedRun(t, dir, "a")
		writeJSON(t, filepath.Join(dir, "pocs", "a.json"), pocFinding("a", "/poc"))
		// The second line's ID and request decode, its response does not:
		// a partial decode must not replace the good entry.
		mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"),
			`{"id":"px-good","time":"`+at(100*time.Millisecond)+`","request":{"method":"GET","url":"http://zt-target/r"},"response":{"status":200}}`+"\n"+
				`{"id":"px-bad","time":"`+at(200*time.Millisecond)+`","request":{"method":"GET","url":"http://zt-target/r"},"response":5}`+"\n")
		a := loadArtifacts(dir, evs)
		if m := a.calls[planned(a, ref)]; m == nil || m.n != 1 || m.x == nil || !strings.Contains(m.x.Source, "px-good") {
			t.Errorf("call: %+v, want the good entry px-good alone", m)
		}
		if notes := noteTexts(a); strings.Contains(notes, "proxy.jsonl") {
			t.Errorf("an uncited line was noted:\n%s", notes)
		}
		if page := reportPage(t, dir); strings.Contains(page, "proxy.jsonl:") {
			t.Error("report.html noted an uncited line")
		}
	})
}

// TestWideSourceKeepsThePoCFile: at 100 columns the evidence pane's
// SOURCE row is too narrow for a proxy-filled source and its pocs file on
// one line, so it takes two, broken between words, and names the whole
// file; a source that fits keeps one line.
func TestWideSourceKeepsThePoCFile(t *testing.T) {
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
	frame := func(w, h int, id string) []string {
		m := replayModel(t, evs, w, h, modeNone, false)
		m.arts = loadArtifacts(dir, evs)
		m.done = true
		m.st.merge(&m.arts)
		m.candSel = id
		m.focus, m.detailSrc = paneDetail, paneCands
		return lines(plain(m.render()))
	}
	source := func(out []string) int {
		return slices.IndexFunc(out, func(l string) bool { return strings.Contains(l, "SOURCE     ") })
	}
	for _, h := range []int{30, 34} {
		out := frame(100, h, runID+"-003")
		i := source(out)
		if i < 0 || i+1 >= len(out) {
			t.Fatalf("100x%d: no SOURCE row:\n%s", h, strings.Join(out, "\n"))
		}
		first, second := out[i], out[i+1]
		if !strings.Contains(first, "SOURCE     response from proxy.jsonl px-000057 · oracle ") ||
			!strings.Contains(second, "           evidence, pocs/"+runID+"-003.json ") ||
			strings.Contains(first+second, "…") {
			t.Errorf("100x%d: the SOURCE rows do not name the whole pocs file:\n%s\n%s", h, first, second)
		}
	}
	// A file name is never split: here it moves whole to the second line.
	out := frame(100, 30, runID+"-006")
	if i := source(out); i < 0 || !strings.Contains(out[i], "SOURCE     oracle evidence, ") || !strings.Contains(out[i+1], "           pocs/"+runID+"-006.json ") {
		t.Errorf("100x30: the file name should move whole to the second line:\n%s", strings.Join(out, "\n"))
	}
	out = frame(120, 34, runID+"-006")
	if i := source(out); i < 0 || !strings.Contains(out[i], "SOURCE     oracle evidence, pocs/"+runID+"-006.json ") || strings.Contains(out[i+1], "pocs/") {
		t.Errorf("120x34: a source that fits should keep one line:\n%s", strings.Join(out, "\n"))
	}
}
