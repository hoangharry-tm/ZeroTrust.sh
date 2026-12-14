package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// TestLongMethodKeepsTheRoute: a 600-byte method is cut at
// runfs.MaxMethodBytes wherever a view shows one, so the route or URL
// after it stays visible: report.html's trace rows for a tool call and a
// candidate, the TUI's call row and its REQUEST head, and the evidence
// REQUEST head.
func TestLongMethodKeepsTheRoute(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	long := strings.Repeat("M", 600)
	tooLong := strings.Repeat("M", runfs.MaxMethodBytes+1)
	dir := t.TempDir()
	confirmedRun(t, dir, id)
	f := pocFinding(id, "/poc-url", core.Evidence{Kind: core.OracleCanary,
		Request: &core.HTTPRequest{Method: long, URL: "http://zt-target/evidence-url"}})
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventStageStarted, Time: t0, Stage: "attack"},
		{Seq: 2, Kind: events.EventToolCalled, Time: t0, Stage: "attack", Agent: "x", Tool: "http_request", Method: long, Route: "/tool-route"},
		{Seq: 3, Kind: events.EventToolReturned, Time: t0.Add(time.Second), Stage: "attack", Agent: "x", Tool: "http_request", Method: long, Route: "/tool-route", HTTPStatus: 200},
		{Seq: 4, Kind: events.EventCandidateSubmitted, Time: t0.Add(2 * time.Second), Stage: "attack", CandidateID: id, Class: "injection", Method: long, Route: "/cand-route"},
		{Seq: 5, Kind: events.EventOracleVerdict, Time: t0.Add(3 * time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
	}, nil)

	// report.html: each trace row keeps its route.
	i := strings.Index(v.page, `id="trace"`)
	if i < 0 {
		t.Fatal("report.html has no Trace section")
	}
	trace := v.page[i:]
	trace = trace[:strings.Index(trace, "</section>")]
	for _, r := range []string{"/tool-route", "/cand-route"} {
		if !strings.Contains(trace, tooLong[:runfs.MaxMethodBytes-3]) || !strings.Contains(trace, r) {
			t.Errorf("report.html's trace lacks the method or the route %q", r)
		}
	}
	if strings.Contains(trace, tooLong) {
		t.Error("report.html's trace shows a method past runfs.MaxMethodBytes")
	}

	// TUI: the call row, at 120x44 too, where the left pane is narrow:
	// the method gives way to the route (callMethodCols), and the call's
	// REQUEST head shows the method as every view caps it.
	k := v.m.st.agents[0].Calls[0]
	if row := lineText(v.m.callCells(leftRow{call: k}, 80)); !strings.Contains(row, "/tool-route") {
		t.Errorf("the call row lost its route: %q", row)
	}
	v.m.w, v.m.h, v.m.focus = 120, 44, paneLeft
	v.m.st.agents[0].Expanded = true
	if frame := plain(v.m.render()); !strings.Contains(frame, "├ MMMMMMM… /tool-route") && !strings.Contains(frame, "└ MMMMMMM… /tool-route") {
		t.Errorf("at 120x44 the call row lost its route:\n%s", frame)
	}
	if x := callExchange(k, v.m.arts, v.m.st.n); x.ReqHead != runfs.MethodField(long)+" /tool-route" {
		t.Errorf("the call's REQUEST head = %q", x.ReqHead)
	}

	// TUI: the evidence REQUEST head keeps the URL on its first line.
	x := v.m.arts.evidence[key(id)]
	if x == nil {
		t.Fatal("no evidence exchange")
	}
	if first, _, _ := strings.Cut(x.ReqHead, "\n"); !strings.HasSuffix(first, " /evidence-url") || strings.Contains(first, tooLong) {
		t.Errorf("the evidence REQUEST head starts %q", first)
	}
}

// missingRun is a run directory whose run.json confirms n IDs, m0000 on,
// with no pocs file for any of them, and the events that submit and
// confirm one of them, m<named>.
func missingRun(t testing.TB, n, named int) (string, []events.Event) {
	dir := t.TempDir()
	conf := make([]map[string]any, n)
	for i := range conf {
		conf[i] = map[string]any{"id": fmt.Sprintf("m%04d", i), "class": "xss"}
	}
	b, err := json.Marshal(map[string]any{"run_id": "r1", "confirmed": conf})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	cid := fmt.Sprintf("m%04d", named)
	return dir, []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: cid, Class: "xss"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: cid, Verdict: "confirmed"},
	}
}

// TestMissingPoCNotesBounded: run.json may confirm many IDs with no pocs
// file. Only the first maxNotes missing-evidence notes, and those of
// candidates an event names, are kept; the rest are counted. A replay
// shows a named candidate's note at its verdict event, and the merge
// shows maxNotes notes and counts the rest, as when every note was kept.
func TestMissingPoCNotesBounded(t *testing.T) {
	const n, named = 5000, 4000
	dir, evs := missingRun(t, n, named)
	a := loadArtifacts(dir, evs)
	if len(a.notes) != maxNotes+1 {
		t.Fatalf("%d notes kept, want %d", len(a.notes), maxNotes+1)
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(a)
	noNotes(t, m, "before any event")
	m.st.apply(evs[0])
	noNotes(t, m, "submitted")
	m.st.apply(evs[1])
	want := "no oracle evidence for a confirmed candidate: pocs/m4000.json is missing"
	if ns := m.notes(); len(ns) != 1 || ns[0].Text != want {
		t.Fatalf("after the verdict: %d notes, want only %q", len(ns), want)
	}
	m.done = true
	m.st.merge(&m.arts)
	ns := m.notes()
	if len(ns) != maxNotes+1 || ns[0].Text != "no oracle evidence for a confirmed candidate: pocs/m0000.json is missing" {
		t.Fatalf("after the merge: %d notes, the first %q", len(ns), ns[0].Text)
	}
	if last := ns[maxNotes].Text; last != fmt.Sprintf("+%d more run-directory notes not shown", n-maxNotes) {
		t.Errorf("after the merge the closing note = %q", last)
	}
}

// TestModelsOwnTheirNotes: two models shown one load each keep their own
// notes and index (as a replay frame reads them, before the merge): a note
// added to one, as the merge adds them, is not added to the other.
func TestModelsOwnTheirNotes(t *testing.T) {
	dir, evs := missingRun(t, 3, 0)
	a := loadArtifacts(dir, evs)
	for i := range 3 { // never held: a list of 3 with room for one more
		a.note(fmt.Sprint("file note ", i))
	}
	for range maxNotes + 1 { // held, and one past the cap: counted at load
		a.noteFor("full", "a held note")
	}
	m1 := replayModel(t, nil, 120, 44, modeNone, false)
	m1.setArts(a)
	m2 := replayModel(t, nil, 120, 44, modeNone, false)
	m2.setArts(a)
	for _, e := range evs {
		m1.st.apply(e)
		m2.st.apply(e)
	}
	m1.arts.note("one's own note")
	m2.arts.noteFor("zz", "two's held note")
	m2.arts.note("two's own note")
	for range maxNotes { // one model's notes past the cap are its own too
		m1.arts.note("one's filler note")
	}
	for _, tc := range []struct {
		m          *model
		own, other string
	}{{m1, "one's own note", "two's own note"}, {m2, "two's own note", "one's own note"}} {
		var got strings.Builder
		tc.m.eachNote(func(n note) { got.WriteString(n.Text + "\n") })
		if !strings.Contains(got.String(), tc.own) || strings.Contains(got.String(), tc.other) || (tc.m == m2) == strings.Contains(got.String(), "more run-directory notes") {
			t.Errorf("a model shows another's notes:\n%s", got.String())
		}
	}
}

// BenchmarkReplayFrameNotes: a replay frame before the merge, with every
// missing-evidence note but one held, visits only the notes not held.
func BenchmarkReplayFrameNotes(b *testing.B) {
	dir, evs := missingRun(b, 20000, 15000)
	m := newModel(Options{}, false, nil)
	m.setArts(loadArtifacts(dir, evs))
	m.ctl = newReplayCtl(1)
	for _, e := range evs {
		m.st.apply(e)
	}
	for b.Loop() {
		if !m.hasNotes() || len(m.notes()) != 1 {
			b.Fatal("want the one released note")
		}
	}
}

// TestReplayNotesKeepTheirOrder: before the merge, the notes not held
// keep the order they were made in, whatever their hold keys: the missing
// evidence for a and b (run.json is read first), then proxy.jsonl's.
func TestReplayNotesKeepTheirOrder(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	confirmedRun(t, dir, "a", "b")
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var evs []events.Event
	for i, id := range []string{"b", "a"} {
		evs = append(evs,
			events.Event{Seq: uint64(2*i + 1), Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "xss"},
			events.Event{Seq: uint64(2*i + 2), Kind: events.EventOracleVerdict, Time: t0, Stage: "confirm", CandidateID: id, Verdict: "confirmed"})
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(loadArtifacts(dir, evs))
	for _, e := range evs {
		m.st.apply(e)
	}
	var got []string
	for _, n := range m.notes() {
		got = append(got, n.Text)
	}
	if len(got) != 3 || !strings.Contains(got[0], "pocs/a.json is missing") || !strings.Contains(got[1], "pocs/b.json is missing") || !strings.HasPrefix(got[2], "proxy.jsonl") {
		t.Errorf("notes before the merge, out of order: %q", got)
	}
}

// TestOneMethodCap: every view shows a method of runfs.MaxMethodBytes
// whole, and cuts one byte more: report.html's request pane, the TUI's
// evidence REQUEST head.
func TestOneMethodCap(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	// The cap is pinned as a number, not only as runfs.MaxMethodBytes.
	for _, n := range []int{40, 41} {
		method := strings.Repeat("M", n)
		dir := t.TempDir()
		confirmedRun(t, dir, id)
		writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/poc-url", core.Evidence{Kind: core.OracleCanary,
			Request: &core.HTTPRequest{Method: method, URL: "http://zt-target/evidence-url"}}))
		v := replayAll(t, dir, []events.Event{
			{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection"},
			{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
		}, nil)
		whole := n <= 40
		if strings.Contains(v.page, method+" http://zt-target/evidence-url") != whole {
			t.Errorf("%d-byte method: report.html shows it whole: %v, want %v", n, !whole, whole)
		}
		x := v.m.arts.evidence[key(id)]
		if x == nil {
			t.Fatal("no evidence exchange")
		}
		if strings.HasPrefix(x.ReqHead, method+" /evidence-url") != whole {
			t.Errorf("%d-byte method: the TUI shows it whole: %v, want %v", n, !whole, whole)
		}
	}
}

// TestReplayCapsReleasedNotes: before the merge, more than maxNotes notes
// not held show as maxNotes and one closing note that counts the rest.
func TestReplayCapsReleasedNotes(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	var evs []events.Event
	for _, id := range []string{"a", "b"} {
		for i := range 61 { // the first file is kept, 60 repeat it
			writeJSON(t, filepath.Join(dir, "pocs", fmt.Sprintf("%s-%03d.json", id, i)), pocFinding(id, "/"+id))
		}
		evs = append(evs,
			events.Event{Seq: uint64(len(evs) + 1), Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "xss"},
			events.Event{Seq: uint64(len(evs) + 2), Kind: events.EventOracleVerdict, Time: t0, Stage: "confirm", CandidateID: id, Verdict: "unconfirmed"})
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(loadArtifacts(dir, evs))
	for _, e := range evs {
		m.st.apply(e)
	}
	ns := m.notes()
	if len(ns) != maxNotes+1 {
		t.Fatalf("before the merge: %d notes, want %d", len(ns), maxNotes+1)
	}
	if last := ns[maxNotes].Text; last != "+20 more run-directory notes not shown" {
		t.Errorf("before the merge the closing note = %q", last)
	}
	// a's 60 notes were made first, then b's: 40 of b's are shown.
	for i, n := range ns[:maxNotes] {
		want := "repeats finding id a"
		if i >= 60 {
			want = "repeats finding id b"
		}
		if !strings.Contains(n.Text, want) {
			t.Fatalf("note %d is %q, want one that %s", i, n.Text, want)
		}
	}
}

// BenchmarkReplayFrameManyReleased: a replay frame before the merge with
// many notes released, across many candidates, shows only the first
// maxNotes of them.
func BenchmarkReplayFrameManyReleased(b *testing.B) {
	const cands = 150
	m := newModel(Options{}, false, nil)
	var a artifacts
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for i := range maxNotes {
		for c := range cands {
			a.noteFor(key(fmt.Sprint("c", c)), fmt.Sprint("note ", i))
		}
	}
	m.setArts(a)
	m.ctl = newReplayCtl(1)
	for c := range cands {
		id := fmt.Sprint("c", c)
		m.st.apply(events.Event{Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id})
		m.st.apply(events.Event{Kind: events.EventOracleVerdict, Time: t0, Stage: "confirm", CandidateID: id, Verdict: "unconfirmed"})
	}
	want := fmt.Sprintf("+%d more run-directory notes not shown", cands*maxNotes-maxNotes)
	for b.Loop() {
		ns := m.notes()
		if !m.hasNotes() || len(ns) != maxNotes+1 || ns[maxNotes].Text != want {
			b.Fatal("want maxNotes notes and the closing note")
		}
	}
}

// TestCallRoute: a call row that cannot show "METHOD route" whole cuts a
// method wider than callMethodCols (8) to 7 columns and "…"; a method of
// 8 columns or fewer, every standard one included, is never cut.
func TestCallRoute(t *testing.T) {
	long := "/items?id=1%20UNION%20SELECT%20value%20FROM%20secrets"
	for _, tc := range []struct {
		method, route string
		w             int
		want          string
	}{
		{"GET", "/r", 30, "GET /r"},
		{"OPTIONS", long, 20, "OPTIONS " + "/items?id=1 UNION SELECT value FROM secrets"},
		{"MMMMMMMM", long, 20, "MMMMMMMM /items?id=1 UNION SELECT value FROM secrets"},
		{"MMMMMMMMM", long, 20, "MMMMMMM… /items?id=1 UNION SELECT value FROM secrets"},
		{"MMMMMMMMM", "/r", 20, "MMMMMMMMM /r"},
		{"MMMMMMMMM", "/r", 11, "MMMMMMM… /r"},
		{"MMMMMMMMM", "/r", 12, "MMMMMMMMM /r"}, // an exact fit is whole
		// A mark the cut falls inside is dropped whole.
		{"M⟦U+202E⟧MMMMMMM", long, 20, "M… /items?id=1 UNION SELECT value FROM secrets"},
		{"⟦U+202E⟧MMMMMMM", long, 20, "… /items?id=1 UNION SELECT value FROM secrets"},
		{"MMMMMMM⟦U+202E⟧", long, 20, "MMMMMMM… /items?id=1 UNION SELECT value FROM secrets"},
	} {
		if got := callRoute(tc.method, tc.route, tc.w); got != tc.want {
			t.Errorf("callRoute(%q, %q, %d) = %q, want %q", tc.method, tc.route, tc.w, got, tc.want)
		}
	}
}
