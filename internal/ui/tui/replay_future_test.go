package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// TestReplayShowsNoFuture: a replay reads run.json and pocs/ before its
// first event, but they were written after the confirm stage. Stepped to
// before a confirmed candidate's verdict event, the evidence pane shows
// no pocs evidence, no DETAIL, PROVEN BY, evidence cap or ROUTE from the
// PoC, and the table no verdict and no route taken from the PoC; it says
// no verdict has arrived. Once the verdict event is replayed it shows them
// all, as the finished view does.
func TestReplayShowsNoFuture(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed": []map[string]any{{"id": id, "class": "injection"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	ev := make([]core.Evidence, capItems)
	for i := range ev {
		ev[i] = core.Evidence{Kind: core.OracleCanary, Description: "canary surfaced in the response to PoC request 1",
			Request:  &core.HTTPRequest{Method: "GET", URL: "http://zt-target:8080/items?id=1"},
			Response: &core.HTTPResponse{Status: 200, Body: []byte("confirm-time body")}}
	}
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/items?id=1", ev...))
	evs := []events.Event{
		{Seq: 1, Kind: events.EventStageStarted, Time: t0, Stage: "attack"},
		{Seq: 2, Kind: events.EventCandidateSubmitted, Time: t0.Add(time.Second), Stage: "attack", CandidateID: id, Class: "injection"},
		{Seq: 3, Kind: events.EventStageEnded, Time: t0.Add(2 * time.Second), Stage: "attack"},
		{Seq: 4, Kind: events.EventStageStarted, Time: t0.Add(3 * time.Second), Stage: "confirm"},
		{Seq: 5, Kind: events.EventOracleVerdict, Time: t0.Add(4 * time.Second), Stage: "confirm", CandidateID: id, Class: "injection", Oracle: "canary", Verdict: "confirmed"},
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(loadArtifacts(dir, evs))
	future := []string{"confirm-time body", "canary surfaced", "pocs/" + id + ".json", "from the PoC request", shownCap, "CONFIRMED", "/items"}
	frame := func() string {
		m.candSel = id
		return plain(m.render())
	}
	for i, e := range evs {
		m.st.apply(e)
		f := frame()
		if e.Kind != events.EventOracleVerdict {
			if i >= 1 {
				for _, w := range future {
					if strings.Contains(f, w) {
						t.Errorf("after event %d, before the verdict, the frame shows %q:\n%s", e.Seq, w, f)
					}
				}
				if !strings.Contains(f, "No verdict yet") || !strings.Contains(f, "PROVEN BY  — no verdict yet") {
					t.Errorf("after event %d the pane does not say no verdict has arrived:\n%s", e.Seq, f)
				}
			}
			continue
		}
		for _, w := range future {
			if !strings.Contains(f, w) {
				t.Errorf("after the verdict event the frame lacks %q:\n%s", w, f)
			}
		}
	}
}

// TestKeybarModeWidth: the key bar gives its mode word one width, the
// widest an engine run can show, so the hints after it stay in place as
// the replay moves from stage to stage and pauses.
func TestKeybarModeWidth(t *testing.T) {
	evs := fixture(t, "vulnapp-full")
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	col, words := -1, map[string]bool{}
	check := func() {
		bar := lineText(m.keybar(computeLayout(m.w, m.h)))
		i := strings.Index(bar, "tab pane")
		if i < 0 {
			t.Fatalf("key bar lacks its hints: %q", bar)
		}
		words[m.modeWord()] = true
		if col >= 0 && i != col {
			t.Errorf("mode %q puts the hints at column %d, not %d: %q", m.modeWord(), i, col, bar)
		}
		col = i
	}
	for _, e := range evs {
		m.st.apply(e)
		check()
	}
	m.ctl.togglePause()
	check()
	if len(words) < 4 {
		t.Errorf("the replay showed too few modes to test: %v", words)
	}
	for _, w := range append(append([]string{}, modeWords...), "TEARDOWN", "CANCELLING") {
		if width(w) > modeWidth {
			t.Errorf("%q is wider than modeWidth %d", w, modeWidth)
		}
	}
}

// TestReplayClockRunsBetweenEvents: while a replay waits for its next
// event, its clock runs at the replay's speed from the last event's time,
// never past the next event's, stands still while paused, and keeps its
// place across a speed change. Outside a wait it is the last event's time.
func TestReplayClockRunsBetweenEvents(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	wall := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	m := replayModel(t, []events.Event{{Seq: 1, Kind: events.EventStageStarted, Time: t0, Stage: "confirm"}}, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(4)
	m.ctl.nowFn = func() time.Time { return wall }
	if got := m.clock(); !got.Equal(t0) {
		t.Fatalf("before a wait the clock is %v, want the last event's %v", got, t0)
	}
	m.ctl.gap(t0, t0.Add(30*time.Second))
	step := func(d time.Duration, want time.Duration) {
		t.Helper()
		wall = wall.Add(d)
		if got := m.clock().Sub(t0); got != want {
			t.Errorf("clock at +%v of run time, want +%v", got, want)
		}
	}
	step(2*time.Second, 8*time.Second) // 4x
	m.ctl.togglePause()
	step(5*time.Second, 8*time.Second) // paused: still
	m.ctl.togglePause()
	step(time.Second, 12*time.Second)
	m.ctl.scale(0.5) // 2x from here
	step(time.Second, 14*time.Second)
	step(time.Minute, 30*time.Second) // never past the next event
	m.ctl.gap(time.Time{}, time.Time{})
	step(time.Second, 0) // not waiting: the last event's time
	m.done = true
	m.ctl.gap(t0, t0.Add(30*time.Second))
	step(time.Second, 0) // a finished replay shows run time only
}

// TestReplayGapEndsAtEvent: when the replay yields an event after a wait,
// its position is that event's time, and it stays there until the next
// wait begins: a frame drawn before the view applies the event never shows
// an earlier time than the frame before it.
func TestReplayGapEndsAtEvent(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	c := newReplayCtl(maxSpeed)
	evs := []events.Event{{Seq: 1, Time: t0}, {Seq: 2, Time: t0.Add(time.Millisecond)}, {Seq: 3, Time: t0.Add(2 * time.Millisecond)}}
	n := 0
	var last time.Time
	err := c.replay(context.Background(), evs, time.Second, func(e events.Event) {
		n++
		p, ok := c.position()
		if n > 1 && (!ok || !p.Equal(e.Time)) {
			t.Errorf("event %d: position %v (%v), want the event's time %v", n, p, ok, e.Time)
		}
		if ok && p.Before(last) {
			t.Errorf("event %d: position went back from %v to %v", n, last, p)
		}
		if ok {
			last = p
		}
	})
	if err != nil || n != len(evs) {
		t.Fatalf("replay: %v, %d events", err, n)
	}
	if p, ok := c.position(); !ok || !p.Equal(evs[2].Time) {
		t.Errorf("after the last event the position is %v (%v), want %v", p, ok, evs[2].Time)
	}
}

// TestReplayOpenCallShowsNoEntry: a replay matches tool calls to proxy.jsonl
// entries from all its events at load, but a call shows its entry only
// once the replay has reached the call's tool_returned event. Stepped to
// between execute_tool and tool_returned, the call pane shows the call as
// running, with no entry's status, body or ID.
func TestReplayOpenCallShowsNoEntry(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := matchEvents(t0, false)
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(loadArtifacts(matchDir(t, t0, 500*time.Millisecond), evs))
	for _, e := range evs[:2] { // up to execute_tool
		m.st.apply(e)
	}
	k := m.st.agents[0].Calls[0]
	x := callExchange(k, m.arts, m.st.n)
	if strings.Contains(x.Source, "px-0") || x.EntryStatus != 0 || x.RespHead != "(waiting for the tool)" {
		t.Errorf("an open call shows its entry: source %q, status %d, response %q", x.Source, x.EntryStatus, x.RespHead)
	}
	m.focus, m.leftActive, m.leftSel, m.detailSrc = paneLeft, true, "c:"+k.Agent+":"+strconv.Itoa(k.ID), paneLeft
	m.st.agents[0].Expanded = true
	if f := plain(m.render()); strings.Contains(f, "px-0") || strings.Contains(f, "200") || !strings.Contains(f, "running") {
		t.Errorf("the frame shows the open call's entry:\n%s", f)
	}
	m.st.apply(evs[2]) // tool_returned
	if x := callExchange(k, m.arts, m.st.n); !strings.HasPrefix(x.Source, "proxy.jsonl px-0 ·") || x.EntryStatus != 200 {
		t.Errorf("a returned call lacks its entry: %q", x.Source)
	}
}

// TestReplayHoldsVerdictNotes: notes built at load that tell of a verdict
// or of evidence are held back in a replay. run.json confirms a, b and e
// and lists a twice. pocs/ holds a's file, past the evidence cap; z.json,
// which repeats a's ID; e's file, which cites a proxy_log_ref proxy.jsonl
// lacks; c.json, which is corrupt; and d.json, a directory. b's file is
// missing. Before any event only the note about proxy.jsonl's own lines
// shows; a's notes show once a's verdict is replayed, b's once b's is,
// e's once e's is, and run.json's repeat note and the notes on files that
// name no candidate at the merge.
func TestReplayHoldsVerdictNotes(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	confirmed := []map[string]any{{"id": "a", "class": "xss"}, {"id": "b", "class": "xss"}, {"id": "e", "class": "xss"}, {"id": "a", "class": "xss"}}
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "confirmed": confirmed})
	if err := os.MkdirAll(filepath.Join(dir, "pocs", "d.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	capPoC(t, dir, "a")
	writeJSON(t, filepath.Join(dir, "pocs", "z.json"), pocFinding("a", "/again"))
	writeJSON(t, filepath.Join(dir, "pocs", "e.json"), pocFinding("e", "/e", core.Evidence{Kind: core.OracleCanary, ProxyLogRef: "px-gone"}))
	writeJSON(t, filepath.Join(dir, "pocs", "n.json"), pocFinding("", "/n"))
	if err := os.WriteFile(filepath.Join(dir, "pocs", "c.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var evs []events.Event
	for i, id := range []string{"a", "b", "e"} {
		evs = append(evs, events.Event{Seq: uint64(i + 1), Kind: events.EventCandidateSubmitted, Time: t0.Add(time.Duration(i) * time.Second), Stage: "attack", CandidateID: id, Class: "xss"})
	}
	for i, id := range []string{"a", "b", "e"} {
		evs = append(evs, events.Event{Seq: uint64(i + 4), Kind: events.EventOracleVerdict, Time: t0.Add(time.Duration(i+3) * time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"})
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(loadArtifacts(dir, evs))
	const (
		file    = "proxy.jsonl: 1 line(s)"
		capped  = "pocs/a.json holds"
		again   = "pocs/z.json repeats finding id a"
		missing = "pocs/b.json is missing"
		ref     = "pocs/e.json: proxy_log_ref px-gone"
		corrupt = "pocs/c.json corrupt"
		folder  = "pocs/d.json"
		noID    = "pocs/n.json has no finding id"
		repeat  = "run.json lists 1 candidate(s) more than once"
	)
	check := func(when string, want ...string) {
		t.Helper()
		var got strings.Builder
		m.eachNote(func(n note) { got.WriteString(n.Text + "\n") })
		for _, w := range []string{file, capped, again, missing, ref, corrupt, folder, noID, repeat} {
			if strings.Contains(got.String(), w) != slices.Contains(want, w) {
				t.Errorf("%s: note %q shown: %v, want %v:\n%s", when, w, !slices.Contains(want, w), slices.Contains(want, w), got.String())
			}
		}
		if m.hasNotes() != (got.Len() > 0) {
			t.Errorf("%s: hasNotes disagrees with the notes shown", when)
		}
	}
	check("before any event", file)
	for _, e := range evs[:3] {
		m.st.apply(e)
	}
	check("all submitted", file)
	m.st.apply(evs[3])
	check("a's verdict", file, capped, again)
	m.st.apply(evs[4])
	check("b's verdict", file, capped, again, missing)
	m.st.apply(evs[5])
	check("e's verdict", file, capped, again, missing, ref)
	m.done = true
	m.st.merge(&m.arts)
	check("the merge", file, capped, again, missing, ref, corrupt, folder, noID, repeat)
}

// TestRefNotesHeldForTheirFinding: every form of the proxy_log_ref note is
// held for the finding whose file it names.
func TestRefNotesHeldForTheirFinding(t *testing.T) {
	for _, ok := range []bool{true, false} {
		for _, n := range []int{1, 2} {
			a := artifacts{refsOK: ok}
			a.refNote("k", "pocs/f.json", n, "px-1")
			if len(a.notes) != 1 || a.notes[0].holdID != "k" {
				t.Errorf("refsOK %v, %d refs: notes %+v, want one held for k", ok, n, a.notes)
			}
		}
	}
}

// TestReplayCapCountsOnlyShownNotes: past maxNotes, the closing "+N more"
// note counts only notes not held, and a held note takes no shown note's
// place. With 101 corrupt pocs files and nothing else to note, a replay's
// first frame has no notes at all: no notes row, no "+1 more"; the merge
// shows 100 of them and "+1 more".
func TestReplayCapCountsOnlyShownNotes(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	for i := range maxNotes + 1 {
		mustWriteFile(t, filepath.Join(dir, "pocs", fmt.Sprintf("bad-%03d.json", i)), "{not json")
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(loadArtifacts(dir, nil))
	noNotes(t, m, "before any event")

	m.done = true
	m.st.merge(&m.arts)
	ns := m.notes()
	if len(ns) != maxNotes+1 || ns[maxNotes].Text != "+1 more run-directory notes not shown" {
		t.Fatalf("after the merge: %d notes, the last %q", len(ns), ns[len(ns)-1].Text)
	}
	if !regexp.MustCompile(`notes +` + strconv.Itoa(maxNotes+1) + ` notes`).MatchString(plain(m.render())) {
		t.Errorf("after the merge the stage list has no notes row:\n%s", plain(m.render()))
	}
}

// TestReplayCapSkipsHeldNotes: a candidate's 101 notes, behind 150 notes
// the merge holds, show as 100 and "+1 more" once its verdict event is
// replayed: the held notes neither take their places nor add to the count.
func TestReplayCapSkipsHeldNotes(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	for i := range 150 {
		mustWriteFile(t, filepath.Join(dir, "pocs", fmt.Sprintf("0-bad-%03d.json", i)), "{not json")
	}
	for i := range maxNotes + 2 {
		writeJSON(t, filepath.Join(dir, "pocs", fmt.Sprintf("a-%03d.json", i)), pocFinding("a", "/a"))
	}
	evs := []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: "a", Class: "xss"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: "a", Verdict: "unconfirmed"},
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.setArts(loadArtifacts(dir, evs))
	noNotes(t, m, "before any event")
	m.st.apply(evs[0])
	noNotes(t, m, "a submitted")

	m.st.apply(evs[1])
	ns := m.notes()
	if len(ns) != maxNotes+1 {
		t.Fatalf("after a's verdict: %d notes, want %d", len(ns), maxNotes+1)
	}
	for _, n := range ns[:maxNotes] {
		if !strings.Contains(n.Text, "repeats finding id a") {
			t.Fatalf("after a's verdict a held note is shown: %q", n.Text)
		}
	}
	if last := ns[maxNotes].Text; last != "+1 more run-directory notes not shown" {
		t.Errorf("after a's verdict the closing note = %q", last)
	}

	m.done = true
	m.st.merge(&m.arts)
	ns = m.notes()
	// The corrupt files come first: 100 of them shown; 50 more, the 101
	// repeats and the merge's orphan note (a is not in run.json) counted.
	if len(ns) != maxNotes+1 || !strings.Contains(ns[0].Text, "corrupt") {
		t.Fatalf("after the merge: %d notes, the first %q", len(ns), ns[0].Text)
	}
	if last := ns[maxNotes].Text; last != "+152 more run-directory notes not shown" {
		t.Errorf("after the merge the closing note = %q", last)
	}
}

// noNotes fails unless m has no note to show: hasNotes is false, the notes
// list empty, and the frame has no notes row and no "+N more" note.
func noNotes(t *testing.T, m *model, when string) {
	t.Helper()
	if m.hasNotes() {
		t.Errorf("%s: hasNotes() is true while every note is held", when)
	}
	if ns := m.notes(); len(ns) > 0 {
		t.Errorf("%s: %d notes shown, the first %q", when, len(ns), ns[0].Text)
	}
	for _, r := range m.leftRows() {
		if r.kind == lkNotes {
			t.Errorf("%s: the stage list has a notes row", when)
		}
	}
	f := plain(m.render())
	if regexp.MustCompile(`notes +[0-9]+ note`).MatchString(f) || strings.Contains(f, "more run-directory notes") {
		t.Errorf("%s: the frame shows a note:\n%s", when, f)
	}
}
