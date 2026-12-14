package tui

import (
	"context"
	"os"
	"path/filepath"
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

// TestReplayGapEndsAtEvent: the replay is marked as waiting only between
// events; when it yields an event, the clock is that event's time again.
func TestReplayGapEndsAtEvent(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	c := newReplayCtl(maxSpeed)
	evs := []events.Event{{Seq: 1, Time: t0}, {Seq: 2, Time: t0.Add(time.Millisecond)}, {Seq: 3, Time: t0.Add(2 * time.Millisecond)}}
	n := 0
	err := c.replay(context.Background(), evs, time.Second, func(events.Event) {
		n++
		if _, ok := c.position(); ok {
			t.Errorf("event %d: the replay is still marked as waiting", n)
		}
	})
	if err != nil || n != len(evs) {
		t.Fatalf("replay: %v, %d events", err, n)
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
	x := callExchange(k, m.arts)
	if strings.Contains(x.Source, "px-0") || x.EntryStatus != 0 || x.RespHead != "(waiting for the tool)" {
		t.Errorf("an open call shows its entry: source %q, status %d, response %q", x.Source, x.EntryStatus, x.RespHead)
	}
	m.focus, m.leftActive, m.leftSel, m.detailSrc = paneLeft, true, "c:"+k.Agent+":"+strconv.Itoa(k.ID), paneLeft
	m.st.agents[0].Expanded = true
	if f := plain(m.render()); strings.Contains(f, "px-0") || strings.Contains(f, "200") || !strings.Contains(f, "running") {
		t.Errorf("the frame shows the open call's entry:\n%s", f)
	}
	m.st.apply(evs[2]) // tool_returned
	if x := callExchange(k, m.arts); !strings.HasPrefix(x.Source, "proxy.jsonl px-0 ·") || x.EntryStatus != 200 {
		t.Errorf("a returned call lacks its entry: %q", x.Source)
	}
}
