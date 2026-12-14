package tui

import (
	"os"
	"path/filepath"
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
