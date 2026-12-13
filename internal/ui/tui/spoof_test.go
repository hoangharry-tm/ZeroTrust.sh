package tui

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// spoofedVerdicts differ from "confirmed" only by bytes the sanitiser drops
// (colour codes). Matching on sanitised text would read each as confirmed.
var spoofedVerdicts = []string{
	"\x1b[32mconfirmed",
	"confirmed\x1b[0m",
	"con\x1b[1mfirmed",
}

// confirmedWord matches the CONFIRMED verdict word but not UNCONFIRMED.
var confirmedWord = regexp.MustCompile(`\bCONFIRMED\b`)

func spoofEvents() []events.Event {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var evs []events.Event
	for i, v := range spoofedVerdicts {
		id := "20261212-120000-beef-00" + string(rune('1'+i))
		at := t0.Add(time.Duration(i) * time.Second)
		evs = append(evs,
			events.Event{Kind: events.EventCandidateSubmitted, Time: at, Stage: "attack", CandidateID: id,
				Class: "sqli", Title: "spoof " + string(rune('a'+i)), Method: "GET", Route: "/s"},
			events.Event{Kind: events.EventOracleVerdict, Time: at, Stage: "confirm", CandidateID: id,
				Oracle: "canary", Verdict: v})
	}
	return evs
}

// rowsFor returns the rendered candidate-table lines that carry title.
func rowsFor(out, title string) []string {
	var rows []string
	for _, l := range lines(out) {
		if strings.Contains(l, title) && strings.Contains(l, "GET /s") {
			rows = append(rows, l)
		}
	}
	return rows
}

// TestSpoofedVerdictIsUnknown: a verdict that differs from a known word only
// by hidden escape codes is UNKNOWN, never CONFIRMED, in the state and in
// every rendered view, from events and from run.json alike.
func TestSpoofedVerdictIsUnknown(t *testing.T) {
	m := replayModel(t, spoofEvents(), 200, 60, modeNone, true)
	if len(m.st.cands) != len(spoofedVerdicts) {
		t.Fatalf("want %d candidates, got %d", len(spoofedVerdicts), len(m.st.cands))
	}
	for _, c := range m.st.cands {
		if v := c.verdictOf(); v != verdictUnknown {
			t.Errorf("%s: verdict %q, want unknown", c.Title, v)
		}
		if raw := c.rawOf(); !strings.Contains(raw, `\x1b`) {
			t.Errorf("%s: raw verdict %q does not show the escape", c.Title, raw)
		}
	}
	out := plain(m.render())
	for i := range spoofedVerdicts {
		title := "spoof " + string(rune('a'+i))
		rows := rowsFor(out, title)
		if len(rows) == 0 {
			t.Fatalf("%s: no row in\n%s", title, out)
		}
		for _, r := range rows {
			if confirmedWord.MatchString(r) || strings.Contains(r, "▌") {
				t.Errorf("%s renders as confirmed: %q", title, r)
			}
			if !strings.Contains(r, "UNKNOWN") {
				t.Errorf("%s: row %q does not say UNKNOWN", title, r)
			}
		}
	}
	everyView(m, func(where string) {
		if where == "help" {
			return // the help legend names every verdict word
		}
		if confirmedWord.MatchString(plain(m.render())) {
			t.Errorf("%s: a spoofed verdict renders as CONFIRMED", where)
		}
	})

	// The same values as run.json's final verdicts, and an unconfirmed entry
	// that claims "confirmed" exactly, are UNKNOWN too.
	dir := t.TempDir()
	var unconf []map[string]any
	for i, v := range append(append([]string{}, spoofedVerdicts...), "confirmed") {
		unconf = append(unconf, map[string]any{"id": "20261212-120000-beef-00" + string(rune('1'+i)),
			"class": "sqli", "title": "final " + string(rune('a'+i)), "verdict": v})
	}
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r", "unconfirmed_candidates": unconf})
	a := loadArtifacts(dir, nil)
	s := newRunState()
	s.merge(&a)
	if len(s.cands) != len(unconf) {
		t.Fatalf("want %d candidates from run.json, got %d", len(unconf), len(s.cands))
	}
	for _, c := range s.cands {
		if v := c.verdictOf(); v != verdictUnknown {
			t.Errorf("run.json %s: verdict %q, want unknown", c.Title, v)
		}
	}
}

// TestSpoofedNamesAreNotKnown: stage names, stage statuses, agent names and
// candidate IDs are matched on their raw bytes. A name that differs from a
// known one only by hidden escape codes is a different, visibly quoted name.
func TestSpoofedNamesAreNotKnown(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	id := "20261212-120000-beef-001"
	s := newRunState()
	for _, e := range []events.Event{
		{Kind: events.EventStageStarted, Time: t0, Stage: "recon"},
		{Kind: events.EventStageEnded, Time: t0, Stage: "recon", Status: "\x1b[32mcomplete"},
		{Kind: events.EventStageStarted, Time: t0, Stage: "\x1b[1mconfirm"},
		{Kind: events.EventAgentInvoked, Time: t0, Agent: "\x1b[1mplanner"},
		{Kind: events.EventCandidateSubmitted, Time: t0, CandidateID: id, Title: "real"},
		{Kind: events.EventOracleVerdict, Time: t0, CandidateID: "\x1b[0m" + id, Verdict: "confirmed"},
		{Kind: events.EventOracleVerdict, Time: t0, CandidateID: id, Verdict: "unconfirmed"},
	} {
		s.apply(e)
	}
	recon := s.stageFor("recon")
	if recon.Status != statusOther {
		t.Errorf("recon status %q, want other", recon.Status)
	}
	if w, _ := stageWord(recon); w == "done" || !strings.Contains(w, `\x1b`) {
		t.Errorf("recon status shows %q, want the quoted raw value", w)
	}
	if c := s.stageFor("confirm"); c.Status != statusQueued {
		t.Errorf("a spoofed stage name started the confirm stage (status %q)", c.Status)
	}
	if a := s.agentByName["\x1b[1mplanner"]; a == nil || a.isPlanner || a.Name == "planner" {
		t.Errorf("a spoofed agent name became the planner: %+v", a)
	}
	if _, ok := s.agentByName["planner"]; ok {
		t.Error("a spoofed agent name registered the planner")
	}
	real := s.candByID[id]
	if real == nil || real.verdictOf() != verdictUnconfirmed {
		t.Errorf("a verdict for a spoofed candidate ID reached the real candidate: %+v", real)
	}
}
