package tui

import (
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// TestUnconfirmedCandidateMatchesNoExchange: the stalled run's proxy log
// holds two GET /items exchanges and its injection agent called GET
// /items, yet neither is the PoC of candidate #1, and nothing in the run
// directory says which is. The pane for each unconfirmed candidate, with a
// route or without, shows no exchange and says why in words; the tool
// call's own row shows the one entry logged while it ran.
func TestUnconfirmedCandidateMatchesNoExchange(t *testing.T) {
	m := stalledModel(t, 120, 44)
	for _, n := range []string{"001", "002"} {
		id := stalledRunID + "-" + n
		c := m.st.candByID[id]
		if c == nil {
			t.Fatalf("no candidate %s", id)
		}
		x := exchangeFor(c, m.arts)
		if x == nil || x.ReqHead != "" || x.ReqBody != "" || x.RespHead != "" || x.RespBody != "" || x.Empty != runfs.NoExchangeText {
			t.Errorf("%s: exchange %+v, want none with the shared explanation", n, x)
		}
		m.candSel = id
		frame := plain(m.render())
		for _, want := range []string{
			"│ No request or response is recorded    none recorded",
			"candidate an exchange belongs to.",
			"SOURCE     none · pocs/ is written for confirmed findings only",
		} {
			if !strings.Contains(frame, want) {
				t.Errorf("%s: frame lacks %q:\n%s", n, want, frame)
			}
		}
		for _, bad := range []string{"px-c3d4", "search=1", "HTTP 200", "route only"} {
			if strings.Contains(frame, bad) {
				t.Errorf("%s: frame shows %q, an exchange matched by route:\n%s", n, bad, frame)
			}
		}
	}
	// The compact foot says it too.
	c := stalledModel(t, 80, 24)
	c.candSel = stalledRunID + "-001"
	if frame := plain(c.render()); !strings.Contains(frame, "—  UNCONFIRMED  no exchange recorded") {
		t.Errorf("compact foot lacks the no-exchange brief:\n%s", frame)
	}
	// The tool call is shown with the one proxy log entry logged while it
	// ran (px-c3d4-000001, at 17:03:50.3 in a call from 17:03:50.1 to
	// .6), never the oracle's replay of the same request at 18:00:20
	// (px-c3d4-000002), although that is the last on the route.
	a := agentNamed(t, m.st, "injection")
	var call *toolCall
	for _, k := range a.Calls {
		if k.Route == "/items" {
			call = k
		}
	}
	if call == nil {
		t.Fatal("the injection agent has no GET /items call")
	}
	x := callExchange(call, m.arts, m.st.n)
	if x == nil || !strings.HasPrefix(x.Source, "proxy.jsonl px-c3d4-000001 · logged while the call ran") || !strings.Contains(x.ReqBody, "SELECT 1--") {
		t.Errorf("the tool call's exchange is not the entry logged while it ran: %+v", x)
	}
	if strings.Contains(x.Source+x.ReqBody, "000002") || strings.Contains(x.ReqBody, "SELECT 2--") {
		t.Errorf("the tool call shows the oracle's later replay: %+v", x)
	}
}

// TestNoRouteMatchedExchange: a candidate whose submitted method and route
// equal those of its agent's tool call and of a proxy log entry (the
// synthetic fixtures carry a method there; the engine does not) is given
// neither exchange. A confirmed one with no exchange from its pocs file
// says why, for an events-only replay and for a missing pocs file; an
// unconfirmed one says none is recorded.
func TestNoRouteMatchedExchange(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ag := "exploit-injection-0"
	evs := []events.Event{
		{Kind: events.EventStageStarted, Time: t0, Stage: "attack"},
		{Kind: events.EventAgentInvoked, Time: t0, Stage: "attack", Agent: ag},
		{Kind: events.EventToolCalled, Time: t0, Stage: "attack", Agent: ag, Tool: "http_request", Method: "GET", Route: "/r"},
		{Kind: events.EventToolReturned, Time: t0, Stage: "attack", Agent: ag, Tool: "http_request", Method: "GET", Route: "/r", HTTPStatus: 200},
	}
	for _, id := range []string{"a", "u"} {
		evs = append(evs, events.Event{Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", Agent: ag, CandidateID: id, Class: "injection", Method: "GET", Route: "/r"})
	}
	evs = append(evs,
		events.Event{Kind: events.EventOracleVerdict, Time: t0, Stage: "confirm", CandidateID: "a", Oracle: "canary", Verdict: "confirmed"},
		events.Event{Kind: events.EventOracleVerdict, Time: t0, Stage: "confirm", CandidateID: "u", Verdict: "unconfirmed"})
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed":              []map[string]any{{"id": "a", "class": "injection"}},
		"unconfirmed_candidates": []map[string]any{{"id": "u", "class": "injection", "verdict": "unconfirmed"}}})
	mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"),
		`{"id":"px-r","time":"2026-12-12T12:00:00Z","request":{"method":"GET","url":"http://zt-target/r"},"response":{"status":200}}`+"\n")
	for _, tc := range []struct {
		name, dir, id, want string
	}{
		{"events only, confirmed", "", "a", noRunDirText},
		{"pocs file missing, confirmed", dir, "a", noEvidenceText},
		{"unconfirmed", dir, "u", runfs.NoExchangeText},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arts := loadArtifacts(tc.dir, evs)
			s := newRunState()
			s.useFinal(&arts)
			for _, e := range evs {
				s.apply(e)
			}
			if x := exchangeOf(s.agents[0].Calls[0], arts); tc.dir != "" && (x == nil || !strings.Contains(x.Source, "px-r")) {
				t.Fatalf("setup: the tool call should show px-r: %+v", x)
			}
			x := exchangeFor(s.candidateFor(tc.id), arts)
			if x == nil || x.Empty != tc.want || x.ReqHead != "" || x.RespHead != "" {
				t.Errorf("%s: %+v, want no exchange and %q", tc.id, x, tc.want)
			}
		})
	}
}

// TestNoExchangeParity: report.html says the same as the TUI, in an
// unconfirmed finding, and says nothing of it in a confirmed one.
func TestNoExchangeParity(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"run.json", "proxy.jsonl"} {
		b, err := os.ReadFile(filepath.Join(stalledRunDir(), f))
		if err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(dir, f), string(b))
	}
	b, err := os.ReadFile(filepath.Join("..", "events", "testdata", "stalled-agent.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(dir, "events.jsonl"), string(b))
	page := reportPage(t, dir)
	// The route the event names is labelled as a route, not a request.
	if !strings.Contains(page, `<dt class="lab">Submitted route</dt><dd>/items</dd>`) || strings.Contains(page, "Submitted request") {
		t.Error(`report.html does not label #1's route "Submitted route"`)
	}
	if n := strings.Count(page, html.EscapeString(runfs.NoExchangeText)); n != 2 {
		t.Errorf("report.html says it %d times, want once per unconfirmed finding (2)", n)
	}
	if strings.Contains(page, `class="pg"`) || strings.Contains(page, "px-c3d4") {
		t.Error("report.html shows an exchange for a run with no confirmed finding")
	}
}

// TestConfirmedRouteLabel: report.html labels a confirmed finding's route
// as an unconfirmed one's, "Submitted route", when it is the
// candidate_submitted event's route; with no route from the event or
// run.json, one Route row says it is the PoC request's, and the PoC
// request is not repeated in a row of its own (it is in the PoC panes).
func TestConfirmedRouteLabel(t *testing.T) {
	const id = "20261212-120000-cafe-001"
	for _, withEvent := range []bool{true, false} {
		dir := t.TempDir()
		confirmedRun(t, dir, id)
		writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/items?id=1", core.Evidence{Kind: core.OracleCanary}))
		var evs []events.Event
		if withEvent {
			evs = []events.Event{{Seq: 1, Kind: events.EventCandidateSubmitted, Time: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC), Stage: "attack", CandidateID: id, Class: "injection", Method: "GET", Route: "/items"}}
		}
		writeEvents(t, dir, evs)
		page := reportPage(t, dir)
		want := `<dt class="lab">Submitted route</dt><dd>GET /items</dd>`
		if !withEvent {
			want = `<dt class="lab">Route</dt><dd>GET /items · taken from the PoC request</dd>`
		}
		if !strings.Contains(page, want) || strings.Contains(page, "Submitted request") || strings.Contains(page, `<dt class="lab">PoC request</dt>`) {
			t.Errorf("event %v: report.html lacks %q, or still says Submitted request, or repeats the PoC request", withEvent, want)
		}
	}
}
