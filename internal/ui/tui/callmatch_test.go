package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// selectCall puts the left-pane selection, and the detail pane, on the
// call of the agent whose short name is short with the given route.
func selectCall(t *testing.T, m *model, short, route string) *toolCall {
	t.Helper()
	a := agentNamed(t, m.st, short)
	a.Expanded = true
	for _, r := range m.leftRows() {
		if r.kind == lkCall && r.agent == a && r.call.Route == route {
			m.focus, m.leftActive, m.leftSel, m.detailSrc = paneLeft, true, r.key(), paneLeft
			return r.call
		}
	}
	t.Fatalf("no %s call on %q", short, route)
	return nil
}

// TestCallDetailSource: the stalled run's GET /items call ran from
// 17:03:50.1 to 17:03:50.6; proxy.jsonl holds that request at 17:03:50.3
// and the oracle's replay of it at 18:00:20. The call pane shows the first
// and a SOURCE line naming it and where it came from; the SSRF call, which
// has no entry logged while it ran, shows its own events and says so. The
// compact foot carries the same in brief.
func TestCallDetailSource(t *testing.T) {
	m := stalledModel(t, 120, 44)
	selectCall(t, m, "injection", "/items")
	frame := plain(m.render())
	for _, want := range []string{
		"SOURCE     proxy.jsonl px-c3d4-000001 · the one entry with this",
		"192.0.2.10:40001",
		"search=1' UNION SELECT 1--",
	} {
		if !strings.Contains(frame, want) {
			t.Errorf("call pane lacks %q:\n%s", want, frame)
		}
	}
	for _, bad := range []string{"px-c3d4-000002", "SELECT 2--", "198.51.100.20"} {
		if strings.Contains(frame, bad) {
			t.Errorf("call pane shows the oracle's replay (%q):\n%s", bad, frame)
		}
	}

	selectCall(t, m, "ssrf-1", "/fetch?url=http://zt-oob:8081/tok-1")
	frame = plain(m.render())
	for _, want := range []string{"SOURCE     events.jsonl · the agent's tool call; proxy.jsonl has no entry", "with its method and route logged while it ran"} {
		if !strings.Contains(frame, want) {
			t.Errorf("SSRF call pane lacks %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "px-c3d4") {
		t.Errorf("SSRF call pane shows a proxy entry:\n%s", frame)
	}

	k := selectCall(t, m, "injection", "/items")
	dv := m.callDetail(k, 100, 8, true)
	if len(dv.foot) != 1 || !strings.Contains(lineText(dv.foot[0]), "px-c3d4-000001 · proxy.jsonl, logged while the call ran") {
		t.Errorf("compact call foot lacks the matched entry: %q", lineText(dv.foot[0]))
	}
}

// matchEvents is one agent's GET /items call from t0 to t0+1s, finished
// unless open is set.
func matchEvents(t0 time.Time, open bool) []events.Event {
	evs := []events.Event{
		{Seq: 1, Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"},
		{Seq: 2, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/items"},
	}
	if !open {
		evs = append(evs, events.Event{Seq: 3, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/items", HTTPStatus: 200})
	}
	return evs
}

// matchDir is a run directory whose proxy.jsonl holds GET /items entries
// logged at the given offsets from t0, named px-0, px-1, ...
func matchDir(t *testing.T, t0 time.Time, offs ...time.Duration) string {
	t.Helper()
	dir := t.TempDir()
	var b strings.Builder
	for i, d := range offs {
		b.WriteString(`{"id":"px-` + string(rune('0'+i)) + `","time":"` + t0.Add(d).Format(time.RFC3339Nano) +
			`","src":"192.0.2.1:1","dst":"web:5000","request":{"method":"GET","url":"http://zt-target:8080/items","headers":{},"body":""},"response":{"status":200,"headers":{},"body":""}}` + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestCallMatchWindow: a call is shown with a proxy entry only when that is
// the one entry with its method and route logged between its execute_tool
// and tool_returned events, the bounds included. None, two, or an
// unfinished call: no entry is shown and the source says which.
func TestCallMatchWindow(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	call := func(evs []events.Event, dir string) (*toolCall, artifacts) {
		a := loadArtifacts(dir, evs)
		s := newRunState()
		for _, e := range evs {
			s.apply(e)
		}
		return s.agents[0].Calls[0], a
	}
	for _, tc := range []struct {
		name  string
		open  bool
		offs  []time.Duration
		want  string // prefix of the source
		wants string // also in the source
	}{
		{"one inside", false, []time.Duration{-time.Hour, 500 * time.Millisecond, time.Hour}, "proxy.jsonl px-1 · the one entry", "from 192.0.2.1:1"},
		{"at the start", false, []time.Duration{0}, "proxy.jsonl px-0 ·", ""},
		{"at the end", false, []time.Duration{time.Second}, "proxy.jsonl px-0 ·", ""},
		{"just before", false, []time.Duration{-time.Millisecond}, "events.jsonl", "no entry with its method and route logged while it ran"},
		{"just after", false, []time.Duration{time.Second + time.Millisecond}, "events.jsonl", "no entry with its method and route logged while it ran"},
		{"the replay after the run", false, []time.Duration{time.Hour}, "events.jsonl", "no entry"},
		{"two inside", false, []time.Duration{100 * time.Millisecond, 900 * time.Millisecond}, "events.jsonl", "has 2 entries with its method and route logged while it ran (px-0, px-1), so none is shown"},
		{"three inside", false, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 300 * time.Millisecond}, "events.jsonl", "has 3 entries"},
		{"not returned", true, []time.Duration{500 * time.Millisecond}, "events.jsonl", "it has not returned, so no proxy.jsonl entry is matched to it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, a := call(matchEvents(t0, tc.open), matchDir(t, t0, tc.offs...))
			x := callExchange(k, a)
			if !strings.HasPrefix(x.Source, tc.want) || !strings.Contains(x.Source, tc.wants) {
				t.Errorf("source %q, want %q … %q", x.Source, tc.want, tc.wants)
			}
			if strings.HasPrefix(tc.want, "events") && (x.ReqHead != "GET /items" || x.Brief == "") {
				t.Errorf("unmatched call: request %q, brief %q; want its own request line and a brief", x.ReqHead, x.Brief)
			}
		})
	}
	// A copy of the same entry is one entry, not two.
	dir := matchDir(t, t0, 500*time.Millisecond)
	b, _ := os.ReadFile(filepath.Join(dir, "proxy.jsonl"))
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), append(b, b...), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, a := call(matchEvents(t0, false), dir); !strings.HasPrefix(callExchange(k, a).Source, "proxy.jsonl px-0") {
		t.Errorf("a repeated entry made the call ambiguous: %q", callExchange(k, a).Source)
	}
	// Without events (a live run's directory), nothing is matched or claimed.
	if a := loadArtifacts(matchDir(t, t0, 500*time.Millisecond), nil); a.matched || len(a.calls) != 0 {
		t.Errorf("artifacts without events matched calls: %+v", a.calls)
	}
}

// TestOverlappingCallsMatchNone: an agent's turn ran two GET /items calls
// at once (from t0 to t0+1s and from t0+200ms to t0+2s), and proxy.jsonl
// holds two GET /items entries inside the overlap. Either entry may be
// either call's, and the events do not say which return ends which call,
// so neither call is shown with an entry, and each says why. A third call
// on the route, later and alone, is still matched to its one entry.
func TestOverlappingCallsMatchNone(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ev := func(seq uint64, d time.Duration, kind events.EventKind) events.Event {
		e := events.Event{Seq: seq, Time: t0.Add(d), Kind: kind, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/items"}
		if kind == events.EventToolReturned {
			e.HTTPStatus = 200
		}
		return e
	}
	evs := []events.Event{
		{Seq: 1, Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"},
		ev(2, 0, events.EventToolCalled),
		ev(3, 200*time.Millisecond, events.EventToolCalled),
		ev(4, time.Second, events.EventToolReturned),
		ev(5, 2*time.Second, events.EventToolReturned),
		ev(6, time.Minute, events.EventToolCalled),
		ev(7, time.Minute+time.Second, events.EventToolReturned),
	}
	a := loadArtifacts(matchDir(t, t0, 300*time.Millisecond, 800*time.Millisecond, time.Minute+500*time.Millisecond), evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	ks := s.agents[0].Calls
	if len(ks) != 3 {
		t.Fatalf("%d calls, want 3", len(ks))
	}
	for _, k := range ks[:2] {
		x := callExchange(k, a)
		if !strings.HasPrefix(x.Source, "events.jsonl") || !strings.Contains(x.Source, "ran at the same time as another call with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown") {
			t.Errorf("call %d: source %q, want no entry and why", k.ID, x.Source)
		}
		if strings.Contains(x.Source+x.ReqHead+x.Brief, "px-") || x.ReqHead != "GET /items" {
			t.Errorf("call %d shows a proxy entry: %+v", k.ID, x)
		}
	}
	if x := callExchange(ks[2], a); !strings.HasPrefix(x.Source, "proxy.jsonl px-2 ·") {
		t.Errorf("the later call alone on the route: source %q, want px-2", x.Source)
	}
	// Three at once: each counts the other two.
	evs3 := append(evs[:3:3], ev(8, 300*time.Millisecond, events.EventToolCalled), ev(4, time.Second, events.EventToolReturned), ev(5, 2*time.Second, events.EventToolReturned), ev(9, 3*time.Second, events.EventToolReturned))
	a3 := loadArtifacts(matchDir(t, t0, 500*time.Millisecond), evs3)
	s3 := newRunState()
	for _, e := range evs3 {
		s3.apply(e)
	}
	for _, k := range s3.agents[0].Calls {
		if x := callExchange(k, a3); !strings.Contains(x.Source, "as 2 other calls with") {
			t.Errorf("call %d of three at once: source %q", k.ID, x.Source)
		}
	}
	// Calls that only touch (one returns as the next is made) overlap too.
	evsT := []events.Event{evs[0], ev(2, 0, events.EventToolCalled), ev(3, time.Second, events.EventToolReturned), ev(4, time.Second, events.EventToolCalled), ev(5, 2*time.Second, events.EventToolReturned)}
	aT := loadArtifacts(matchDir(t, t0, time.Second), evsT)
	sT := newRunState()
	for _, e := range evsT {
		sT.apply(e)
	}
	for _, k := range sT.agents[0].Calls {
		if x := callExchange(k, aT); strings.Contains(x.Source, "px-0") {
			t.Errorf("call %d, touching the other at the entry's instant, took it: %q", k.ID, x.Source)
		}
	}
}

// TestReturnPairsByRoute: two calls of one tool run at once to different
// routes; each return ends the call with its route, whatever the order.
func TestReturnPairsByRoute(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	call := func(seq uint64, d time.Duration, kind events.EventKind, route string, status int) events.Event {
		return events.Event{Seq: seq, Time: t0.Add(d), Kind: kind, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: route, HTTPStatus: status}
	}
	s := newRunState()
	for _, e := range []events.Event{
		call(1, 0, events.EventToolCalled, "/a", 0),
		call(2, time.Second, events.EventToolCalled, "/b", 0),
		call(3, 2*time.Second, events.EventToolReturned, "/a", 404),
		call(4, 3*time.Second, events.EventToolReturned, "/b", 200),
	} {
		s.apply(e)
	}
	ks := s.agents[0].Calls
	if len(ks) != 2 || ks[0].Status != 404 || ks[1].Status != 200 || !ks[0].Returned.Equal(t0.Add(2*time.Second)) || !ks[1].Returned.Equal(t0.Add(3*time.Second)) {
		t.Errorf("returns paired to the wrong calls: %+v %+v", ks[0], ks[1])
	}
}
