package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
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
		"SOURCE     proxy.jsonl px-c3d4-000001 · logged while the call ran · from",
		"           192.0.2.10   ",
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
	for _, want := range []string{"SOURCE     events.jsonl · the agent's tool call; proxy.jsonl has no entry", "with its method and route at all"} {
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
		{"one inside", false, []time.Duration{500 * time.Millisecond}, "proxy.jsonl px-0 · logged while the call ran · from 192.0.2.1", ""},
		// The stage has not ended: a later entry on the route is one no
		// call sent, so other traffic used it and none is shown.
		{"one inside, one later", false, []time.Duration{500 * time.Millisecond, time.Hour}, "events.jsonl",
			"proxy.jsonl has more entries with its method and route than events.jsonl has calls that may have sent them, so other traffic used them and none is shown"},
		// An entry on the route before the attack (another stage's, or
		// the call's own under a slow proxy clock): none is shown.
		{"one before the attack", false, []time.Duration{-time.Hour, 500 * time.Millisecond}, "events.jsonl",
			"a proxy.jsonl entry with its method and route is stamped before the attack began: other traffic, or the proxy's clock is behind the events', so the entries on it cannot be counted and none is shown"},
		{"at the start", false, []time.Duration{0}, "proxy.jsonl px-0 ·", ""},
		{"at the end", false, []time.Duration{time.Second}, "proxy.jsonl px-0 ·", ""},
		{"just before", false, []time.Duration{-time.Millisecond}, "events.jsonl", "the one proxy.jsonl entry with its method and route was not logged while it ran"},
		{"just after", false, []time.Duration{time.Second + time.Millisecond}, "events.jsonl", "the one proxy.jsonl entry with its method and route was not logged while it ran"},
		{"two outside", false, []time.Duration{-time.Hour, time.Hour}, "events.jsonl", "none of the 2 proxy.jsonl entries with its method and route was logged while it ran"},
		{"none on the route", false, nil, "events.jsonl", "proxy.jsonl has no entry with its method and route at all"},
		{"the replay after the run", false, []time.Duration{time.Hour}, "events.jsonl", "was not logged while it ran"},
		{"two inside", false, []time.Duration{100 * time.Millisecond, 900 * time.Millisecond}, "events.jsonl", "has 2 entries with its method and route logged while it ran (px-0, px-1), so none is shown"},
		{"three inside", false, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 300 * time.Millisecond}, "events.jsonl", "has 3 entries"},
		{"not returned", true, []time.Duration{500 * time.Millisecond}, "events.jsonl", "it has not returned, so no proxy.jsonl entry is matched to it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, a := call(matchEvents(t0, tc.open), matchDir(t, t0, tc.offs...))
			x := exchangeOf(k, a)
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
	if k, a := call(matchEvents(t0, false), dir); !strings.HasPrefix(exchangeOf(k, a).Source, "proxy.jsonl px-0") {
		t.Errorf("a repeated entry made the call ambiguous: %q", exchangeOf(k, a).Source)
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
		x := exchangeOf(k, a)
		if !strings.HasPrefix(x.Source, "events.jsonl") || !strings.Contains(x.Source, "ran at the same time as another call with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown") {
			t.Errorf("call %d: source %q, want no entry and why", k.ID, x.Source)
		}
		if strings.Contains(x.Source+x.ReqHead+x.Brief, "px-") || x.ReqHead != "GET /items" {
			t.Errorf("call %d shows a proxy entry: %+v", k.ID, x)
		}
	}
	if x := exchangeOf(ks[2], a); !strings.HasPrefix(x.Source, "proxy.jsonl px-2 ·") {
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
		if x := exchangeOf(k, a3); !strings.Contains(x.Source, "as 2 other calls with") {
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
		if x := exchangeOf(k, aT); strings.Contains(x.Source, "px-0") {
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

// pxEntry is one proxy.jsonl entry for proxyDir.
type pxEntry struct {
	id     string
	at     time.Duration // from t0
	method string
	url    string // path and query, as the proxy logs them (encoded)
}

// proxyDir is a run directory whose proxy.jsonl holds es, in order, each
// answered 200.
func proxyDir(t *testing.T, t0 time.Time, es ...pxEntry) string {
	t.Helper()
	return proxyDirAnswering(t, t0, nil, es...)
}

// proxyDirAnswering is proxyDir with the response status of the entries
// status names: an entry it maps to 0 has no response, as ztproxy logs a
// request the target never answered.
func proxyDirAnswering(t *testing.T, t0 time.Time, status map[string]int, es ...pxEntry) string {
	t.Helper()
	dir := t.TempDir()
	var b strings.Builder
	for _, e := range es {
		entry := map[string]any{"id": e.id, "time": t0.Add(e.at).Format(time.RFC3339Nano), "src": "192.0.2.1:1", "dst": "web:5000",
			"request":  map[string]any{"method": e.method, "url": "http://zt-target:8080" + e.url, "headers": map[string]any{}, "body": ""},
			"response": map[string]any{"status": 200, "headers": map[string]any{}, "body": ""}}
		if st, ok := status[e.id]; ok {
			entry["response"] = map[string]any{"status": st, "headers": map[string]any{}, "body": ""}
			if st == 0 {
				delete(entry, "response")
			}
		}
		j, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// callSpan is one HTTP tool call of agent x for callEvents: its tool,
// method and route, from start to end after t0 (end < 0: never returned;
// start < 0: a tool_returned with no execute_tool, at end).
type callSpan struct {
	tool, method, route string
	start, end          time.Duration
}

// callEvents is an attack stage from t0-1s to t0+stage (0: still running)
// holding cs, in the order of their events' times.
func callEvents(t0 time.Time, stage time.Duration, cs ...callSpan) []events.Event {
	type ev struct {
		at time.Duration
		e  events.Event
	}
	var es []ev
	for _, c := range cs {
		tool := c.tool
		if tool == "" {
			tool = "http_request"
		}
		base := events.Event{Stage: "attack", Agent: "x", Tool: tool, Method: c.method, Route: c.route}
		if c.start >= 0 {
			e := base
			e.Kind = events.EventToolCalled
			es = append(es, ev{c.start, e})
		}
		if c.end >= 0 {
			e := base
			e.Kind, e.HTTPStatus = events.EventToolReturned, 200
			es = append(es, ev{c.end, e})
		}
	}
	sort.SliceStable(es, func(i, j int) bool { return es[i].at < es[j].at })
	out := []events.Event{{Seq: 1, Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"}}
	for i, e := range es {
		e.e.Seq, e.e.Time = uint64(i+2), t0.Add(e.at)
		out = append(out, e.e)
	}
	if stage > 0 {
		out = append(out, events.Event{Seq: uint64(len(out) + 1), Time: t0.Add(stage), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"})
	}
	return out
}

// sources folds evs and loads dir, and returns each call's exchange source,
// in the calls' order.
func sources(t *testing.T, evs []events.Event, dir string) []string {
	t.Helper()
	a := loadArtifacts(dir, evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	var out []string
	for _, k := range s.agents[0].Calls {
		out = append(out, exchangeOf(k, a).Source)
	}
	return out
}

// TestCallMatchEncoding: the route as the agent typed it, unencoded or half
// encoded, and as the proxy logged it, encoded by the engine, are one
// request: each call gets its entry (run B's ssti and xss calls missed
// them). The method is sent as it is: "get" is logged as "get".
func TestCallMatchEncoding(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/render?name={{%20open('/tmp/f').read()%20}}", 0, time.Second},
		callSpan{"", "get", "/reflect?query=<script>alert(1)</script>", 2 * time.Second, 3 * time.Second},
		callSpan{"", "GET", "/safe-reflect?input=<script>alert(1)</script>", 4 * time.Second, 5 * time.Second})
	dir := proxyDir(t, t0,
		pxEntry{"px-1", 500 * time.Millisecond, "GET", "/render?name=%7B%7B%20open('/tmp/f').read()%20%7D%7D"},
		pxEntry{"px-2", 2500 * time.Millisecond, "get", "/reflect?query=%3Cscript%3Ealert(1)%3C/script%3E"},
		pxEntry{"px-3", 4500 * time.Millisecond, "GET", "/safe-reflect?input=%3Cscript%3Ealert(1)%3C/script%3E"})
	for i, src := range sources(t, evs, dir) {
		if want := "proxy.jsonl px-" + strconv.Itoa(i+1) + " · logged while the call ran · from 192.0.2.1"; src != want {
			t.Errorf("call %d: source %q, want %q", i+1, src, want)
		}
	}
}

// TestCallMatchHashIsLiteral: a "#" in the agent's route is a byte of the
// route, which the engine sends as %23, not a fragment: the call gets its
// entry, not "no entry with its method and route at all".
func TestCallMatchHashIsLiteral(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/items?id=1' OR 1=1#", 0, time.Second})
	src := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 500 * time.Millisecond, "GET", "/items?id=1'%20OR%201=1%23"}))
	if !strings.HasPrefix(src[0], "proxy.jsonl px-1 ") {
		t.Errorf("source %q, want px-1", src[0])
	}
}

// TestCallMatchClockSkew: two calls in a row on one route, the proxy's
// clock 1.1s ahead of the events'. The first call's entry is stamped
// inside the second call's window; the window alone would show it as the
// second call's. The order disagrees (it is the 1st entry on the route,
// the call the 2nd), so neither call is shown an entry, and each says why.
// With the clocks in step both match.
func TestCallMatchClockSkew(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/items", 0, 100 * time.Millisecond},
		callSpan{"", "GET", "/items", time.Second, 1100 * time.Millisecond})
	skewed := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 1050 * time.Millisecond, "GET", "/items"},
		pxEntry{"px-2", 2050 * time.Millisecond, "GET", "/items"}))
	if !strings.Contains(skewed[0], "none of the 2 proxy.jsonl entries with its method and route was logged while it ran") {
		t.Errorf("first call: %q", skewed[0])
	}
	if !strings.Contains(skewed[1], "proxy.jsonl entry px-1, logged while it ran, is the 1st on this method and route in proxy.jsonl up to the end of the attack stage, and this is the 2nd call on it") ||
		strings.HasPrefix(skewed[1], "proxy.jsonl") {
		t.Errorf("second call, shown the first call's entry or not saying why: %q", skewed[1])
	}
	inStep := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 50 * time.Millisecond, "GET", "/items"},
		pxEntry{"px-2", 1050 * time.Millisecond, "GET", "/items"}))
	for i, src := range inStep {
		if want := "proxy.jsonl px-" + strconv.Itoa(i+1) + " · logged while the call ran"; !strings.HasPrefix(src, want) {
			t.Errorf("in step, call %d: %q, want %q", i+1, src, want)
		}
	}
}

// TestCallMatchOtherTraffic: traffic on the route that is no call's (a tool
// the agent ran, the victim browser) between two calls: there are more
// entries on the route than calls, so neither call is shown one, never
// another request's. Traffic on other routes in a call's window (the
// victim's login before an xss_check's page), and the confirm stage's
// replays, change nothing.
func TestCallMatchOtherTraffic(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, 10*time.Second,
		callSpan{"", "GET", "/items", 0, time.Second},
		callSpan{"", "GET", "/items", 3 * time.Second, 4 * time.Second},
		callSpan{"xss_check", "GET", "/reflect?q=<b>", 5 * time.Second, 6 * time.Second})
	src := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 500 * time.Millisecond, "GET", "/items"},
		pxEntry{"px-sqlmap", 2 * time.Second, "GET", "/items"},
		pxEntry{"px-2", 3500 * time.Millisecond, "GET", "/items"},
		pxEntry{"px-login", 5100 * time.Millisecond, "POST", "/login"},
		pxEntry{"px-inbox", 5200 * time.Millisecond, "GET", "/inbox"},
		pxEntry{"px-3", 5300 * time.Millisecond, "GET", "/reflect?q=%3Cb%3E"},
		pxEntry{"px-replay", 20 * time.Second, "GET", "/items"},
		pxEntry{"px-replay2", 21 * time.Second, "GET", "/reflect?q=%3Cb%3E"}))
	for i, s := range src[:2] {
		if !strings.HasSuffix(s, "; proxy.jsonl has more entries with its method and route up to the end of the attack stage than events.jsonl has calls that may have sent them, so other traffic used them and none is shown") {
			t.Errorf("call %d, with other traffic on its route: %q", i+1, s)
		}
	}
	if !strings.HasPrefix(src[2], "proxy.jsonl px-3 ·") {
		t.Errorf("xss_check call: %q", src[2])
	}
}

// TestCallMatchEntryIDs: entries with no ID are distinct entries, never
// copies of each other; the count of entries in a window counts distinct
// entries, past the two whose IDs are named.
func TestCallMatchEntryIDs(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute, callSpan{"", "GET", "/items", 0, time.Second})
	for _, tc := range []struct {
		name string
		es   []pxEntry
		want string
	}{
		{"one with no id", []pxEntry{{"", 500 * time.Millisecond, "GET", "/items"}}, "proxy.jsonl (no id) · logged while the call ran"},
		{"two with no id", []pxEntry{{"", 400 * time.Millisecond, "GET", "/items"}, {"", 500 * time.Millisecond, "GET", "/items"}},
			"proxy.jsonl has 2 entries with its method and route logged while it ran ((no id), (no id)), so none is shown"},
		{"copies counted once", []pxEntry{{"px-0", 100 * time.Millisecond, "GET", "/items"}, {"px-0", 100 * time.Millisecond, "GET", "/items"},
			{"px-1", 200 * time.Millisecond, "GET", "/items"}, {"px-1", 200 * time.Millisecond, "GET", "/items"}, {"px-2", 300 * time.Millisecond, "GET", "/items"}},
			"proxy.jsonl has 3 entries with its method and route logged while it ran (px-0, px-1, …), so none is shown"},
	} {
		if src := sources(t, evs, proxyDir(t, t0, tc.es...)); !strings.Contains(src[0], tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, src[0], tc.want)
		}
	}
}

// TestCallMatchOpenCall: a call that never returned may have its entry
// logged at any time after it began, so a later call on its route is not
// matched either; on another route it is.
func TestCallMatchOpenCall(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, 0,
		callSpan{"", "GET", "/slow", 0, -1},
		callSpan{"", "GET", "/slow", 2 * time.Second, 3 * time.Second},
		callSpan{"", "GET", "/fast", 4 * time.Second, 5 * time.Second})
	src := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 2500 * time.Millisecond, "GET", "/slow"},
		pxEntry{"px-2", 4500 * time.Millisecond, "GET", "/fast"}))
	if !strings.Contains(src[0], "it has not returned") || !strings.Contains(src[1], "another call with its method and route may have been running at the same time") || !strings.HasPrefix(src[2], "proxy.jsonl px-2 ·") {
		t.Errorf("sources %q", src)
	}
}

// TestCallMatchKeepsTrimmedCalls: past maxAgentCalls the view drops an
// agent's earliest calls, but they still count in the order of a route,
// so a later call is matched to its own entry.
func TestCallMatchKeepsTrimmedCalls(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	var cs []callSpan
	var es []pxEntry
	for i := range maxAgentCalls + 5 {
		at := time.Duration(i) * time.Second
		cs = append(cs, callSpan{"", "GET", "/items", at, at + 100*time.Millisecond})
		es = append(es, pxEntry{"px-" + strconv.Itoa(i+1), at + 50*time.Millisecond, "GET", "/items"})
	}
	evs := callEvents(t0, time.Hour, cs...)
	src := sources(t, evs, proxyDir(t, t0, es...))
	if len(src) != maxAgentCalls {
		t.Fatalf("%d calls kept, want %d", len(src), maxAgentCalls)
	}
	if want := "proxy.jsonl px-" + strconv.Itoa(maxAgentCalls+5) + " ·"; !strings.HasPrefix(src[len(src)-1], want) {
		t.Errorf("the last call: %q, want %q", src[len(src)-1], want)
	}
}

func TestOrdinal(t *testing.T) {
	for n, want := range map[int]string{1: "1st", 2: "2nd", 3: "3rd", 4: "4th", 11: "11th", 12: "12th", 13: "13th", 21: "21st", 22: "22nd", 23: "23rd", 101: "101st", 111: "111th", 112: "112th"} {
		if got := ordinal(n); got != want {
			t.Errorf("ordinal(%d) = %q, want %q", n, got, want)
		}
	}
}

// TestCallMatchAfterTheAttack: a call that returned after the attack stage
// ended (its wall clock ran out) and the entry logged in its window after
// that end: the entry is no attack-stage entry, so the order cannot vouch
// for it, and the call says so.
func TestCallMatchAfterTheAttack(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Second, callSpan{"", "GET", "/items", 500 * time.Millisecond, 2 * time.Second})
	src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 1500 * time.Millisecond, "GET", "/items"}))
	if !strings.HasSuffix(src[0], "; proxy.jsonl entry px-1, logged while it ran, is stamped after the attack stage ended, so it has no place among the entries counted up to that end and is not shown as this call's") {
		t.Errorf("source %q", src[0])
	}
}

// TestCallMatchOrdersCallsByTime: the planner is listed first, but its
// call on a route after a specialist's is the 2nd on it.
func TestCallMatchOrdersCallsByTime(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/items", 0, time.Second},
		callSpan{"", "GET", "/items", 5 * time.Second, 6 * time.Second})
	evs[len(evs)-3].Agent, evs[len(evs)-2].Agent = "planner", "planner" // the second call's events
	a := loadArtifacts(proxyDir(t, t0,
		pxEntry{"px-1", 500 * time.Millisecond, "GET", "/items"},
		pxEntry{"px-2", 5500 * time.Millisecond, "GET", "/items"}), evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	for _, ag := range s.agents {
		want := "proxy.jsonl px-1 ·"
		if ag.isPlanner {
			want = "proxy.jsonl px-2 ·"
		}
		if src := exchangeOf(ag.Calls[0], a).Source; !strings.HasPrefix(src, want) {
			t.Errorf("%s: %q, want %q", ag.Name, src, want)
		}
	}
}

// TestXSSCheckCallIsTheVictimBrowsers: an xss_check call's entry is on the
// route the oracle's victim browser requests, and SOURCE says so, never
// that it is the visit's; the tool reports no status, so STATUS names
// where each comes from. An http_request call keeps the plain line and its
// one status, and one whose entry answered another status is shown none.
func TestXSSCheckCallIsTheVictimBrowsers(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"xss_check", "GET", "/reflect?q=x", 0, time.Second},
		callSpan{"", "GET", "/items", 2 * time.Second, 3 * time.Second},
		callSpan{"", "GET", "/moved", 4 * time.Second, 5 * time.Second})
	for i := range evs {
		switch {
		case evs[i].Tool == "xss_check":
			evs[i].HTTPStatus = 0 // the engine reports none for it
		case evs[i].Route == "/moved" && evs[i].Kind == events.EventToolReturned:
			evs[i].HTTPStatus = 302 // the tool's own status, not the entry's
		}
	}
	dir := proxyDir(t, t0,
		pxEntry{"px-1", 500 * time.Millisecond, "GET", "/reflect?q=x"},
		pxEntry{"px-2", 2500 * time.Millisecond, "GET", "/items"},
		pxEntry{"px-3", 4500 * time.Millisecond, "GET", "/moved"})
	src := sources(t, evs, dir)
	if want := "proxy.jsonl px-1 · logged while it ran, with the method and route its victim browser would request; nothing in the run directory shows it is the visit's · from 192.0.2.1"; src[0] != want {
		t.Errorf("xss_check source %q, want %q", src[0], want)
	}
	if want := "proxy.jsonl px-2 · logged while the call ran · from 192.0.2.1"; src[1] != want {
		t.Errorf("http_request source %q, want %q", src[1], want)
	}
	m := replayModel(t, evs, 120, 44, modeNone, true)
	m.setArts(loadArtifacts(dir, evs))
	status := func(k *toolCall) string {
		for _, l := range m.callDetail(k, 100, 40, false).foot {
			if txt := lineText(l); strings.HasPrefix(txt, " STATUS") {
				return strings.TrimSpace(strings.TrimPrefix(txt, " STATUS"))
			}
		}
		return ""
	}
	calls := m.st.agents[0].Calls
	if got := status(calls[0]); got != "none from the tool · 200 in the proxy entry" {
		t.Errorf("xss_check STATUS %q", got)
	}
	if got := status(calls[1]); got != "200" {
		t.Errorf("http_request STATUS %q", got)
	}
	if got := status(calls[2]); got != "302" {
		t.Errorf("http_request STATUS, its entry's differing: %q", got)
	}
	if want := "events.jsonl · the agent's tool call; proxy.jsonl entry px-3, logged while it ran, answered 200, but the tool got 302, so the entry may be another client's (the proxy never logs a request Go's server answers itself) and it is not shown as this call's"; src[2] != want {
		t.Errorf("http_request source, its entry's status differing: %q", src[2])
	}
	// The one-line foot, compact or in a short pane.
	for _, compact := range []bool{true, false} {
		foot := m.callDetail(calls[0], 100, 8, compact).foot
		if len(foot) != 1 || !strings.Contains(lineText(foot[0]), "xss_check  200 in proxy  an entry on the victim browser's route · px-1") {
			t.Errorf("one-line foot (compact %v): %q", compact, lineText(foot[0]))
		}
	}
}

// withStatus sets the HTTP status of the tool_returned events of tool on
// route in evs.
func withStatus(evs []events.Event, tool, route string, status int) []events.Event {
	for i := range evs {
		if evs[i].Kind == events.EventToolReturned && evs[i].Tool == tool && evs[i].Route == route {
			evs[i].HTTPStatus = status
		}
	}
	return evs
}

// TestStatusMustAgree: a status does not show that the proxy logged an
// http_request's request (Go's server answers 417 and 431 itself, before
// ztproxy's handler, which logs), so the one entry in its window is shown
// only when it answered with that status, or with none when the tool got
// the proxy's own 502.
func TestStatusMustAgree(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		tool, entry int // entry 0: no response
		want        string
	}{
		{200, 200, "proxy.jsonl px-1 · logged while the call ran"},
		{502, 0, "proxy.jsonl px-1 · logged while the call ran"},
		{417, 200, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 200, but the tool got 417, so the entry may be another client's (the proxy never logs a request Go's server answers itself) and it is not shown as this call's"},
		{431, 200, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 200, but the tool got 431, so the entry may be another client's"},
		{431, 431, "proxy.jsonl px-1 · logged while the call ran"},
		{404, 200, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 200, but the tool got 404"},
		{502, 200, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 200, but the tool got 502"},
		{200, 0, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, has no response recorded, but the tool got 200"},
		{502, 502, "proxy.jsonl px-1 · logged while the call ran"},
	} {
		evs := withStatus(callEvents(t0, time.Minute, callSpan{"", "GET", "/items", 0, time.Second}), "http_request", "/items", tc.tool)
		dir := proxyDirAnswering(t, t0, map[string]int{"px-1": tc.entry}, pxEntry{"px-1", 500 * time.Millisecond, "GET", "/items"})
		if src := sources(t, evs, dir); !strings.HasPrefix(src[0], tc.want) {
			t.Errorf("tool %d, entry %d: %q, want %q", tc.tool, tc.entry, src[0], tc.want)
		}
	}
}

// TestEntryBeforeTheAttack: an entry on a route stamped before the attack
// began is another stage's or a call's under a proxy clock behind; either
// way no call on the route is shown an entry. Here the proxy's clock runs
// 2s ahead and a POST /login of an earlier stage was logged at -5s: the
// second call's window holds the first call's entry, 2nd on the route as
// the call is 2nd, and only the earlier entry tells it apart.
func TestEntryBeforeTheAttack(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	early := "events.jsonl · the agent's tool call; a proxy.jsonl entry with its method and route is stamped before the attack began: other traffic, or the proxy's clock is behind the events', so the entries on it cannot be counted and none is shown"
	evs := callEvents(t0, time.Minute,
		callSpan{"", "POST", "/login", 0, time.Second},
		callSpan{"", "POST", "/login", 2 * time.Second, 3 * time.Second})
	// Both calls logged: there are more entries than calls, too.
	src := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-pre", -5 * time.Second, "POST", "/login"},
		pxEntry{"px-1", 2500 * ms, "POST", "/login"},
		pxEntry{"px-2", 4500 * ms, "POST", "/login"}))
	if src[1] != early {
		t.Errorf("second call, both logged: %q", src[1])
	}
	// The second call's request never logged: as many entries as calls,
	// so only the early entry keeps px-1 from being shown as its.
	src = sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-pre", -5 * time.Second, "POST", "/login"},
		pxEntry{"px-1", 2500 * ms, "POST", "/login"}))
	if src[1] != early {
		t.Errorf("second call, its own not logged: %q", src[1])
	}
	// With no earlier entry the order tells them apart.
	src = sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 2500 * ms, "POST", "/login"},
		pxEntry{"px-2", 4500 * ms, "POST", "/login"}))
	if !strings.Contains(src[1], "proxy.jsonl entry px-1, logged while it ran, is the 1st on this method and route") {
		t.Errorf("second call, no earlier entry: %q", src[1])
	}
}

// TestXSSCheckErrorIsNotMatched: an xss_check whose tool returned an error
// may have made no visit, so the entry on its route is not shown as its.
func TestXSSCheckErrorIsNotMatched(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	for _, detail := range []string{"", "xss check: oracle: victim login failed"} {
		evs := callEvents(t0, time.Minute, callSpan{"xss_check", "GET", "/reflect?q=x", 0, time.Second})
		for i := range evs {
			if evs[i].Kind == events.EventToolReturned {
				evs[i].HTTPStatus, evs[i].Detail = 0, detail
			}
		}
		src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * time.Millisecond, "GET", "/reflect?q=x"}))
		want := "proxy.jsonl px-1 · " + xssSource
		if detail != "" {
			want = "events.jsonl · the agent's tool call; the check returned an error, so the visit may never have been made and no proxy.jsonl entry is matched to it"
		}
		if !strings.HasPrefix(src[0], want) {
			t.Errorf("detail %q: %q, want %q", detail, src[0], want)
		}
	}
}

// TestUnknownSenderBlocks: a call that may send requests this view cannot
// work out (run_tool, xss_check's login and page loads, a CONNECT, a tool
// not known here), running at the same time as a call, keeps that call
// from being shown the entry in its window; one that ran at another time,
// or a tool that sends nothing through the proxy, does not.
func TestUnknownSenderBlocks(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	// The call runs from 2s to 3s (callSpan has no start before t0).
	blocked := "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) ran at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
	// A call with no return (bounded only by the stage's end here) or no
	// start may only have been running then.
	maybe := strings.Replace(blocked, " ran at ", " may have been running at ", 1)
	for _, tc := range []struct {
		name   string
		others []callSpan
		want   string
	}{
		{"run_tool at the same time", []callSpan{{"run_tool", "", "", 2200 * ms, 2800 * ms}}, blocked},
		{"run_tool around it", []callSpan{{"run_tool", "", "", 1500 * ms, 4 * time.Second}}, blocked},
		{"run_tool after it", []callSpan{{"run_tool", "", "", 3100 * ms, 4 * time.Second}}, "proxy.jsonl px-1 ·"},
		{"run_tool before it", []callSpan{{"run_tool", "", "", time.Second, 1900 * ms}}, "proxy.jsonl px-1 ·"},
		// Windows that only touch: the calls may not have run at the same
		// time.
		{"run_tool returned as it began", []callSpan{{"run_tool", "", "", time.Second, 2 * time.Second}}, maybe},
		{"run_tool began as it returned", []callSpan{{"run_tool", "", "", 3 * time.Second, 4 * time.Second}}, maybe},
		{"run_tool with no start event, returned during it", []callSpan{{"run_tool", "", "", -1, 2500 * ms}}, maybe},
		{"run_tool never returned, begun before", []callSpan{{"run_tool", "", "", time.Second, -1}}, maybe},
		{"run_tool never returned, begun after", []callSpan{{"run_tool", "", "", 3100 * ms, -1}}, "proxy.jsonl px-1 ·"},
		{"two run_tools", []callSpan{{"run_tool", "", "", 2100 * ms, 2200 * ms}, {"run_tool", "", "", 2300 * ms, 2400 * ms}},
			"events.jsonl · the agent's tool call; 2 other tool calls that may send requests"},
		{"xss_check on another route", []callSpan{{"xss_check", "GET", "/reflect?q=x", 2200 * ms, 2800 * ms}}, blocked},
		{"xss_check the browser may rewrite", []callSpan{{"xss_check", "GET", "/a/../reflect", 2200 * ms, 2800 * ms}}, blocked},
		{"CONNECT", []callSpan{{"", "CONNECT", "/x", 2200 * ms, 2800 * ms}}, blocked},
		{"a tool not known here", []callSpan{{"frobnicate", "", "", 2200 * ms, 2800 * ms}}, blocked},
		{"an invalid method sends nothing", []callSpan{{"", "G T", "/x", 2200 * ms, 2800 * ms}}, "proxy.jsonl px-1 ·"},
		{"read_code", []callSpan{{"read_code", "", "", 2200 * ms, 2800 * ms}}, "proxy.jsonl px-1 ·"},
		{"search_code", []callSpan{{"search_code", "", "", 2200 * ms, 2800 * ms}}, "proxy.jsonl px-1 ·"},
		{"oob_token", []callSpan{{"oob_token", "", "", 2200 * ms, 2800 * ms}}, "proxy.jsonl px-1 ·"},
		{"oob_poll", []callSpan{{"oob_poll", "", "", 2200 * ms, 2800 * ms}}, "proxy.jsonl px-1 ·"},
		{"submit_finding", []callSpan{{"submit_finding", "", "", 2200 * ms, 2800 * ms}}, "proxy.jsonl px-1 ·"},
		{"submit_plan", []callSpan{{"submit_plan", "", "", 2200 * ms, 2800 * ms}}, "proxy.jsonl px-1 ·"},
	} {
		cs := append([]callSpan{{"", "GET", "/items", 2 * time.Second, 3 * time.Second}}, tc.others...)
		evs := callEvents(t0, time.Minute, cs...)
		s := newRunState()
		for _, e := range evs {
			s.apply(e)
		}
		dir := proxyDir(t, t0, pxEntry{"px-1", 2500 * ms, "GET", "/items"})
		a := loadArtifacts(dir, evs)
		var src string
		for _, k := range s.agents[0].Calls {
			if k.Tool == "http_request" && k.Route == "/items" {
				src = exchangeOf(k, a).Source
			}
		}
		if !strings.HasPrefix(src, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, src, tc.want)
		}
	}
	// A call whose return names a CONNECT may have sent that instead, so
	// it may have sent a request this view cannot work out.
	evs := []events.Event{
		{Seq: 1, Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"},
		{Seq: 2, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/items"},
		{Seq: 3, Time: t0.Add(100 * ms), Kind: events.EventToolCalled, Stage: "attack", Agent: "y", Tool: "http_request", Method: "GET", Route: "/other"},
		{Seq: 4, Time: t0.Add(900 * ms), Kind: events.EventToolReturned, Stage: "attack", Agent: "y", Tool: "http_request", Method: "CONNECT", Route: "/other", HTTPStatus: 200},
		{Seq: 5, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/items", HTTPStatus: 200},
	}
	if src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * ms, "GET", "/items"})); src[0] != blocked {
		t.Errorf("alongside a call whose return names a CONNECT: %q", src[0])
	}
	// An xss_check is not blocked by itself: its own login runs in its
	// window, and its entry is shown.
	evs = callEvents(t0, time.Minute, callSpan{"xss_check", "GET", "/reflect?q=x", 0, time.Second})
	src := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-login", 100 * ms, "POST", "/login"},
		pxEntry{"px-1", 500 * ms, "GET", "/reflect?q=x"}))
	if !strings.HasPrefix(src[0], "proxy.jsonl px-1 · "+xssSource) {
		t.Errorf("xss_check alone: %q", src[0])
	}
}

// TestSurplusEntries: other traffic on a route at a time no call's window
// bounds, with a clock skew, can line both readings up on the wrong entry.
// A curl the agent ran before two calls on GET /items, the proxy's clock
// 2s ahead: the second call's window holds the first call's entry, 2nd on
// the route as the call is 2nd. There are three entries on the route and
// two calls, so neither call is shown one.
func TestSurplusEntries(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := callEvents(t0, time.Minute,
		callSpan{"run_tool", "", "", 500 * ms, 800 * ms},
		callSpan{"", "GET", "/items", time.Second, 2 * time.Second},
		callSpan{"", "GET", "/items", 3 * time.Second, 4 * time.Second})
	src := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-curl", 2650 * ms, "GET", "/items"},
		pxEntry{"px-1", 3500 * ms, "GET", "/items"},
		pxEntry{"px-2", 5500 * ms, "GET", "/items"}))
	if want := "events.jsonl · the agent's tool call; proxy.jsonl has more entries with its method and route up to the end of the attack stage than events.jsonl has calls that may have sent them, so other traffic used them and none is shown"; src[2] != want {
		t.Errorf("second call: %q, want %q", src[2], want)
	}
	if strings.HasPrefix(src[1], "proxy.jsonl") {
		t.Errorf("first call: %q", src[1])
	}
	// Entries after the attack stage (the replays) are not counted.
	evs = callEvents(t0, 10*time.Second, callSpan{"", "GET", "/items", 0, time.Second})
	src = sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 500 * ms, "GET", "/items"},
		pxEntry{"px-replay", 20 * time.Second, "GET", "/items"}))
	if !strings.HasPrefix(src[0], "proxy.jsonl px-1 ·") {
		t.Errorf("with a replay after the stage: %q", src[0])
	}
}

// ev is an attack-stage event of agent ag at t0+at (Seq set by seqd).
func ev(t0 time.Time, at time.Duration, kind events.EventKind, ag, tool, method, route string, status int) events.Event {
	return events.Event{Time: t0.Add(at), Kind: kind, Stage: "attack", Agent: ag, Tool: tool, Method: method, Route: route, HTTPStatus: status}
}

// seqd numbers evs in order and puts an attack stage start before them.
func seqd(t0 time.Time, evs ...events.Event) []events.Event {
	out := []events.Event{{Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"}}
	out = append(out, evs...)
	for i := range out {
		out[i].Seq = uint64(i + 1)
	}
	return out
}

// callSource is the source of agent ag's call on route in evs against dir.
func callSource(t *testing.T, evs []events.Event, dir, ag, route string) string {
	t.Helper()
	a := loadArtifacts(dir, evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	for _, k := range s.agentByName[ag].Calls {
		if k.Route == route {
			return exchangeOf(k, a).Source
		}
	}
	t.Fatalf("no call of %s on %s", ag, route)
	return ""
}

// TestOpenCallIsBounded: a call with no tool_returned event (as when the
// agent calls a tool it does not have) is bounded by its agent's next
// budget_tick, by any event of another agent, or by the end of the attack
// stage: a call after that bound is not blocked by it.
// With no bound, it blocks a later call, and the reason says it may still
// have been running, never that it ran.
func TestOpenCallIsBounded(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 2500 * ms, "GET", "/a"}, pxEntry{"px-2", 40500 * ms, "GET", "/b"})
	maybe := "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
	calls := func(ag string) []events.Event {
		return []events.Event{
			ev(t0, 2*time.Second, events.EventToolCalled, ag, "http_request", "GET", "/a", 0),
			ev(t0, 3*time.Second, events.EventToolReturned, ag, "http_request", "GET", "/a", 200),
			ev(t0, 40*time.Second, events.EventToolCalled, ag, "http_request", "GET", "/b", 0),
			ev(t0, 41*time.Second, events.EventToolReturned, ag, "http_request", "GET", "/b", 200),
		}
	}
	tick := func(ag string, at time.Duration) events.Event {
		return ev(t0, at, events.EventBudgetTick, ag, "", "", "", 0)
	}
	for _, tc := range []struct {
		name string
		evs  []events.Event
		want string // both calls' source starts with it ("" : each its own entry)
	}{
		{"a tool the agent does not have, then its next model call",
			append([]events.Event{ev(t0, time.Second, events.EventToolCalled, "x", "frobnicate", "", "", 0), tick("x", 1500*ms)}, calls("x")...), ""},
		{"run_tool, which this agent was not given, then its next model call",
			append([]events.Event{ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0), tick("x", 1500*ms)}, calls("x")...), ""},
		{"run_tool, then another agent's event",
			append([]events.Event{ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0), ev(t0, 1500*ms, events.EventAgentInvoked, "y", "", "", "", 0)}, calls("y")...), ""},
		{"run_tool, then only a call of its own turn",
			append([]events.Event{ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0)}, calls("x")...), maybe},
		{"run_tool, then another agent's tick before it began", // stamped earlier: bounds nothing
			append([]events.Event{ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0), tick("y", 500*ms)}, calls("x")...), maybe},
	} {
		evs := seqd(t0, tc.evs...)
		ag := evs[len(evs)-1].Agent
		for i, route := range []string{"/a", "/b"} {
			src := callSource(t, evs, dir, ag, route)
			want := tc.want
			if want == "" {
				want = "proxy.jsonl px-" + strconv.Itoa(i+1) + " ·"
			}
			if !strings.HasPrefix(src, want) {
				t.Errorf("%s: %s: %q, want %q", tc.name, route, src, want)
			}
		}
	}
	// The end of the attack stage bounds it too: a call of a later stage's
	// agent would not be blocked; here, the open call's own pane.
	evs := seqd(t0, ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0),
		events.Event{Time: t0.Add(5 * time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"})
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	k := s.agentByName["x"].Calls[0]
	if !k.bounded || !k.bound.Equal(t0.Add(5*time.Second)) {
		t.Errorf("open call at the stage's end: bounded %v at %v", k.bounded, k.bound)
	}
	x := exchangeOf(k, loadArtifacts(dir, evs))
	if x.RespHead != "(no tool_returned event)" {
		t.Errorf("bounded open call: response head %q", x.RespHead)
	}
	m := replayModel(t, evs, 120, 44, modeNone, true)
	status := ""
	for _, l := range m.callDetail(m.st.agentByName["x"].Calls[0], 100, 40, false).foot {
		if txt := lineText(l); strings.HasPrefix(txt, " STATUS") {
			status = strings.TrimSpace(strings.TrimPrefix(txt, " STATUS"))
		}
	}
	if status != "no return event" {
		t.Errorf("bounded open call: STATUS %q", status)
	}
	// Bounded, its own reason says no return event came before what
	// bounded it, by its kind, and gives a cause only as a possibility;
	// unbounded, that it has not returned.
	open := ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0)
	for _, tc := range []struct {
		bound events.Event
		want  string
	}{
		{tick("x", 2*time.Second), "no tool_returned event came for it before its agent's next model call returned (its budget_tick event), as happens"},
		{ev(t0, 2*time.Second, events.EventAgentInvoked, "y", "", "", "", 0), "no tool_returned event came for it before another agent's event (the engine runs one agent at a time), as happens"},
		{events.Event{Time: t0.Add(2 * time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"}, "no tool_returned event came for it before the attack stage ended, as happens"},
	} {
		src := callSource(t, seqd(t0, open, tc.bound), dir, "x", "/a")
		if want := "events.jsonl · the agent's tool call; " + tc.want + " when the agent calls a tool it does not have, so no proxy.jsonl entry is matched to it"; src != want {
			t.Errorf("bounded open http_request: %q, want %q", src, want)
		}
	}
	evs = seqd(t0, ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0))
	if src := callSource(t, evs, dir, "x", "/a"); !strings.Contains(src, "it has not returned") {
		t.Errorf("open http_request: %q", src)
	}
}

// TestSurplusReasonTellsNoFuture: replayed up to the first of three calls
// on GET /a, with five entries on it, the reason names no count of calls
// or entries: the calls after it have not been replayed.
func TestSurplusReasonTellsNoFuture(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := callEvents(t0, 2*time.Minute,
		callSpan{"", "GET", "/a", 2 * time.Second, 3 * time.Second},
		callSpan{"", "GET", "/a", 40 * time.Second, 41 * time.Second},
		callSpan{"", "GET", "/a", 60 * time.Second, 61 * time.Second})
	dir := proxyDir(t, t0,
		pxEntry{"px-1", 2500 * ms, "GET", "/a"}, pxEntry{"px-2", 10 * time.Second, "GET", "/a"}, pxEntry{"px-3", 40500 * ms, "GET", "/a"},
		pxEntry{"px-4", 50 * time.Second, "GET", "/a"}, pxEntry{"px-5", 60500 * ms, "GET", "/a"})
	a := loadArtifacts(dir, evs)
	s := newRunState()
	for _, e := range evs[:3] { // the stage start and the first call
		s.apply(e)
	}
	src := callExchange(s.agents[0].Calls[0], a, s.n).Source
	if want := "events.jsonl · the agent's tool call; proxy.jsonl has more entries with its method and route than the events replayed so far have calls that may have sent them, so the entries cannot be counted and none is shown"; src != want {
		t.Errorf("source %q, want %q", src, want)
	}
	if strings.ContainsAny(strings.TrimPrefix(src, "events.jsonl · the agent's tool call; "), "0123456789") {
		t.Errorf("the reason names a count: %q", src)
	}
}

// TestInformationalEntryStatus: an entry that answered 101 while the tool
// got 502 (the proxy's own, when it cannot make the switch) may be the
// call's, but its status cannot vouch for it: not shown, and the reason
// says why in those terms.
func TestInformationalEntryStatus(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		tool, entry int
		want        string
	}{
		{502, 101, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 101, and the tool got 502: the proxy passes on no informational status as a final answer, and answers 502 itself when it cannot make a 101 switch, so the entry may be this call's or another client's and it is not shown as this call's"},
		{502, 199, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 199, and the tool got 502:"},
		{502, 200, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 200, but the tool got 502"},
		{200, 101, "events.jsonl · the agent's tool call; proxy.jsonl entry px-1, logged while it ran, answered 101, but the tool got 200"},
		{101, 101, "proxy.jsonl px-1 · logged while the call ran"},
	} {
		evs := withStatus(callEvents(t0, time.Minute, callSpan{"", "GET", "/ws", 0, time.Second}), "http_request", "/ws", tc.tool)
		dir := proxyDirAnswering(t, t0, map[string]int{"px-1": tc.entry}, pxEntry{"px-1", 500 * time.Millisecond, "GET", "/ws"})
		if src := sources(t, evs, dir); !strings.HasPrefix(src[0], tc.want) {
			t.Errorf("tool %d, entry %d: %q, want %q", tc.tool, tc.entry, src[0], tc.want)
		}
	}
}

// TestBoundAndMaybeOnOneRoute: on one route, a call with no return that its
// agent's next model call bounds does not overlap a later call (which then
// gets the order's reason, not the overlap's); one with no return that
// began while an earlier call ran (another agent's) overlaps it, and the
// earlier call's reason says the other may have been running, not that it
// ran. Its row in the left pane shows
// "—" once bounded, as a returned call with no status does.
func TestBoundAndMaybeOnOneRoute(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 2500 * ms, "GET", "/a"})
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 1500*ms, events.EventBudgetTick, "x", "", "", "", 0),
		ev(t0, 2*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	a := loadArtifacts(dir, evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	if src := exchangeOf(s.agents[0].Calls[1], a).Source; !strings.Contains(src, "proxy.jsonl entry px-1, logged while it ran, is the 1st on this method and route") {
		t.Errorf("the call after a bounded one: %q", src)
	}
	m := replayModel(t, evs, 120, 44, modeNone, true)
	m.st.agents[0].Expanded = true
	for _, r := range m.leftRows() {
		if r.kind == lkCall && r.call.ID == 1 {
			if txt := strings.TrimSpace(lineText(m.callCells(r, 40))); !strings.HasSuffix(txt, "—") {
				t.Errorf("bounded call's row: %q", txt)
			}
		}
	}
	evs = seqd(t0,
		ev(t0, 0, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 500*ms, events.EventToolCalled, "y", "http_request", "GET", "/a", 0),
		ev(t0, time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	s = newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	src := exchangeOf(s.agents[0].Calls[0], loadArtifacts(proxyDir(t, t0, pxEntry{"px-1", 200 * ms, "GET", "/a"}), evs)).Source
	if !strings.HasSuffix(src, "; another call with its method and route may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown") {
		t.Errorf("the call alongside one with no return: %q", src)
	}
	// A call whose route events.jsonl may have cut, with no return and no
	// bound, alongside a matchable call on a route starting as its does.
	cut := "/" + strings.Repeat("a", core.MaxEventDetail-2)
	evs = seqd(t0,
		ev(t0, 0, events.EventToolCalled, "x", "http_request", "GET", cut+"bbbbbbbbbb", 0),
		ev(t0, 100*ms, events.EventToolCalled, "y", "http_request", "GET", cut, 0),
		ev(t0, time.Second, events.EventToolReturned, "x", "http_request", "GET", cut+"bbbbbbbbbb", 200))
	s = newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	src = exchangeOf(s.agents[0].Calls[0], loadArtifacts(proxyDir(t, t0, pxEntry{"px-1", 500 * ms, "GET", cut + "bbbbbbbbbb"}), evs)).Source
	if !strings.HasSuffix(src, "; a call whose route events.jsonl may have cut short, and which may have been sent with its method and route, may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown") {
		t.Errorf("the call alongside a cut one with no return: %q", src)
	}
}

// stepped replays evs one at a time against dir and returns, after each
// event, agent ag's first call on route as that frame shows it (its
// source, brief and response head), or "" before the call is there.
func stepped(t *testing.T, evs []events.Event, dir, ag, route string) []string {
	t.Helper()
	a := loadArtifacts(dir, evs)
	s := newRunState()
	var out []string
	for _, e := range evs {
		s.apply(e)
		got := ""
		if g := s.agentByName[ag]; g != nil {
			for _, k := range g.Calls {
				if k.Route == route {
					x := callExchange(k, a, s.n)
					got = x.Source + " | " + x.Brief + " | " + x.RespHead
					break
				}
			}
		}
		out = append(out, got)
	}
	return out
}

// TestReplayReasonWaitsForTheReturn: an http_request ran while a run_tool
// call of its agent was open. Replayed to the http_request's return, its
// reason says the run_tool call may have been running, whether a return
// for that call comes later in events.jsonl or never: every frame up to
// that return reads the same in both. Once the return is replayed, it says
// the call ran at the same time.
func TestReplayReasonWaitsForTheReturn(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, "GET", "/a"})
	never := seqd(t0,
		ev(t0, 500*ms, events.EventBudgetTick, "x", "", "", "", 0),
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 1001*ms, events.EventToolCalled, "x", "run_tool", "", "", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	later := append(slices.Clone(never), ev(t0, 5*time.Second, events.EventToolReturned, "x", "run_tool", "", "", 0))
	later[len(later)-1].Seq = uint64(len(later))
	a, b := stepped(t, never, dir, "x", "/a"), stepped(t, later, dir, "x", "/a")
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("after event %d the frames differ:\n  no return: %q\nlater one: %q", i+1, a[i], b[i])
		}
	}
	maybe := "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown | events.jsonl · a call with unknown requests may have run alongside, no proxy entry shown"
	if !strings.HasPrefix(a[len(a)-1], maybe) {
		t.Errorf("at the http_request's return: %q", a[len(a)-1])
	}
	if got := b[len(b)-1]; !strings.HasPrefix(got, "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) ran at the same time,") {
		t.Errorf("once the run_tool return is replayed: %q", got)
	}
}

// TestReplayTimeGoesBack: an event whose time steps back (a wall-clock
// step) is placed after a call it was stamped before. Up to that event a
// frame does not know it: the earlier call is still open there, so the
// later one is not shown an entry; once it is replayed, the later call
// gets its own. With no such event, nothing changes.
func TestReplayTimeGoesBack(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, "GET", "/a"}, pxEntry{"px-2", 3500 * ms, "GET", "/a"})
	maybe := "events.jsonl · the agent's tool call; another call with its method and route may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
	first := ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0)
	second := ev(t0, 3*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0)
	ret := func(at time.Duration) events.Event {
		return ev(t0, at, events.EventToolReturned, "x", "http_request", "GET", "/a", 200)
	}
	for name, back := range map[string]events.Event{
		"the first call's return": ret(2 * time.Second),
		"its agent's next tick":   ev(t0, 2*time.Second, events.EventBudgetTick, "x", "", "", "", 0),
	} {
		evs := seqd(t0, first, second, ret(4*time.Second), back)
		a := loadArtifacts(dir, evs)
		s := newRunState()
		for _, e := range evs[:4] {
			s.apply(e)
		}
		k := s.agents[0].Calls[1]
		if src := callExchange(k, a, s.n).Source; src != maybe {
			t.Errorf("%s not yet replayed: %q, want %q", name, src, maybe)
		}
		s.apply(evs[4])
		if src := callExchange(k, a, s.n).Source; !strings.HasPrefix(src, "proxy.jsonl px-2 ·") {
			t.Errorf("%s replayed: %q", name, src)
		}
	}
}

// TestReplayOrphanWaits: a tool_returned event with no execute_tool (an
// orphan, which may have begun at any time before it) blocks a call on its
// route only once it is replayed: before, the call reads as it would in
// a run without it.
func TestReplayOrphanWaits(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, "GET", "/a"})
	without := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	with := append(slices.Clone(without), ev(t0, 5*time.Second, events.EventToolReturned, "y", "http_request", "GET", "/a", 200))
	with[len(with)-1].Seq = uint64(len(with))
	a, b := stepped(t, without, dir, "x", "/a"), stepped(t, with, dir, "x", "/a")
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("after event %d, before the orphan: %q, want %q", i+1, b[i], a[i])
		}
	}
	if !strings.HasPrefix(a[len(a)-1], "proxy.jsonl px-1 ·") {
		t.Errorf("without the orphan: %q", a[len(a)-1])
	}
	if got := b[len(b)-1]; !strings.HasPrefix(got, "events.jsonl · the agent's tool call; another call with its method and route may have been running at the same time") {
		t.Errorf("once the orphan is replayed: %q", got)
	}
}

// TestBoundEdges: an event with no time bounds no call, not even one whose
// execute_tool has no time either; one stamped at the very moment a call
// began bounds it.
func TestBoundEdges(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	dir := proxyDir(t, t0)
	untimed := func(kind events.EventKind, ag, tool, method, route string) events.Event {
		return events.Event{Kind: kind, Stage: "attack", Agent: ag, Tool: tool, Method: method, Route: route}
	}
	for name, evs := range map[string][]events.Event{
		"no time, a call with none": seqd(t0, untimed(events.EventToolCalled, "x", "http_request", "GET", "/a"), untimed(events.EventAgentInvoked, "y", "", "", "")),
		"no time, a timed call":     seqd(t0, ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0), untimed(events.EventBudgetTick, "x", "", "", "")),
	} {
		s := newRunState()
		for _, e := range evs {
			s.apply(e)
		}
		if k := s.agentByName["x"].Calls[0]; k.bounded {
			t.Errorf("%s: bounded at %v", name, k.bound)
		}
		if src := callSource(t, evs, dir, "x", "/a"); !strings.HasSuffix(src, "; it has not returned, so no proxy.jsonl entry is matched to it") {
			t.Errorf("%s: %q", name, src)
		}
	}
	evs := seqd(t0, ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0), ev(t0, time.Second, events.EventBudgetTick, "x", "", "", "", 0))
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	if k := s.agentByName["x"].Calls[0]; !k.bounded || !k.bound.Equal(t0.Add(time.Second)) || k.boundBy != boundTick {
		t.Errorf("a tick at the call's start: bounded %v at %v by %d", k.bounded, k.bound, k.boundBy)
	}
}

// TestPlanBoundsPastTheViewLimit: the view keeps maxOpenCalls open calls;
// the plan keeps every one, so an open call followed by more than that
// many others is still bounded there, and a call on its route after the
// bound gets its entry.
func TestPlanBoundsPastTheViewLimit(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, "GET", "/a"}, pxEntry{"px-2", 3500 * ms, "GET", "/a"})
	evs := []events.Event{ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0)}
	for i := range maxOpenCalls {
		evs = append(evs, ev(t0, time.Second+time.Duration(i+1)*time.Microsecond, events.EventToolCalled, "x", "read_code", "", "", 0))
	}
	evs = append(evs, ev(t0, 2*time.Second, events.EventBudgetTick, "x", "", "", "", 0),
		ev(t0, 3*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 4*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	evs = seqd(t0, evs...)
	a := loadArtifacts(dir, evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	calls := s.agentByName["x"].Calls
	if src := exchangeOf(calls[len(calls)-1], a).Source; !strings.HasPrefix(src, "proxy.jsonl px-2 ·") {
		t.Errorf("the call after the bound: %q", src)
	}
}

// TestReplayReasonsTellNoFuture: a reason shown before the last event
// names no count of entries that later traffic could change, and no end of
// the attack stage the frame has not reached.
func TestReplayReasonsTellNoFuture(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	for _, tc := range []struct {
		name    string
		entries []pxEntry
		stage   bool // the attack stage ends, then a confirm stage starts
		at      int  // the event to look after (1-based)
		want    string
	}{
		{"no entry in its window, one later", []pxEntry{{"px-1", 10 * time.Second, "GET", "/a"}}, true, 3,
			"; no proxy.jsonl entry with its method and route was logged while it ran"},
		{"no entry in its window, one later, all replayed", []pxEntry{{"px-1", 10 * time.Second, "GET", "/a"}}, true, 0,
			"; the one proxy.jsonl entry with its method and route was not logged while it ran"},
		{"out of order, before the stage ends", []pxEntry{{"px-0", 500 * ms, "GET", "/a"}, {"px-1", 1500 * ms, "GET", "/a"}}, true, 3,
			"; proxy.jsonl entry px-1, logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: "},
		{"out of order, no stage end", []pxEntry{{"px-0", 500 * ms, "GET", "/a"}, {"px-1", 1500 * ms, "GET", "/a"}}, false, 3,
			"; proxy.jsonl entry px-1, logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: "},
		{"out of order, no stage end, all replayed", []pxEntry{{"px-0", 500 * ms, "GET", "/a"}, {"px-1", 1500 * ms, "GET", "/a"}}, false, 0,
			"; proxy.jsonl entry px-1, logged while it ran, is the 2nd on this method and route in proxy.jsonl, and this is the 1st call on it: "},
		{"out of order, after the stage ends", []pxEntry{{"px-0", 500 * ms, "GET", "/a"}, {"px-1", 1500 * ms, "GET", "/a"}}, true, 6,
			"; proxy.jsonl entry px-1, logged while it ran, is the 2nd on this method and route in proxy.jsonl up to the end of the attack stage, and this is the 1st call on it so far: "},
		{"out of order, all replayed", []pxEntry{{"px-0", 500 * ms, "GET", "/a"}, {"px-1", 1500 * ms, "GET", "/a"}}, true, 0,
			"; proxy.jsonl entry px-1, logged while it ran, is the 2nd on this method and route in proxy.jsonl up to the end of the attack stage, and this is the 1st call on it: "},
	} {
		// A second call on the route, so the entries do not outnumber the
		// calls.
		evs := []events.Event{
			ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
			ev(t0, 20*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 21*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		}
		if tc.stage {
			evs = append(evs, events.Event{Time: t0.Add(time.Minute), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
				events.Event{Time: t0.Add(61 * time.Second), Kind: events.EventStageStarted, Stage: "confirm"})
		} else {
			evs = append(evs, ev(t0, 22*time.Second, events.EventBudgetTick, "x", "", "", "", 0))
		}
		evs = seqd(t0, evs...)
		got := stepped(t, evs, proxyDir(t, t0, tc.entries...), "x", "/a")
		src := got[len(got)-1]
		if tc.at > 0 {
			src = got[tc.at-1]
		}
		if !strings.Contains(src, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, src, tc.want)
		}
	}
}

// TestReplayUnknownFromTheReturn: a call whose return shows it may have
// sent requests this view cannot work out (here a CONNECT, under the
// return's method) counts as such only once that return is replayed:
// before, the call alongside it is shown its entry, as the events so far
// allow; after, it is not.
func TestReplayUnknownFromTheReturn(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, "GET", "/a"})
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/b", 0),
		ev(t0, 1100*ms, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "CONNECT", "zt-target:443", 200))
	got := stepped(t, evs, dir, "x", "/a")
	if !strings.HasPrefix(got[3], "proxy.jsonl px-1 ·") {
		t.Errorf("before the CONNECT return: %q", got[3])
	}
	if !strings.HasPrefix(got[4], "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) ran at the same time") {
		t.Errorf("after the CONNECT return: %q", got[4])
	}
}

// TestReplayOtherRequestWaits: a call whose return names another request
// than its execute_tool (here the route of a call alongside it), or whose
// route events.jsonl may have cut, counts against the call it may share a
// route with only once the frame holds the event that shows it: the
// return, or the execute_tool placed after the other call's return (its
// time stepped back).
func TestReplayOtherRequestWaits(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 1500*ms, events.EventToolCalled, "x", "http_request", "GET", "/b", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	got := stepped(t, evs, proxyDir(t, t0, pxEntry{"px-1", 1200 * ms, "GET", "/a"}), "x", "/a")
	if !strings.HasPrefix(got[3], "proxy.jsonl px-1 ·") {
		t.Errorf("before the return naming /a: %q", got[3])
	}
	if !strings.HasPrefix(got[4], "events.jsonl · the agent's tool call; it ran at the same time as another call with its method and route") {
		t.Errorf("after the return naming /a: %q", got[4])
	}
	cut := "/" + strings.Repeat("a", core.MaxEventDetail-2)
	evs = seqd(t0,
		ev(t0, 0, events.EventToolCalled, "x", "http_request", "GET", cut+"bbbbbbbbbb", 0),
		ev(t0, time.Second, events.EventToolReturned, "x", "http_request", "GET", cut+"bbbbbbbbbb", 200),
		ev(t0, 100*ms, events.EventToolCalled, "y", "http_request", "GET", cut, 0))
	got = stepped(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * ms, "GET", cut + "bbbbbbbbbb"}), "x", cut+"bbbbbbbbbb")
	if !strings.HasPrefix(got[2], "proxy.jsonl px-1 ·") {
		t.Errorf("before the cut call's execute_tool: %q", got[2])
	}
	if !strings.Contains(got[3], "; a call whose route events.jsonl may have cut short") {
		t.Errorf("after the cut call's execute_tool: %q", got[3])
	}
}

// TestReplayStageEdges: an entry in a call's window stamped after the end
// of the attack stage, shown before the frame reaches that end (the call's
// return stepped past it), is not said to be after the end; and an end
// the stage started again after is no end: before the second start is
// replayed, the entry's place (counted with no end) is not named.
func TestReplayStageEdges(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 70*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		events.Event{Time: t0.Add(time.Minute), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		events.Event{Time: t0.Add(71 * time.Second), Kind: events.EventStageStarted, Stage: "confirm"})
	got := stepped(t, evs, proxyDir(t, t0, pxEntry{"px-1", 65 * time.Second, "GET", "/a"}), "x", "/a")
	if !strings.Contains(got[2], "; proxy.jsonl entry px-1, logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: ") {
		t.Errorf("before the stage's end: %q", got[2])
	}
	if !strings.Contains(got[3], "is stamped after the attack stage ended") {
		t.Errorf("after the stage's end: %q", got[3])
	}
	evs = seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		ev(t0, 20*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 21*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		events.Event{Time: t0.Add(30 * time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		ev(t0, 31*time.Second, events.EventBudgetTick, "x", "", "", "", 0),
		events.Event{Time: t0.Add(40 * time.Second), Kind: events.EventStageStarted, Stage: "attack"})
	got = stepped(t, evs, proxyDir(t, t0, pxEntry{"px-0", 500 * ms, "GET", "/a"}, pxEntry{"px-1", 1500 * ms, "GET", "/a"}), "x", "/a")
	if !strings.Contains(got[5], "; proxy.jsonl entry px-1, logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: ") {
		t.Errorf("after an end the stage started again after: %q", got[5])
	}
	if !strings.Contains(got[7], "; events.jsonl holds more than one start of the attack stage, so its proxy.jsonl entries cannot be told from another stage's traffic") {
		t.Errorf("after the stage started again: %q", got[7])
	}
}

// TestTrimmedOpenCallEndsWithTheStage: an open call the view dropped from
// its open list (past maxOpenCalls; here other agents' calls are stamped
// before it, so they bound nothing) is still bounded by the end of the
// attack stage.
func TestTrimmedOpenCallEndsWithTheStage(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	var evs []events.Event
	for i := range maxOpenCalls + 1 {
		j := i / maxAgentCalls
		at := time.Duration(10-j)*time.Hour + time.Duration(i%maxAgentCalls)*time.Millisecond
		evs = append(evs, events.Event{Time: t0.Add(at), Kind: events.EventToolCalled, Stage: "attack", Agent: "a" + strconv.Itoa(j), Tool: "frobnicate"})
	}
	evs = seqd(t0, append(evs, events.Event{Time: t0.Add(11 * time.Hour), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"})...)
	s := newRunState()
	for _, e := range evs[:len(evs)-1] {
		s.apply(e)
	}
	k := s.agentByName["a0"].Calls[0]
	if k.bounded || slices.Contains(s.open, k) {
		t.Fatalf("setup: the first call should be open and dropped from the open list (bounded %v)", k.bounded)
	}
	s.apply(evs[len(evs)-1])
	if !k.bounded || k.boundBy != boundEnd {
		t.Errorf("the first open call at the stage's end: bounded %v by %d", k.bounded, k.boundBy)
	}
	// An end stamped before the dropped call began does not bound it.
	early := slices.Clone(evs)
	early[len(early)-1].Time = t0.Add(10*time.Hour - time.Second)
	s = newRunState()
	for _, e := range early {
		s.apply(e)
	}
	if k := s.agentByName["a0"].Calls[0]; k.bounded {
		t.Errorf("the dropped call, the end stamped before it: bounded at %v", k.bound)
	}
	// So with every call left on the open list returned before the end.
	var rets []events.Event
	for i := range maxOpenCalls + 1 {
		j := i / maxAgentCalls
		if i%maxAgentCalls == 0 && j == 0 {
			continue // the dropped call stays open
		}
		at := time.Duration(10-j)*time.Hour + time.Second + time.Duration(i%maxAgentCalls)*time.Millisecond
		rets = append(rets, events.Event{Time: t0.Add(at), Kind: events.EventToolReturned, Stage: "attack", Agent: "a" + strconv.Itoa(j), Tool: "frobnicate"})
	}
	all := append(slices.Clone(evs[:len(evs)-1]), rets...)
	all = append(all, events.Event{Time: t0.Add(6*time.Hour + 2*time.Second), Kind: events.EventBudgetTick, Stage: "attack", Agent: "a4"}, evs[len(evs)-1])
	s = newRunState()
	for _, e := range all[:len(all)-1] {
		s.apply(e)
	}
	k = s.agentByName["a0"].Calls[0]
	if k.bounded || k.Done || len(s.open) != 0 {
		t.Fatalf("setup: the first call should be open, unbounded, with an empty open list (bounded %v, done %v, %d open)", k.bounded, k.Done, len(s.open))
	}
	s.apply(all[len(all)-1])
	if !k.bounded || k.boundBy != boundEnd {
		t.Errorf("the first open call, its list empty, at the stage's end: bounded %v by %d", k.bounded, k.boundBy)
	}
	// A call bounded before keeps its bound.
	evs = seqd(t0, ev(t0, time.Second, events.EventToolCalled, "x", "frobnicate", "", "", 0), ev(t0, 2*time.Second, events.EventBudgetTick, "x", "", "", "", 0),
		events.Event{Time: t0.Add(time.Minute), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"})
	s = newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	if k := s.agentByName["x"].Calls[0]; k.boundBy != boundTick || !k.bound.Equal(t0.Add(2*time.Second)) {
		t.Errorf("a call bounded by a tick, after the stage's end: by %d at %v", k.boundBy, k.bound)
	}
}

// TestTrimmedCallsKeepTheirEntries: the view keeps only the last
// maxAgentCalls calls of an agent, so a late return for a call it dropped
// is an orphan there and the calls after it are numbered one past the
// plan's. Each call is still matched as the plan's own (by the events that
// began and returned it): GET /c shows no entry and GET /d its own, and
// the late return says its call is not certain.
func TestTrimmedCallsKeepTheirEntries(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := []events.Event{ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0)}
	for i := range maxAgentCalls {
		at := 2*time.Second + time.Duration(i)*10*ms
		evs = append(evs, ev(t0, at, events.EventToolCalled, "x", "http_request", "GET", "/b", 0),
			ev(t0, at+5*ms, events.EventToolReturned, "x", "http_request", "GET", "/b", 200))
	}
	evs = seqd(t0, append(evs,
		ev(t0, 10*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		ev(t0, 11*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/c", 0),
		ev(t0, 12*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/c", 200),
		ev(t0, 13*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/d", 0),
		ev(t0, 14*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/d", 200))...)
	dir := proxyDir(t, t0, pxEntry{"px-d", 13500 * ms, "GET", "/d"})
	got := map[string]*exchange{}
	a := loadArtifacts(dir, evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	for _, k := range s.agentByName["x"].Calls {
		if k.Route != "/b" {
			got[k.Route] = exchangeOf(k, a)
		}
	}
	if x := got["/c"]; strings.Contains(x.Source, "px-d") || x.Source != "events.jsonl · the agent's tool call; proxy.jsonl has no entry with its method and route at all" {
		t.Errorf("GET /c: %q", x.Source)
	}
	if x := got["/d"]; !strings.HasPrefix(x.Source, "proxy.jsonl px-d ·") || !strings.HasPrefix(x.ReqHead, "GET /d\n") {
		t.Errorf("GET /d: %q, request %q", x.Source, x.ReqHead)
	}
	if x := got["/a"]; !strings.Contains(x.Source, "; its agent has more tool calls than this view keeps (the last 200), and a tool_returned event may end one it dropped") {
		t.Errorf("the late return: %q", x.Source)
	}
	// With another call of the tool open, the view pairs the late return
	// with that call instead, which the plan leaves open: it is not said
	// to disagree with its return.
	i := slices.IndexFunc(evs, func(e events.Event) bool { return e.Kind == events.EventToolReturned && e.Route == "/a" })
	evs = slices.Insert(slices.Clone(evs), i, ev(t0, 9*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/e", 0))
	evs = seqd(t0, evs[1:]...)
	src := callSource(t, evs, dir, "x", "/e")
	if !strings.Contains(src, "; its agent has more tool calls than this view keeps") {
		t.Errorf("the call the view paired the late return with: %q", src)
	}
}

// TestReplayAttackStart: the stage's start is the first stage_started
// event of the attack stage, and a frame names it only once it has
// replayed it: before (here a start placed after the call), or with no
// start at all (an end with none), the call is shown no entry for a
// reason that names no start; a later stage_started does not move it.
func TestReplayAttackStart(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, "GET", "/a"})
	call := []events.Event{
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
	}
	stage := func(kind events.EventKind, at time.Duration) events.Event {
		return events.Event{Time: t0.Add(at), Kind: kind, Stage: "attack", Status: "complete"}
	}
	number := func(evs ...events.Event) []events.Event {
		for i := range evs {
			evs[i].Seq = uint64(i + 1)
		}
		return evs
	}
	none := "events.jsonl · the agent's tool call; the events replayed so far hold no start of the attack stage with a time, so the entries on its method and route cannot be told from another stage's traffic and none is shown"
	// E1: the start comes after the call.
	got := stepped(t, number(append(slices.Clone(call), stage(events.EventStageStarted, 5*time.Second))...), dir, "x", "/a")
	if !strings.HasPrefix(got[1], none) {
		t.Errorf("start not yet replayed: %q", got[1])
	}
	if !strings.HasPrefix(got[2], "events.jsonl · the agent's tool call; a proxy.jsonl entry with its method and route is stamped before the attack began") {
		t.Errorf("start replayed: %q", got[2])
	}
	// E2: an end with no start.
	got = stepped(t, number(append(slices.Clone(call), stage(events.EventStageEnded, 5*time.Second), events.Event{Time: t0.Add(6 * time.Second), Kind: events.EventStageStarted, Stage: "confirm"})...), dir, "x", "/a")
	for i, g := range got {
		if strings.Contains(g, "before the attack began") || strings.HasPrefix(g, "proxy.jsonl") {
			t.Errorf("no start, after event %d: %q", i+1, g)
		}
	}
	if want := strings.Replace(none, "the events replayed so far hold", "events.jsonl holds", 1); !strings.HasPrefix(got[3], want) {
		t.Errorf("no start, all replayed: %q, want %q", got[3], want)
	}
	// E3: started again after the call: paired until the second start is
	// replayed, then not.
	got = stepped(t, number(append(append([]events.Event{stage(events.EventStageStarted, -time.Second)}, call...), stage(events.EventStageStarted, 8*time.Second))...), dir, "x", "/a")
	if !strings.HasPrefix(got[2], "proxy.jsonl px-1 ·") {
		t.Errorf("before the second start: %q", got[2])
	}
	if !strings.HasPrefix(got[3], "events.jsonl · the agent's tool call; events.jsonl holds more than one start of the attack stage, so its proxy.jsonl entries cannot be told from another stage's traffic and none is matched to it") {
		t.Errorf("after the second start: %q", got[3])
	}
	// An untimed first start, then a timed one: the first is the start,
	// and it has no time.
	got = stepped(t, number(append(append([]events.Event{{Kind: events.EventStageStarted, Stage: "attack"}}, call...), stage(events.EventStageStarted, 5*time.Second), stage(events.EventStageEnded, 9*time.Second))...), dir, "x", "/a")
	if !strings.HasPrefix(got[2], none) {
		t.Errorf("an untimed start: %q", got[2])
	}
	if !strings.HasPrefix(got[3], "events.jsonl · the agent's tool call; the events replayed so far hold more than one start of the attack stage,") {
		t.Errorf("an untimed start, then a timed one: %q", got[3])
	}
	for i, g := range got {
		if strings.Contains(g, "before the attack began") || strings.HasPrefix(g, "proxy.jsonl") {
			t.Errorf("an untimed start, after event %d: %q", i+1, g)
		}
	}
}

// TestReplayBackStampedOthers: a call that may send requests this view
// cannot work out, or one whose route events.jsonl may have cut, began
// before an http_request and returned before it began, but its return is
// placed after the http_request's. Until that return is replayed it may
// have been running; after, the http_request gets its entry. And a call
// whose return names a request that events.jsonl may have cut counts
// against a call on a route starting so only once that return is
// replayed.
func TestReplayBackStampedOthers(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	cut := "/" + strings.Repeat("a", core.MaxEventDetail-2)
	long := cut + "bbbbbbbbbb"
	for _, tc := range []struct {
		name, method, route string
		tool, other         string // the other call's tool and route
		maybe               string
	}{
		{"unknown", "GET", "/a", "run_tool", "", "another tool call that may send requests this view cannot work out (such as run_tool or xss_check) may have been running at the same time"},
		{"cut", "GET", long, "http_request", cut, "a call whose route events.jsonl may have cut short, and which may have been sent with its method and route, may have been running at the same time"},
	} {
		evs := seqd(t0,
			ev(t0, 500*ms, events.EventToolCalled, "x", tc.tool, "GET", tc.other, 0),
			ev(t0, time.Second, events.EventToolCalled, "x", "http_request", tc.method, tc.route, 0),
			ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", tc.method, tc.route, 200),
			ev(t0, 800*ms, events.EventToolReturned, "x", tc.tool, "GET", tc.other, 200))
		got := stepped(t, evs, proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, tc.method, tc.route}), "x", tc.route)
		if !strings.HasPrefix(got[3], "events.jsonl · the agent's tool call; "+tc.maybe) {
			t.Errorf("%s, its return not yet replayed: %q", tc.name, got[3])
		}
		if !strings.HasPrefix(got[4], "proxy.jsonl px-1 ·") {
			t.Errorf("%s, its return replayed: %q", tc.name, got[4])
		}
	}
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", long, 0),
		ev(t0, 1500*ms, events.EventToolCalled, "x", "http_request", "GET", "/b", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", long, 200),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", cut, 200))
	got := stepped(t, evs, proxyDir(t, t0, pxEntry{"px-1", 1200 * ms, "GET", long}), "x", long)
	if !strings.HasPrefix(got[3], "proxy.jsonl px-1 ·") {
		t.Errorf("before the return naming a cut route: %q", got[3])
	}
	if !strings.Contains(got[4], "; it ran at the same time as a call whose route events.jsonl may have cut short") {
		t.Errorf("after the return naming a cut route: %q", got[4])
	}
}

// TestTouchingWindows: two calls on a route whose windows share only an
// instant (one returned as the other began) may not have run at the same
// time, and the reason says only that the other may have been running.
func TestTouchingWindows(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/a", time.Second, 2 * time.Second},
		callSpan{"", "GET", "/a", 2 * time.Second, 3 * time.Second})
	src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 1500 * time.Millisecond, "GET", "/a"}))
	for i, s := range src {
		if !strings.HasSuffix(s, "; another call with its method and route may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown") {
			t.Errorf("call %d: %q", i+1, s)
		}
	}
	// A call whose route events.jsonl may have cut, begun as the other
	// returned.
	cut := "/" + strings.Repeat("a", core.MaxEventDetail-2)
	evs = callEvents(t0, time.Minute,
		callSpan{"", "GET", cut + "bbbbbbbbbb", time.Second, 2 * time.Second},
		callSpan{"", "GET", cut, 2 * time.Second, 3 * time.Second})
	src = sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 1500 * time.Millisecond, "GET", cut + "bbbbbbbbbb"}))
	cutMaybe := "; a call whose route events.jsonl may have cut short, and which may have been sent with its method and route, may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
	if !strings.HasSuffix(src[0], cutMaybe) {
		t.Errorf("a cut call begun as it returned: %q", src[0])
	}
	// And one that returned as it began.
	evs = callEvents(t0, time.Minute,
		callSpan{"", "GET", cut, time.Second, 2 * time.Second},
		callSpan{"", "GET", cut + "bbbbbbbbbb", 2 * time.Second, 3 * time.Second})
	src = sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 2500 * time.Millisecond, "GET", cut + "bbbbbbbbbb"}))
	if !strings.HasSuffix(src[1], cutMaybe) {
		t.Errorf("a cut call that returned as it began: %q", src[1])
	}
}

// TestUntimedReturn: a tool_returned event with no time tells nothing of
// when its call ended: the call may still have been running, so it blocks
// a call alongside it; and the call itself has no window to match in.
func TestUntimedReturn(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	untimed := events.Event{Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "run_tool"}
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0),
		ev(t0, 1500*ms, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		untimed,
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	src := callSource(t, evs, proxyDir(t, t0, pxEntry{"px-curl", 2 * time.Second, "GET", "/a"}), "x", "/a")
	if want := "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) may have been running at the same time"; !strings.HasPrefix(src, want) {
		t.Errorf("alongside a call whose return has no time: %q", src)
	}
	// Nor when its execute_tool has no time either.
	evs = seqd(t0,
		events.Event{Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "run_tool"},
		ev(t0, 1500*ms, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		untimed,
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	if src := callSource(t, evs, proxyDir(t, t0, pxEntry{"px-curl", 2 * time.Second, "GET", "/a"}), "x", "/a"); !strings.HasPrefix(src, "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) may have been running at the same time") {
		t.Errorf("alongside a call with no times: %q", src)
	}
	untimed.Tool, untimed.Method, untimed.Route, untimed.HTTPStatus = "http_request", "GET", "/a", 200
	evs = seqd(t0, ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0), untimed)
	src = callSource(t, evs, proxyDir(t, t0, pxEntry{"px-1", 2 * time.Second, "GET", "/a"}), "x", "/a")
	if want := "events.jsonl · the agent's tool call; its tool_returned event has no time, so it has no time window and no proxy.jsonl entry is matched to it"; src != want {
		t.Errorf("a call whose return has no time: %q", src)
	}
}

// TestReplayAttackRestarted: the attack stage started a second time, with
// another stage between (as v2 never does). Up to the second start a
// frame pairs as usual; from it on, no call is shown an entry, from either
// attempt, and the reason names only what the frame has replayed. Here the
// second attempt's call wrote no entry, and the other stage's entry, under
// a proxy clock ahead of the events', falls in its window.
func TestReplayAttackRestarted(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	stage := func(kind events.EventKind, name string, at time.Duration) events.Event {
		return events.Event{Time: t0.Add(at), Kind: kind, Stage: name, Status: "complete"}
	}
	evs := []events.Event{
		stage(events.EventStageStarted, "attack", 0),
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		stage(events.EventStageEnded, "attack", 3*time.Second),
		stage(events.EventStageStarted, "confirm", 3500*ms),
		stage(events.EventStageEnded, "confirm", 4500*ms),
		stage(events.EventStageStarted, "attack", 5*time.Second),
		ev(t0, 6*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 7*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		stage(events.EventStageEnded, "attack", 10*time.Second),
	}
	for i := range evs {
		evs[i].Seq = uint64(i + 1)
	}
	dir := proxyDir(t, t0, pxEntry{"px-a", 1500 * ms, "GET", "/a"}, pxEntry{"px-gap", 6500 * ms, "GET", "/a"})
	a := loadArtifacts(dir, evs)
	s := newRunState()
	again := "events.jsonl · the agent's tool call; the events replayed so far hold more than one start of the attack stage, so its proxy.jsonl entries cannot be told from another stage's traffic and none is matched to it"
	for i, e := range evs {
		s.apply(e)
		calls := s.agentByName["x"]
		if calls == nil || !calls.Calls[0].Done {
			continue
		}
		first := callExchange(calls.Calls[0], a, s.n).Source
		switch {
		case i < 6 && !strings.HasPrefix(first, "proxy.jsonl px-a ·"):
			t.Errorf("after event %d, before the second start: %q", i+1, first)
		case i >= 6 && i < len(evs)-1 && first != again:
			t.Errorf("after event %d, after the second start: %q", i+1, first)
		}
	}
	all := strings.Replace(again, "the events replayed so far hold", "events.jsonl holds", 1)
	for _, k := range s.agentByName["x"].Calls {
		if src := callExchange(k, a, s.n).Source; src != all {
			t.Errorf("call %d, all replayed: %q", k.ID, src)
		}
	}
	// A second start with no time is a second start too.
	evs[6].Time = time.Time{}
	a = loadArtifacts(dir, evs)
	s = newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	for _, k := range s.agentByName["x"].Calls {
		if src := callExchange(k, a, s.n).Source; src != all {
			t.Errorf("an untimed second start, call %d: %q", k.ID, src)
		}
	}
}

// TestReplayOrderNamesNoPlace: before the frame reaches the end of the
// attack stage, an entry's place among the entries on its route depends
// on that end (an entry stamped between two possible ends is counted or
// not), so the reason names no place.
func TestReplayOrderNamesNoPlace(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-late", 5 * time.Second, "GET", "/a"}, pxEntry{"px-own", 1500 * ms, "GET", "/a"})
	for _, end := range []time.Duration{3 * time.Second, 10 * time.Second} {
		evs := seqd(t0,
			ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
			events.Event{Time: t0.Add(end), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
			ev(t0, 20*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 21*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
		got := stepped(t, evs, dir, "x", "/a")
		src, _, _ := strings.Cut(got[2], " | ")
		if strings.HasPrefix(src, "events.jsonl") && strings.ContainsAny(src, "0123456789") {
			t.Errorf("end at %v, before it is replayed: %q", end, got[2])
		}
		if end == 10*time.Second && !strings.Contains(got[2], "; proxy.jsonl entry px-own, logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: ") {
			t.Errorf("end at %v, before it is replayed: %q", end, got[2])
		}
	}
}

// TestReturnBeforeStart: a tool_returned event stamped before its call's
// execute_tool tells nothing of when the call ended (toolCall.mayEnd): the
// call may still have been running, so it blocks a call alongside it, and
// it has no window to match in itself.
func TestReturnBeforeStart(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0),
		ev(t0, 1500*ms, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 500*ms, events.EventToolReturned, "x", "run_tool", "", "", 0),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	src := callSource(t, evs, proxyDir(t, t0, pxEntry{"px-curl", 2 * time.Second, "GET", "/a"}), "x", "/a")
	if want := "events.jsonl · the agent's tool call; another tool call that may send requests this view cannot work out (such as run_tool or xss_check) may have been running at the same time"; !strings.HasPrefix(src, want) {
		t.Errorf("alongside a call whose return is stamped before it began: %q", src)
	}
	evs = seqd(t0,
		ev(t0, 2*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	src = callSource(t, evs, proxyDir(t, t0, pxEntry{"px-1", 1500 * ms, "GET", "/a"}), "x", "/a")
	if want := "events.jsonl · the agent's tool call; its tool_returned event is stamped before it began, so it has no time window and no proxy.jsonl entry is matched to it"; src != want {
		t.Errorf("a call whose return is stamped before it began: %q", src)
	}
}

// TestReturnTimeAndBound: a call bounded by its agent's tick that later
// gets a return with no time keeps the bound as its end, so it does not
// block a call after the bound; and a call whose return has no time gets
// that reason even when another call on its route ran alongside it.
func TestReturnTimeAndBound(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	untimed := events.Event{Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "run_tool"}
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "run_tool", "", "", 0),
		ev(t0, 1200*ms, events.EventBudgetTick, "x", "", "", "", 0),
		ev(t0, 1500*ms, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		untimed,
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	if src := callSource(t, evs, proxyDir(t, t0, pxEntry{"px-1", 2 * time.Second, "GET", "/a"}), "x", "/a"); !strings.HasPrefix(src, "proxy.jsonl px-1 ·") {
		t.Errorf("after a bounded call with a later untimed return: %q", src)
	}
	untimed.Tool, untimed.Method, untimed.Route, untimed.HTTPStatus = "http_request", "GET", "/a", 200
	evs = seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 1200*ms, events.EventToolCalled, "y", "http_request", "GET", "/a", 0),
		untimed,
		ev(t0, 3*time.Second, events.EventToolReturned, "y", "http_request", "GET", "/a", 200))
	if src := callSource(t, evs, proxyDir(t, t0, pxEntry{"px-1", 2 * time.Second, "GET", "/a"}), "x", "/a"); !strings.HasSuffix(src, "; its tool_returned event has no time, so it has no time window and no proxy.jsonl entry is matched to it") {
		t.Errorf("an untimed return alongside another call: %q", src)
	}
}

// TestReplayPlaceSoFar: the place a call holds among the calls on its
// route is counted over the calls replayed so far, and a call replayed
// later (here another agent's, stamped before it) can come before it: the
// reason says the entry is not at the call's place so far, and a later
// frame shows the entry as the call's.
func TestReplayPlaceSoFar(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		ev(t0, 400*ms, events.EventToolCalled, "y", "http_request", "GET", "/a", 0),
		ev(t0, 600*ms, events.EventToolReturned, "y", "http_request", "GET", "/a", 200),
		events.Event{Time: t0.Add(10 * time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"})
	got := stepped(t, evs, proxyDir(t, t0, pxEntry{"px-b", 500 * ms, "GET", "/a"}, pxEntry{"px-a", 1500 * ms, "GET", "/a"}), "x", "/a")
	if !strings.Contains(got[2], "; proxy.jsonl entry px-a, logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: ") {
		t.Errorf("before the other call: %q", got[2])
	}
	for _, i := range []int{4, 5} {
		if !strings.HasPrefix(got[i], "proxy.jsonl px-a ·") {
			t.Errorf("after event %d: %q", i+1, got[i])
		}
	}
}

// TestCallAfterTheAttackEnded: a call begun after the attack stage ended,
// with no start of it between, is shown no entry, as its route's entries
// may be another stage's: before a restart, and after an end with no time.
func TestCallAfterTheAttackEnded(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	late := "events.jsonl · the agent's tool call; it began after the attack stage ended, so its proxy.jsonl entries cannot be told from another stage's traffic and none is matched to it"
	for name, end := range map[string]time.Time{"a timed end": t0.Add(3 * time.Second), "an end with no time": {}} {
		evs := seqd(t0,
			ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
			events.Event{Time: end, Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
			ev(t0, 4*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/b", 0),
			ev(t0, 5*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/b", 200),
			events.Event{Time: t0.Add(8 * time.Second), Kind: events.EventStageStarted, Stage: "attack"})
		dir := proxyDir(t, t0, pxEntry{"px-a", 1500 * ms, "GET", "/a"}, pxEntry{"px-other", 4500 * ms, "GET", "/b"})
		got := stepped(t, evs, dir, "x", "/b")
		if got[5] != late+" | events.jsonl · began after the attack ended, none shown | HTTP 200 OK" {
			t.Errorf("%s, before a restart: %q", name, got[5])
		}
		if a := stepped(t, evs, dir, "x", "/a"); !strings.HasPrefix(a[5], "proxy.jsonl px-a ·") {
			t.Errorf("%s, the call before the end: %q", name, a[5])
		}
		if name == "an end with no time" {
			got := stepped(t, evs[:len(evs)-1], dir, "x", "/b")
			if !strings.HasPrefix(got[len(got)-1], late) {
				t.Errorf("%s, all replayed: %q", name, got[len(got)-1])
			}
		}
	}
	// An attack start after an end opens the stage again: a call begun
	// after that start is not late, and it is matched.
	evs := numbered(
		events.Event{Time: t0, Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		events.Event{Time: t0.Add(500 * ms), Kind: events.EventStageStarted, Stage: "attack"},
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	got := stepped(t, evs, proxyDir(t, t0, pxEntry{"px-a", 1500 * ms, "GET", "/a"}), "x", "/a")
	if !strings.HasPrefix(got[3], "proxy.jsonl px-a ·") {
		t.Errorf("a call after a start that follows an end: %q", got[3])
	}
}

// numbered numbers evs in order, with no attack start put before them.
func numbered(evs ...events.Event) []events.Event {
	for i := range evs {
		evs[i].Seq = uint64(i + 1)
	}
	return evs
}

// TestStageReasonOrder pins the order of the reasons about the attack
// stage: more than one start, then no start with a time, then a call
// begun after the end, then an entry stamped before the start. The ones
// about the whole stage come first, since they hold for every call in
// it; then the call's own place in it; then its route's entries.
func TestStageReasonOrder(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	again := "events.jsonl · the agent's tool call; events.jsonl holds more than one start of the attack stage,"
	noStart := "events.jsonl · the agent's tool call; events.jsonl holds no start of the attack stage with a time,"
	late := "events.jsonl · the agent's tool call; it began after the attack stage ended,"
	// Late, and the stage started again after it.
	evs := seqd(t0,
		events.Event{Time: t0.Add(time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		ev(t0, 2*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		events.Event{Time: t0.Add(4 * time.Second), Kind: events.EventStageStarted, Stage: "attack"})
	dir := proxyDir(t, t0, pxEntry{"px-a", 2500 * ms, "GET", "/a"})
	if got := callSource(t, evs, dir, "x", "/a"); !strings.HasPrefix(got, again) {
		t.Errorf("late, then a second start: %q", got)
	}
	// Late, with no start at all.
	evs = numbered(
		events.Event{Time: t0.Add(time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		ev(t0, 2*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	if got := callSource(t, evs, dir, "x", "/a"); !strings.HasPrefix(got, noStart) {
		t.Errorf("late, with no start: %q", got)
	}
	// Late, on a route with an entry stamped before the start.
	evs = seqd(t0,
		events.Event{Time: t0.Add(time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		ev(t0, 2*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 3*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200))
	dir = proxyDir(t, t0, pxEntry{"px-0", -2 * time.Second, "GET", "/a"}, pxEntry{"px-a", 2500 * ms, "GET", "/a"})
	if got := callSource(t, evs, dir, "x", "/a"); !strings.HasPrefix(got, late) {
		t.Errorf("late, with an entry before the start: %q", got)
	}
}

// TestReplayNoPlaceSoFar: two logs alike up to a call's return, whose
// attack stage ends at different times. Before the end is replayed, the
// call reads the same in both: its entry is not, so far, at its place,
// whether the end later leaves the entry out of the count or not.
func TestReplayNoPlaceSoFar(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	dir := proxyDir(t, t0, pxEntry{"px-0", 500 * ms, "GET", "/a"}, pxEntry{"px-1", 65 * time.Second, "GET", "/a"})
	read := func(end time.Duration) []string {
		evs := seqd(t0,
			ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 70*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
			ev(t0, 75*time.Second, events.EventToolCalled, "y", "http_request", "GET", "/a", 0),
			ev(t0, 76*time.Second, events.EventToolReturned, "y", "http_request", "GET", "/a", 200),
			events.Event{Time: t0.Add(end), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"})
		return stepped(t, evs, dir, "x", "/a")
	}
	early, later := read(time.Minute), read(80*time.Second)
	want := "; proxy.jsonl entry px-1, logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: "
	if !strings.Contains(early[2], want) || early[2] != later[2] {
		t.Errorf("before the end:\n%q\n%q", early[2], later[2])
	}
	if !strings.Contains(early[5], "is stamped after the attack stage ended") {
		t.Errorf("an end before the entry: %q", early[5])
	}
}

// TestReplayUntimedEndScope: once an end with no time is replayed, the
// entries are counted over all of proxy.jsonl, and the order reason says
// so before the last event too.
func TestReplayUntimedEndScope(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		ev(t0, 20*time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		ev(t0, 21*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200),
		events.Event{Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		events.Event{Time: t0.Add(30 * time.Second), Kind: events.EventStageStarted, Stage: "confirm"})
	got := stepped(t, evs, proxyDir(t, t0, pxEntry{"px-0", 500 * ms, "GET", "/a"}, pxEntry{"px-1", 1500 * ms, "GET", "/a"}), "x", "/a")
	if !strings.Contains(got[5], "; proxy.jsonl entry px-1, logged while it ran, is the 2nd on this method and route in proxy.jsonl, and this is the 1st call on it so far: ") {
		t.Errorf("after an untimed end: %q", got[5])
	}
}

// TestCallTimeIsWhole: the CALL pane gives a duration only for a call
// whose window is known at both ends (whole); a return stamped before
// the call began, an orphan return and an execute_tool with no time
// give "—".
func TestCallTimeIsWhole(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	untimed := ev(t0, 0, events.EventToolCalled, "x", "http_request", "GET", "/a", 0)
	untimed.Time = time.Time{}
	for name, c := range map[string]struct {
		evs  []events.Event
		want string
	}{
		"whole": {[]events.Event{
			ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 1250*ms, events.EventToolReturned, "x", "http_request", "GET", "/a", 200)}, "250ms"},
		"a return stamped before its start": {[]events.Event{
			ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
			ev(t0, 0, events.EventToolReturned, "x", "http_request", "GET", "/a", 200)}, "—"},
		"an orphan return": {[]events.Event{
			ev(t0, time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200)}, "—"},
		"an execute_tool with no time": {[]events.Event{
			untimed,
			ev(t0, 2*time.Second, events.EventToolReturned, "x", "http_request", "GET", "/a", 200)}, "—"},
	} {
		m := replayModel(t, seqd(t0, c.evs...), 120, 44, modeNone, true)
		got := ""
		for _, l := range m.callDetail(m.st.agentByName["x"].Calls[0], 100, 40, false).foot {
			if txt := lineText(l); strings.HasPrefix(txt, " TIME") {
				got = strings.TrimSpace(strings.TrimPrefix(txt, " TIME"))
			}
		}
		if got != c.want {
			t.Errorf("%s: TIME %q, want %q", name, got, c.want)
		}
	}
}
