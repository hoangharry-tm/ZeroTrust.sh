package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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
		{"one inside", false, []time.Duration{-time.Hour, 500 * time.Millisecond, time.Hour}, "proxy.jsonl px-1 · logged while the call ran · from 192.0.2.1", ""},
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

// pxEntry is one proxy.jsonl entry for proxyDir.
type pxEntry struct {
	id     string
	at     time.Duration // from t0
	method string
	url    string // path and query, as the proxy logs them (encoded)
}

// proxyDir is a run directory whose proxy.jsonl holds es, in order.
func proxyDir(t *testing.T, t0 time.Time, es ...pxEntry) string {
	t.Helper()
	dir := t.TempDir()
	var b strings.Builder
	for _, e := range es {
		j, err := json.Marshal(map[string]any{"id": e.id, "time": t0.Add(e.at).Format(time.RFC3339Nano), "src": "192.0.2.1:1", "dst": "web:5000",
			"request":  map[string]any{"method": e.method, "url": "http://zt-target:8080" + e.url, "headers": map[string]any{}, "body": ""},
			"response": map[string]any{"status": 200, "headers": map[string]any{}, "body": ""}})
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
		out = append(out, callExchange(k, a).Source)
	}
	return out
}

func TestCanonicalTarget(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/render?name={{ open('/tmp/f').read() }}", "/render?name=%7B%7B%20open%28%27%2Ftmp%2Ff%27%29.read%28%29%20%7D%7D"},
		{"/render?name=%7B%7B%20open('/tmp/f').read()%20%7D%7D", "/render?name=%7B%7B%20open%28%27%2Ftmp%2Ff%27%29.read%28%29%20%7D%7D"},
		{"/render?name={{%20open('/tmp/f').read()%20}}", "/render?name=%7B%7B%20open%28%27%2Ftmp%2Ff%27%29.read%28%29%20%7D%7D"},
		{"http://zt-target:8080/reflect?query=%3Cscript%3Ealert(1)%3C/script%3E", "/reflect?query=%3Cscript%3Ealert%281%29%3C%2Fscript%3E"},
		{"/reflect?query=<script>alert(1)</script>", "/reflect?query=%3Cscript%3Ealert%281%29%3C%2Fscript%3E"},
		{"/a%2fb/c", "/a/b/c"},
		{"/a?b=2&a=1", "/a?a=1&b=2"},
		{"/a?a=1&&b=2&", "/a?a=1&b=2"},
		{"/a?flag", "/a?flag"},
		{"/a?x=%26&y=1", "/a?x=%26&y=1"},
		{"/a?x=&y=1", "/a?x=&y=1"},
		{"/a#frag", "/a%23frag"},
		{"/items?id=1' OR 1=1#", "/items?id=1%27%20OR%201%3D1%23"},
		{"/items?id=1'%20OR%201=1%23", "/items?id=1%27%20OR%201%3D1%23"},
		{"http://host#x", "%23x"},
		{"HTTPS://host/a", "/a"},
		{"//host/a?b=1", "/a?b=1"},
		{"ftp://host/a", "ftp%3A//host/a"},
		{"/a?", "/a"},
		{"http://host", "/"},
		{"http://host?q=1", "/?q=1"},
		{"/%zz%4", "/%25zz%254"},
		{"/%7e", "/~"},
		{"/a+b", "/a%2Bb"},
		{"  /a ", "/a"},
		{"/ü", "/%C3%BC"},
	} {
		if got := canonicalTarget(tc.in); got != tc.want {
			t.Errorf("canonicalTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestCallMatchEncoding: the route as the agent typed it, unencoded or half
// encoded, and as the proxy logged it, encoded, are one route: each call
// gets its entry (run B's ssti and xss calls missed them).
func TestCallMatchEncoding(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/render?name={{%20open('/tmp/f').read()%20}}", 0, time.Second},
		callSpan{"", "get", "/reflect?query=<script>alert(1)</script>", 2 * time.Second, 3 * time.Second},
		callSpan{"", "GET", "/safe-reflect?input=<script>alert(1)</script>", 4 * time.Second, 5 * time.Second})
	dir := proxyDir(t, t0,
		pxEntry{"px-1", 500 * time.Millisecond, "GET", "/render?name=%7B%7B%20open('/tmp/f').read()%20%7D%7D"},
		pxEntry{"px-2", 2500 * time.Millisecond, "GET", "/reflect?query=%3Cscript%3Ealert(1)%3C/script%3E"},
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
	if !strings.Contains(skewed[1], "proxy.jsonl entry px-1 was logged while it ran but is the 1st on this method and route in the attack stage, and this is the 2nd call on it") ||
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
// the agent ran, the victim browser) between two calls puts the order out:
// the later call is shown no entry, never another request's. Traffic on
// other routes in a call's window (the victim's login before an
// xss_check's page), and the confirm stage's replays, change nothing.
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
	if !strings.HasPrefix(src[0], "proxy.jsonl px-1 ·") {
		t.Errorf("first call: %q", src[0])
	}
	if strings.HasPrefix(src[1], "proxy.jsonl") || !strings.Contains(src[1], "px-2 was logged while it ran but is the 3rd on this method and route in the attack stage, and this is the 2nd call on it") {
		t.Errorf("second call, after other traffic on its route: %q", src[1])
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

// TestCallMatchOrphanReturn: a tool_returned no execute_tool began makes a
// call with no window; it neither matches an entry nor, as an overlap,
// keeps the call before it from its own.
func TestCallMatchOrphanReturn(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/items", 0, time.Second},
		callSpan{"", "GET", "/items", -1, time.Second})
	src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * time.Millisecond, "GET", "/items"}))
	if len(src) != 2 || !strings.HasPrefix(src[0], "proxy.jsonl px-1 ·") {
		t.Fatalf("the call before the orphan return: %q", src)
	}
	if !strings.Contains(src[1], "no execute_tool event began it, so it has no time window") {
		t.Errorf("orphan return: %q", src[1])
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
	if !strings.Contains(src[0], "it has not returned") || !strings.Contains(src[1], "ran at the same time as another call") || !strings.HasPrefix(src[2], "proxy.jsonl px-2 ·") {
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
	if !strings.Contains(src[0], "proxy.jsonl entry px-1 was logged while it ran but is outside the attack stage, and this is the 1st call on it") {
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
		if src := callExchange(ag.Calls[0], a).Source; !strings.HasPrefix(src, want) {
			t.Errorf("%s: %q, want %q", ag.Name, src, want)
		}
	}
}

// TestXSSCheckCallIsTheVictimBrowsers: an xss_check call's entry is the
// oracle's victim browser's request, and SOURCE says so, not the agent's;
// the tool reports no status, so STATUS names where each comes from. An
// http_request call keeps the plain line and its one status.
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
	if want := "proxy.jsonl px-1 · sent by the oracle's victim browser for this check, not by the agent · logged while the call ran · from 192.0.2.1"; src[0] != want {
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
	if got := status(calls[2]); got != "302 from the tool · 200 in the proxy entry" {
		t.Errorf("http_request STATUS, the two differing: %q", got)
	}
	// The one-line foot, compact or in a short pane.
	for _, compact := range []bool{true, false} {
		foot := m.callDetail(calls[0], 100, 8, compact).foot
		if len(foot) != 1 || !strings.Contains(lineText(foot[0]), "xss_check  200 in proxy  the victim browser's request · px-1") {
			t.Errorf("one-line foot (compact %v): %q", compact, lineText(foot[0]))
		}
	}
}
