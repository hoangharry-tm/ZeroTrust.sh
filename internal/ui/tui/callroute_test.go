package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// proxyLines writes proxy.jsonl in dir, one entry per method and URL,
// px-0, px-1, ..., all logged at t.
func proxyLines(t *testing.T, dir string, at time.Time, reqs ...[2]string) {
	t.Helper()
	var b strings.Builder
	for i, r := range reqs {
		b.WriteString(`{"id":"px-` + string(rune('0'+i)) + `","time":"` + at.Format(time.RFC3339Nano) +
			`","src":"192.0.2.1:1","dst":"web:5000","request":{"method":"` + r[0] + `","url":"` + r[1] + `","headers":{},"body":""},"response":{"status":200,"headers":{},"body":""}}` + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// oneCall is one agent's http_request from t0 to t0+1s, its route and
// method on both events unless the call's are empty, and its exchange
// against dir.
func oneCall(t *testing.T, dir string, t0 time.Time, calledM, calledR, retM, retR string, status int) (*toolCall, *exchange) {
	t.Helper()
	evs := []events.Event{
		{Seq: 1, Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"},
		{Seq: 2, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: calledM, Route: calledR},
		{Seq: 3, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: retM, Route: retR, HTTPStatus: status},
	}
	a := loadArtifacts(dir, evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	k := s.agents[0].Calls[0]
	return k, callExchange(k, a)
}

// TestCallWithNoShownRouteIsNotMatched: a call whose route shows nothing
// (whitespace, controls or marks alone) names no route: it is never
// matched to a proxy.jsonl entry, even one that canonicalTarget would key
// alike ("/"), and its pane says nothing of routes or HTTP statuses.
func TestCallWithNoShownRouteIsNotMatched(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	for _, route := range []string{"\r\n", "   ", "\t", "\n", "\x1b[1m", "\u200b", "\u202e"} {
		for _, status := range []int{200, 0} {
			dir := t.TempDir()
			proxyLines(t, dir, t0.Add(500*time.Millisecond), [2]string{"GET", "http://zt-target:8080/"})
			k, x := oneCall(t, dir, t0, "GET", route, "GET", route, status)
			if k.routed() {
				t.Errorf("%q: routed", route)
			}
			if x.ReqHead != "http_request" || x.Source != "events.jsonl · the agent's tool call" || x.Brief != "" {
				t.Errorf("%q, status %d: head %q, source %q, brief %q", route, status, x.ReqHead, x.Source, x.Brief)
			}
			want := ""
			if status == 200 {
				want = "HTTP 200 OK"
			}
			if x.RespHead != want {
				t.Errorf("%q, status %d: response head %q, want %q", route, status, x.RespHead, want)
			}
		}
	}
}

// TestCutCallIsNotMatched: a method or route longer than runfs.RawRoute
// keeps is keyed on a prefix that another request may share, so the call
// is never matched, and its pane says why. The same holds for a route or
// method only the return names.
func TestCutCallIsNotMatched(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	long := "/" + strings.Repeat("a", 9000)
	longM := strings.Repeat("M", 9000)
	const why = "; its method or route is longer than the matching limit, so no proxy.jsonl entry is matched to it"
	for _, tc := range []struct {
		name                         string
		calledM, calledR, retM, retR string
		entry                        [2]string
	}{
		{"long route", "GET", long, "GET", long, [2]string{"GET", "http://zt-target:8080" + long[:8192]}},
		{"long method", longM, "/items", longM, "/items", [2]string{longM[:8192], "http://zt-target:8080/items"}},
		{"long route on the return only", "GET", "", "GET", long, [2]string{"GET", "http://zt-target:8080" + long[:8192]}},
		{"long method on the return only", "", "/items", longM, "/items", [2]string{longM[:8192], "http://zt-target:8080/items"}},
	} {
		dir := t.TempDir()
		proxyLines(t, dir, t0.Add(500*time.Millisecond), tc.entry)
		k, x := oneCall(t, dir, t0, tc.calledM, tc.calledR, tc.retM, tc.retR, 200)
		if !k.cut {
			t.Errorf("%s: not marked cut", tc.name)
		}
		if x.Source != "events.jsonl · the agent's tool call"+why || x.Brief != "events.jsonl · route longer than the matching limit, not matched" {
			t.Errorf("%s: source %q, brief %q", tc.name, x.Source, x.Brief)
		}
	}
}

// TestReturnFillsTheCall: a return names the route or method its call
// did not, and the call is matched on them; a return that names a route
// ends the open call with its method and route, not a later one of the
// same tool and route with another method.
func TestReturnFillsTheCall(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	proxyLines(t, dir, t0.Add(500*time.Millisecond), [2]string{"GET", "http://zt-target:8080/items"})
	_, x := oneCall(t, dir, t0, "", "", "GET", "/items", 200)
	if !strings.HasPrefix(x.ReqHead, "GET /items\n") || !strings.HasPrefix(x.Source, "proxy.jsonl px-0 ·") {
		t.Errorf("filled call: head %q, source %q", x.ReqHead, x.Source)
	}

	s := newRunState()
	for _, e := range []events.Event{
		{Seq: 1, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/r"},
		{Seq: 2, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "POST", Route: "/r"},
		{Seq: 3, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/r", HTTPStatus: 201},
	} {
		s.apply(e)
	}
	get, post := s.agents[0].Calls[0], s.agents[0].Calls[1]
	if !get.Done || get.Status != 201 || post.Done {
		t.Errorf("the GET return ended GET: %v (status %d), POST: %v", get.Done, get.Status, post.Done)
	}
}

// TestHiddenCharactersNoted: a call whose method or route holds
// characters shown as marks is not matched to an entry that reads the
// same, and its pane says so; a plain call with no entry says nothing of
// marks.
func TestHiddenCharactersNoted(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	const note = " (its method or route holds characters shown as marks, so no logged entry matches it exactly)"
	for _, tc := range []struct {
		method, route string
		entry         [2]string
		noted         bool
	}{
		{"\x1b[1mGET", "/a", [2]string{"GET", "http://zt-target:8080/a"}, true},
		{"GET", "/a\u200b", [2]string{"GET", "http://zt-target:8080/a"}, true},
		{"GET", "/a", [2]string{"GET", "http://zt-target:8080/b"}, false},
	} {
		dir := t.TempDir()
		proxyLines(t, dir, t0.Add(500*time.Millisecond), tc.entry)
		_, x := oneCall(t, dir, t0, tc.method, tc.route, tc.method, tc.route, 200)
		if !strings.HasPrefix(x.Source, "events.jsonl") || strings.HasSuffix(x.Source, note) != tc.noted {
			t.Errorf("%q %q: source %q, noted want %v", tc.method, tc.route, x.Source, tc.noted)
		}
	}
	// An entry with the call's exact method, logged outside its window:
	// one does match it, so nothing is said of marks.
	dir := t.TempDir()
	proxyLines(t, dir, t0.Add(time.Hour), [2]string{"\\u001b[1mGET", "http://zt-target:8080/a"})
	_, x := oneCall(t, dir, t0, "\x1b[1mGET", "/a", "\x1b[1mGET", "/a", 200)
	if !strings.Contains(x.Source, "the one proxy.jsonl entry with its method and route was not logged while it ran") || strings.Contains(x.Source, note) {
		t.Errorf("exact entry outside the window: source %q", x.Source)
	}
}

// TestDisplayRouteDecodes: a route is shown percent-decoded only when the
// decoded form reads the same sanitised and trimmed; else as it came, so
// decoding never blanks a route or hides a character.
func TestDisplayRouteDecodes(t *testing.T) {
	for _, tc := range []struct{ method, route, want string }{
		{"GET", "/items?id=0%20UNION%20SELECT", "GET /items?id=0 UNION SELECT"},
		{"", "%20", "%20"},
		{"", "%0a", "%0a"},
		{"GET", "/a%20", "GET /a%20"},
		{"", "/%1b%5b31m", "/%1b%5b31m"},
		{"GET", "/%E2%80%AEx", "GET /%E2%80%AEx"},
		{"GET", "/%ff", "GET /%ff"},
		{"GET", "/%zz", "GET /%zz"},
	} {
		if got := displayRoute(tc.method, tc.route); got != tc.want {
			t.Errorf("displayRoute(%q, %q) = %q, want %q", tc.method, tc.route, got, tc.want)
		}
	}
}

// TestUnmatchableCallsTakeNoPart: a call that is never matched (no route
// shown, or a route past the matching limit) is left out of the plan, so
// it does not overlap a matchable call whose key it would share: that
// call is still matched to the entry logged while it ran.
func TestUnmatchableCallsTakeNoPart(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	prefix := "/" + strings.Repeat("a", 8191) // exactly the limit: matchable
	for _, tc := range []struct{ name, route, other string }{
		{"no route shown", "/", "\r\n"},
		{"past the limit", prefix, prefix + "b"},
	} {
		dir := t.TempDir()
		proxyLines(t, dir, t0.Add(500*time.Millisecond), [2]string{"GET", "http://zt-target:8080" + tc.route})
		evs := []events.Event{
			{Seq: 1, Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"},
			{Seq: 2, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: tc.route},
			{Seq: 3, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "y", Tool: "http_request", Method: "GET", Route: tc.other},
			{Seq: 4, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: tc.route, HTTPStatus: 200},
			{Seq: 5, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "y", Tool: "http_request", Method: "GET", Route: tc.other, HTTPStatus: 200},
		}
		a := loadArtifacts(dir, evs)
		s := newRunState()
		for _, e := range evs {
			s.apply(e)
		}
		if x := callExchange(s.agents[0].Calls[0], a); !strings.HasPrefix(x.Source, "proxy.jsonl px-0 ·") {
			t.Errorf("%s: the matchable call's source %q", tc.name, x.Source)
		}
		if x := callExchange(s.agents[1].Calls[0], a); !strings.HasPrefix(x.Source, "events.jsonl") {
			t.Errorf("%s: the other call's source %q", tc.name, x.Source)
		}
	}
}

// TestOrphanCutCallSaysWhy: a return with no call before it, whose route
// is past the matching limit, says so first.
func TestOrphanCutCallSaysWhy(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	long := "/" + strings.Repeat("a", 9000)
	dir := t.TempDir()
	proxyLines(t, dir, t0, [2]string{"GET", "http://zt-target:8080/x"})
	evs := []events.Event{{Seq: 1, Time: t0, Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: long, HTTPStatus: 200}}
	a := loadArtifacts(dir, evs)
	s := newRunState()
	s.apply(evs[0])
	if x := callExchange(s.agents[0].Calls[0], a); !strings.Contains(x.Source, "longer than the matching limit") {
		t.Errorf("source %q", x.Source)
	}
}
