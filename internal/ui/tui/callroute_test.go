package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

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
// matched to a proxy.jsonl entry, even the one with the request the engine
// sent for it, and its pane says nothing of routes or HTTP statuses.
func TestCallWithNoShownRouteIsNotMatched(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	for _, route := range []string{"\r\n", "   ", "\t", "\n", "\x1b[1m", "\u200b", "\u202e"} {
		for _, status := range []int{200, 0} {
			r := sentRequest("http_request", "GET", route)
			dir := proxyDir(t, t0, pxEntry{"px-0", 500 * time.Millisecond, r.method, r.target})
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
// keeps is held only as a prefix, so the call is never matched, and its
// pane says why. The same holds for a route or method only the return
// names.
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
// did not, and the call shows them; but the engine's call and return
// carry one request's fields, so what was sent is not certain, and the
// call is not matched, and says why. A return ends the open call with its
// own method and route, not a later one of the same tool and route with
// another method.
func TestReturnFillsTheCall(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	proxyLines(t, dir, t0.Add(500*time.Millisecond), [2]string{"GET", "http://zt-target:8080/items"})
	_, x := oneCall(t, dir, t0, "", "", "GET", "/items", 200)
	why, _ := whyMismatch.text()
	if x.ReqHead != "GET /items" || x.Source != "events.jsonl · the agent's tool call; "+why {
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
// characters the view hides or replaces is matched on the request the
// engine sends (the route percent-encoded), never on what the view shows;
// when proxy.jsonl has no entry with that request at all, the pane says
// the call's fields hold such characters, since its REQUEST line may read
// like an entry. A call whose fields hide nothing says nothing of it, and
// neither does one with an entry outside its window.
func TestHiddenCharactersNoted(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	const none = "events.jsonl · the agent's tool call; proxy.jsonl has no entry with its method and route at all"
	const note = " (its method or route holds characters the view hides or replaces, such as controls, escape sequences, format characters or whitespace at its ends)"
	for _, tc := range []struct {
		method, route string
		entry         [2]string
		want          string
	}{
		{"GET", "/a\u200b", [2]string{"GET", "/a"}, none + note},
		{"GET", "/a\u200b", [2]string{"GET", "/a%E2%80%8B"}, "proxy.jsonl px-0 · logged while the call ran"},
		{"GET", "/a ", [2]string{"GET", "/a"}, none + note},
		{"GET", "/a ", [2]string{"GET", "/a%20"}, "proxy.jsonl px-0 · logged while the call ran"},
		{"GET", "/a\ufe0f", [2]string{"GET", "/a"}, none + note},
		{"GET", "/a\tb", [2]string{"GET", "/a b"}, none + note},
		{"GET", "/\x1b[31ma", [2]string{"GET", "/a"}, none + note},
		{"GET", "/a", [2]string{"GET", "/b"}, none},
		{"get", "/a", [2]string{"GET", "/a"}, none},
		{"\x1b[1mGET", "/a", [2]string{"GET", "/a"}, "events.jsonl · the agent's tool call; its method is not a valid HTTP method, so the engine sent no request for it and no proxy.jsonl entry is matched to it"},
	} {
		dir := proxyDir(t, t0, pxEntry{"px-0", 500 * time.Millisecond, tc.entry[0], tc.entry[1]})
		_, x := oneCall(t, dir, t0, tc.method, tc.route, tc.method, tc.route, 200)
		if !strings.HasPrefix(x.Source, tc.want) || strings.HasPrefix(tc.want, "events") && x.Source != tc.want {
			t.Errorf("%q %q: source %q, want %q", tc.method, tc.route, x.Source, tc.want)
		}
	}
	// The call's own request, logged outside its window: nothing is said
	// of hidden characters.
	dir := proxyDir(t, t0, pxEntry{"px-0", time.Hour, "GET", "/a%E2%80%8B"})
	_, x := oneCall(t, dir, t0, "GET", "/a\u200b", "GET", "/a\u200b", 200)
	if !strings.Contains(x.Source, "the one proxy.jsonl entry with its method and route was not logged while it ran") || strings.Contains(x.Source, note) {
		t.Errorf("own entry outside the window: source %q", x.Source)
	}
}

// TestDisplayRouteDecodes: a route is shown percent-decoded only when the
// decoded form reads the same sanitised and trimmed and shows a character
// of its own; else as it came, so decoding never leaves a route visually
// blank or hides a character.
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
		{"GET", "%E2%A0%80", "GET %E2%A0%80"},           // U+2800 alone
		{"GET", "/a%E2%A0%80", "GET /a%E2%A0%80"},       // U+2800 anywhere
		{"GET", "%CC%81", "GET %CC%81"},                 // a lone combining mark
		{"GET", "%CC%81%CC%81", "GET %CC%81%CC%81"},     //
		{"GET", "%E3%85%A4", "GET %E3%85%A4"},           // U+3164
		{"GET", "%E1%85%9F", "GET %E1%85%9F"},           // U+115F
		{"GET", "/a%2520", "GET /a%20"},                 // reads like "/a%20" undecoded: the REQUEST line tells them apart
		{"GET", "/caf%C3%A9", "GET /caf\u00e9"},         //
		{"GET", "/e%CC%81", "GET /e\u0301"},             // a mark on a letter
		{"GET", "%E2%81%A5", "GET %E2%81%A5"},           // U+2065, unassigned
		{"GET", "/a%F3%A0%82%80", "GET /a%F3%A0%82%80"}, // U+E0080, unassigned
		{"GET", "%CD%B8", "GET %CD%B8"},                 // U+0378, unassigned
		{"GET", "/a%EE%80%80", "GET /a%EE%80%80"},       // U+E000, private use
		{"GET", "%EF%BF%BF", "GET %EF%BF%BF"},           // U+FFFF, a noncharacter
		{"GET", "/%EF%B7%90", "GET /%EF%B7%90"},         // U+FDD0, a noncharacter
		{"GET", "/a%CD%8Fb", "GET /a%CD%8Fb"},           // U+034F, default-ignorable
		{"GET", "/a%E1%9E%B4", "GET /a%E1%9E%B4"},       // U+17B4, default-ignorable
		{"GET", "/a%E1%A0%8B", "GET /a%E1%A0%8B"},       // U+180B, a variation selector
		{"GET", "/a%EF%B8%80", "GET /a%EF%B8%80"},       // U+FE00, a variation selector
		{"GET", "/a%F3%A0%84%80", "GET /a%F3%A0%84%80"}, // U+E0100, a variation selector
	} {
		if got := displayRoute(tc.method, tc.route); got != tc.want {
			t.Errorf("displayRoute(%q, %q) = %q, want %q", tc.method, tc.route, got, tc.want)
		}
	}
}

// TestReadsAsText: every default-ignorable code point is refused, and so
// is a control or a format character on its own (readsAsText does not
// lean on sanitize.Line for them); a symbol some fonts draw blank but no
// Unicode property marks is let through, as its doc says.
func TestReadsAsText(t *testing.T) {
	for _, r := range []rune{0x034f, 0x115f, 0x17b4, 0x17b5, 0x180b, 0x180f, 0x3164, 0xfe00, 0xfe0e, 0xfe0f, 0xe0100, 0xe01ef, 0x2800,
		0x01, 0x7f, 0x85, 0x200b, 0x2060, 0x202e, 0xfeff, 0xe0001, 0x2065, 0xe000, 0xffff, 0x0378} {
		if readsAsText("a" + string(r)) {
			t.Errorf("readsAsText(%q) = true, want false", "a"+string(r))
		}
	}
	for s, want := range map[string]bool{
		"a": true, "\u00e9": true, "e\u0301": true, "\U0001d159": true, // U+1D159: no property marks it
		"\u0301": false, "\u20dd": false, " ": false, "\u3000": false, "\u2028": false, "": false,
	} {
		if got := readsAsText(s); got != want {
			t.Errorf("readsAsText(%q) = %v, want %v", s, got, want)
		}
	}
	// Every code point the property names (unicode.Other_Default_Ignorable_
	// Code_Point and unicode.Variation_Selector) is refused.
	for _, tab := range []*unicode.RangeTable{unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector} {
		for _, rg := range tab.R16 {
			for r := rune(rg.Lo); r <= rune(rg.Hi); r += rune(rg.Stride) {
				if readsAsText("a" + string(r)) {
					t.Errorf("U+%04X let through", r)
				}
			}
		}
		for _, rg := range tab.R32 {
			for r := rune(rg.Lo); r <= rune(rg.Hi); r += rune(rg.Stride) {
				if readsAsText("a" + string(r)) {
					t.Errorf("U+%04X let through", r)
				}
			}
		}
	}
}

// TestUnmatchableCallsTakePart: a call that is never matched (no route
// shown, or a route past the matching limit) still sent its request, so it
// overlaps a matchable call on the same request: that call is not shown
// the entry logged while both ran. A call on another request does not.
func TestUnmatchableCallsTakePart(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, route, other string
		matched            bool
	}{
		{"no route shown, same request", "/%0D%0A", "\r\n", false},
		{"no route shown, another request", "/", "\r\n", true},
		{"past the limit, same request", "/" + strings.Repeat("<", 3000), "/" + strings.Repeat("%3C", 3000), false},
		{"past the limit, another request", "/" + strings.Repeat("a", 3000), "/" + strings.Repeat("%61", 3000), true},
	} {
		r := sentRequest("http_request", "GET", tc.route)
		dir := proxyDir(t, t0, pxEntry{"px-0", 500 * time.Millisecond, r.method, r.target})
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
		x := callExchange(s.agents[0].Calls[0], a)
		if got := strings.HasPrefix(x.Source, "proxy.jsonl px-0 ·"); got != tc.matched ||
			!tc.matched && !strings.Contains(x.Source, "it ran at the same time as another call with its method and route") {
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
