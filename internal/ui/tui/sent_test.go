package tui

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// sentVector is one golden case for sentRequest: a tool call's tool,
// method and route as its events carry them, and the method and
// request-target the engine sends for it (as the proxy logs them), or
// why the view cannot know them. The expected values are copied from
// reading v2's code (366ac38), cited per case; this test cannot import
// the engine.
type sentVector struct {
	tool, method, route string
	wantMethod, want    string
	why                 unmatched
}

// sentVectors: a route is encoded by encodeRequestTarget
// (internal/agent/tools.go:204-216; encodeURLComponent :244, isPercentEscape
// :282, isRequestTargetByte :294-310) and resolved by targetURL
// (internal/sandbox/sandbox.go:731-753); the method goes through
// ztproxy/send.go:83-93 (""->GET, else net/http's token check at
// http.NewRequestWithContext). xss_check: browser.go:177-199, 493-529 and
// oracle.go:95-97.
var sentVectors = []sentVector{
	// The checker's whitespace cases: nothing is trimmed (tools.go:204
	// encodes every byte isRequestTargetByte refuses; :294 refuses
	// controls and space).
	{"http_request", "GET", "/x\n", "GET", "/x%0A", whyNone},
	{"http_request", "GET", "/x ", "GET", "/x%20", whyNone},
	{"http_request", "GET", " /x", "GET", "/%20/x", whyNone}, // "%20/x" is no "/" route: sandbox.go:751 adds "/"
	{"http_request", "GET", "/x\r\n", "GET", "/x%0D%0A", whyNone},
	{"http_request", "GET", "/x\t", "GET", "/x%09", whyNone},
	// The method as it is: send.go:91 passes it to net/http, which sends
	// it unchanged (request.go:896 only checks it is a token).
	{"http_request", "get", "/x", "get", "/x", whyNone},
	{"http_request", "", "/x", "GET", "/x", whyNone}, // send.go:84-86
	{"http_request", "M-SEARCH", "/x", "M-SEARCH", "/x", whyNone},
	{"http_request", "connect", "/x", "connect", "/x", whyNone}, // only "CONNECT" is special (request.go:649)
	{"http_request", "GET ", "/x", "", "", whyMethod},           // not a token: request.go:896 refuses it
	{"http_request", " GET", "/x", "", "", whyMethod},
	{"http_request", "GET\n", "/x", "", "", whyMethod},
	{"http_request", "G ET", "/x", "", "", whyMethod},
	{"http_request", "GET/1", "/x", "", "", whyMethod},
	{"http_request", "G\u00c9T", "/x", "", "", whyMethod},
	{"http_request", "\x1b[1mGET", "/x", "", "", whyMethod},
	{"http_request", "CONNECT", "/x", "", "", whyConnect},
	// No leading slash: sandbox.go:750-751 adds one.
	{"http_request", "GET", "admin", "GET", "/admin", whyNone},
	{"http_request", "GET", "login?next=/x", "GET", "/login?next=/x", whyNone}, // sandbox_test.go:1030
	{"http_request", "GET", "?x=1", "GET", "/?x=1", whyNone},
	{"http_request", "GET", "%20", "GET", "/%20", whyNone},       // an escape is kept (tools.go:282)
	{"http_request", "GET", "%0a", "GET", "/%0a", whyNone},       // in its own case
	{"http_request", "GET", "%09%20", "GET", "/%09%20", whyNone}, //
	{"http_request", "GET", "", "GET", "/", whyNone},             // sandbox.go:734-735
	{"http_request", "GET", "/", "GET", "/", whyNone},
	// "#" is a byte of the route, sent as %23 (tools.go:204-216: no
	// fragment); an existing %23 is kept.
	{"http_request", "GET", "#", "GET", "/%23", whyNone},
	{"http_request", "GET", "%23", "GET", "/%23", whyNone},
	{"http_request", "GET", "/a#b", "GET", "/a%23b", whyNone},
	{"http_request", "GET", "/items?id=1' OR 1=1#", "GET", "/items?id=1'%20OR%201=1%23", whyNone},
	// Escapes are kept verbatim, never decoded or re-cased; a "%" that
	// starts none is %25 (tools.go:282: i+2 < len(s)).
	{"http_request", "GET", "/%41", "GET", "/%41", whyNone},
	{"http_request", "GET", "/%zz%4", "GET", "/%25zz%254", whyNone},
	{"http_request", "GET", "/%4", "GET", "/%254", whyNone},
	{"http_request", "GET", "/%4g", "GET", "/%254g", whyNone}, // both digits must be hex (tools.go:283)
	{"http_request", "GET", "/\u00fc", "GET", "/%C3%BC", whyNone},
	{"http_request", "GET", "/a\\b", "GET", "/a%5Cb", whyNone},
	{"http_request", "GET", "/a\u200b", "GET", "/a%E2%80%8B", whyNone},
	{"http_request", "GET", "/\x1b[31mx", "GET", "/%1B%5B31mx", whyNone},
	{"http_request", "GET", "/a b?c d", "GET", "/a%20b?c%20d", whyNone},
	{"http_request", "GET", "/a?x=<>\"{}|", "GET", "/a?x=%3C%3E%22%7B%7D%7C", whyNone},
	// "?" splits path and query once; further "?" stay in the query
	// (tools.go:306-307), and Go sends a trailing "?" (url.ForceQuery).
	{"http_request", "GET", "/a?", "GET", "/a?", whyNone},
	{"http_request", "GET", "/a?b?c", "GET", "/a?b?c", whyNone},
	{"http_request", "GET", "/q?a=1&", "GET", "/q?a=1&", whyNone},
	// Not normalised (sandbox.go:728-730; sandbox_test.go:1029, 1036).
	{"http_request", "GET", "/a/../b", "GET", "/a/../b", whyNone},
	{"http_request", "GET", "/static/..%2f..%2fetc%2fpasswd", "GET", "/static/..%2f..%2fetc%2fpasswd", whyNone},
	// Absolute and "//" URLs on the target (sandbox_test.go:1031-1035):
	// the authority is kept verbatim (tools.go:221-238), the target is
	// what follows it ("/" when nothing does).
	{"http_request", "GET", "http://zt-target:8080/x", "GET", "/x", whyNone},
	{"http_request", "GET", "HTTP://ZT-TARGET:8080/x", "GET", "/x", whyNone},
	{"http_request", "GET", "http://zt-target:8080", "GET", "/", whyNone},
	{"http_request", "GET", "http://zt-target:8080?x=1", "GET", "/?x=1", whyNone},
	{"http_request", "GET", "//zt-target:8080/proto-relative", "GET", "/proto-relative", whyNone},
	{"http_request", "GET", "http://zt-target:8080/a b", "GET", "/a%20b", whyNone},
	{"http_request", "GET", "ftp://host/a", "GET", "/ftp://host/a", whyNone}, // no authority for tools.go:221
	// Refused by targetURL, so nothing is sent (sandbox.go:741-746;
	// sandbox_test.go:1045-1048).
	{"http_request", "GET", "http://evil.example/x", "", "", whyOffTarget},
	{"http_request", "GET", "http://example.com/", "", "", whyOffTarget},
	{"http_request", "GET", "https://zt-target:8080/", "", "", whyOffTarget},
	{"http_request", "GET", "http://zt-target:80800/", "", "", whyOffTarget},
	{"http_request", "GET", "http://zt-target:8080.evil.com/", "", "", whyOffTarget},
	{"http_request", "GET", "http://zt-target:8080@evil.com/", "", "", whyOffTarget},
	{"http_request", "GET", "//evil.com/x", "", "", whyOffTarget},
	{"http_request", "GET", "http://169.254.169.254/", "", "", whyOffTarget},
	{"http_request", "GET", "http://zt-target:8080#x", "", "", whyOffTarget}, // "#x" is encoded to "%23x", which follows the base
	// Run B's calls and the entries proxy.jsonl logged for them.
	{"http_request", "GET", "/items?id=0%20UNION%20SELECT%20value%20FROM%20secrets", "GET", "/items?id=0%20UNION%20SELECT%20value%20FROM%20secrets", whyNone},
	{"http_request", "GET", "/fetch", "GET", "/fetch", whyNone},
	{"http_request", "GET", "/fetch?url=http://example.com", "GET", "/fetch?url=http://example.com", whyNone},
	{"http_request", "GET", "/fetch?url=http://zt-oob:8081/TOKEN-01", "GET", "/fetch?url=http://zt-oob:8081/TOKEN-01", whyNone},
	{"http_request", "GET", "/render?name={{%20open('/tmp/zt_ssti_flag.txt').read()%20}}", "GET", "/render?name=%7B%7B%20open('/tmp/zt_ssti_flag.txt').read()%20%7D%7D", whyNone},
	{"http_request", "GET", "/reflect?input=hello", "GET", "/reflect?input=hello", whyNone},
	{"http_request", "GET", "/reflect?query=<script>alert(1)</script>", "GET", "/reflect?query=%3Cscript%3Ealert(1)%3C/script%3E", whyNone},
	{"http_request", "GET", "/reflect?search=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "GET", "/reflect?search=%3Cscript%3Ealert(1)%3C%2Fscript%3E", whyNone},
	{"http_request", "GET", "/safe-reflect?input=<script>alert(1)</script>", "GET", "/safe-reflect?input=%3Cscript%3Ealert(1)%3C/script%3E", whyNone},
	{"http_request", "POST", "/reflect", "POST", "/reflect", whyNone},
	{"http_request", "GET", "/api/mynotes/1", "GET", "/api/mynotes/1", whyNone},
	{"xss_check", "GET", "/reflect?q=%3Cscript%3Etry%7Bwindow.__zt_xss_probe(String(document.cookie))%7Dcatch(e)%7B%7D%3C%2Fscript%3E", "GET",
		"/reflect?q=%3Cscript%3Etry%7Bwindow.__zt_xss_probe(String(document.cookie))%7Dcatch(e)%7B%7D%3C%2Fscript%3E", whyNone},
	// xss_check: the browser loads with GET whatever the method
	// (browser.go:493-500), unless the method is no token (oracle.go:96).
	{"xss_check", "post", "/reflect?q=<b>", "GET", "/reflect?q=%3Cb%3E", whyNone},
	{"xss_check", "", "/reflect", "GET", "/reflect", whyNone},
	{"xss_check", "GET ", "/reflect", "", "", whyMethod},
	// Routes Go's ResolveReference (browser.go:509-529) or Chrome may
	// rewrite: not worked out.
	{"xss_check", "GET", "/a/./b", "", "", whyBrowser},
	{"xss_check", "GET", "/a/../b", "", "", whyBrowser},
	{"xss_check", "GET", "/a/%2e%2e/b", "", "", whyBrowser},
	{"xss_check", "GET", "/%41", "", "", whyBrowser},
	{"xss_check", "GET", "/a b", "", "", whyBrowser}, // sent as /a%20b
	{"xss_check", "GET", "/a'b", "", "", whyBrowser},
	{"xss_check", "GET", "/a?q='", "", "", whyBrowser},
	{"xss_check", "GET", "/a?", "", "", whyBrowser},
	{"xss_check", "GET", "reflect", "", "", whyBrowser},
	{"xss_check", "GET", "//zt-target:8080/x", "", "", whyBrowser},
	{"xss_check", "GET", "http://zt-target:8080/x", "", "", whyBrowser},
	{"xss_check", "GET", "", "", "", whyBrowser},
	// Absolute and "//" routes, userinfo included: resolveVictimURL and
	// checkRequest compare only scheme, host and port (browser.go:525,
	// oracle.go:116-125), and Chrome loads them (it sent GET /x for the
	// first); none is said to be refused, even one off the target.
	{"xss_check", "GET", "http://u@zt-target:8080/x", "", "", whyBrowser},
	{"xss_check", "GET", "//u@zt-target:8080/x?q=1", "", "", whyBrowser},
	{"xss_check", "GET", "http://zt-target:8080@zt-target:8080/y", "", "", whyBrowser},
	{"xss_check", "GET", "HTTP://u:p@ZT-TARGET:8080/z?q=1", "", "", whyBrowser},
	{"xss_check", "GET", "http://evil.example/x", "", "", whyBrowser},
	// Other tools, and names that only read like these.
	{"run_tool", "GET", "/x", "", "", whyTool},
	{"http_request ", "GET", "/x", "", "", whyTool},
	{"HTTP_REQUEST", "GET", "/x", "", "", whyTool},
	{"http_request\x1b[0m", "GET", "/x", "", "", whyTool},
}

func TestSentRequestVectors(t *testing.T) {
	for _, v := range sentVectors {
		r := sentRequest(v.tool, v.method, v.route)
		if r.why != v.why || r.prefix || (v.why == whyNone && (r.method != v.wantMethod || r.target != v.want)) {
			t.Errorf("sentRequest(%q, %q, %q) = %q %q (why %d, prefix %v); want %q %q (why %d)",
				v.tool, v.method, v.route, r.method, r.target, r.why, r.prefix, v.wantMethod, v.want, v.why)
		}
	}
}

// TestSentRequestEventCut: core.Emitter.Emit cuts a route to
// core.MaxEventDetail bytes on a character boundary (core/events.go:162,
// truncateUTF8 :253), so a route of MaxEventDetail-3 to MaxEventDetail
// bytes may have been longer: it is not worked out, and an http_request's
// target is kept up to the bytes the kept route decides.
func TestSentRequestEventCut(t *testing.T) {
	n := core.MaxEventDetail
	a := func(k int) string { return strings.Repeat("a", k) }
	for _, tc := range []struct {
		tool, route, prefix string
		why                 unmatched
	}{
		{"http_request", "/" + a(n-5), "", whyNone}, // n-4 bytes: whole
		{"http_request", "/" + a(n-4), "/" + a(n-4), whyEventCut},
		{"http_request", "/" + a(n-1), "/" + a(n-1), whyEventCut},
		{"http_request", "/" + a(n), "", whyNone}, // longer than Emit leaves a route: whole
		{"http_request", "/" + a(n-4) + "%4", "/" + a(n-4), whyEventCut},
		{"http_request", "/" + a(n-5) + "%4", "/" + a(n-5), whyEventCut},
		{"http_request", "/" + a(n-5) + "%41", "/" + a(n-5) + "%41", whyEventCut},
		{"http_request", "/" + a(n-5) + " ", "/" + a(n-5) + "%20", whyEventCut},
		{"http_request", "x" + a(n-2), "/x" + a(n-2), whyEventCut},
		{"http_request", "http://zt-target:8080/" + a(n-22), "/" + a(n-22), whyEventCut},
		{"http_request", "http://zt-target:8080" + a(n-21), "", whyOffTarget}, // an authority past the base
		{"xss_check", "/" + a(n-2), "", whyEventCut},
	} {
		r := sentRequest(tc.tool, "GET", tc.route)
		if r.why != tc.why || r.prefix != (tc.prefix != "") || r.target != tc.prefix && tc.why != whyNone {
			t.Errorf("%s, %d bytes: why %d, prefix %v, target %d bytes; want why %d, prefix %d bytes",
				tc.tool, len(tc.route), r.why, r.prefix, len(r.target), tc.why, len(tc.prefix))
		}
	}
}

func TestLoggedTarget(t *testing.T) {
	for _, tc := range []struct {
		url, want string
		ok        bool
	}{
		{"http://zt-target:8080/x", "/x", true},
		{"http://ZT-TARGET:8080/x?y", "/x?y", true}, // a Host header the client set
		{"http:///x", "/x", true},                   // no Host
		{"https://zt-target:8080/x", "/x", true},    // absolute-form, kept as it came
		{"http://zt-target:8080//x", "//x", true},
		{"http://zt-target:8080", "", false},
		{"http://zt-target:8080*", "", false}, // OPTIONS *
		{"http://h?x=/y", "", false},
		{"http://h#x/y", "", false},
		{"zt-target:8080/x", "", false},
		{"", "", false},
	} {
		if got, ok := loggedTarget(tc.url); got != tc.want || ok != tc.ok {
			t.Errorf("loggedTarget(%q) = %q, %v; want %q, %v", tc.url, got, ok, tc.want, tc.ok)
		}
	}
}

// hostileMethodsForMatch and hostileRoutesForMatch make the table
// TestHostileCallsPairOrSayWhy crosses: the checker's whitespace and method
// cases, lookalikes, routes with no leading slash and routes the engine
// refuses.
var (
	hostileMethodsForMatch = []string{"GET", "get", "", "GET ", " GET", "GET\n", "\tGET", "G ET", "POST", "\x1b[1mGET", "GET\u200b", "M-SEARCH", "CONNECT"}
	hostileRoutesForMatch  = []string{"/x", "/x\n", "/x ", " /x", "/x\r\n", "/x\t", "admin", "%20", "%0a", "%09%20",
		"http://evil.example/x", "#", "%23", "/a\u200b", "/a\ufe0f", "/\x1b[31mx", "/x?q=1", "/x?q=1&", "http://zt-target:8080/x",
		"//zt-target:8080/x", "/a/../b", "/%41", "/\u00fc", "?x", "/\u2800", "/x\u0301", "\r\n", "\x1b[1m", "   "}
)

// TestHostileCallsPairOrSayWhy: for every hostile call, sentRequest says
// what the engine sends; with that entry logged in the call's window
// among lookalikes (the method upper-cased, the route trimmed, decoded,
// re-cased, slash-prefixed, with or without a trailing "&"), the call is
// paired with exactly that entry, or is not paired and says a reason that
// is true. With only the lookalikes logged, a call that says proxy.jsonl
// has no entry with its method and route at all is right: none has.
func TestHostileCallsPairOrSayWhy(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	const head = "events.jsonl · the agent's tool call"
	n := 0
	outcomes := map[string]int{}
	for _, tool := range []string{"http_request", "xss_check"} {
		for _, m := range hostileMethodsForMatch {
			for _, route := range hostileRoutesForMatch {
				n++
				r := sentRequest(tool, m, route)
				var key string
				if r.why == whyNone {
					key = sentKey(r.method, r.target)
				}
				// The lookalikes, none with the call's key.
				var decoys []pxEntry
				add := func(method, target string) {
					if target == "" || target[0] != '/' || sentKey(method, target) == key {
						return
					}
					for _, d := range decoys {
						if d.method == method && d.url == target {
							return
						}
					}
					decoys = append(decoys, pxEntry{"px-d" + strconv.Itoa(len(decoys)), 400 * time.Millisecond, method, target})
				}
				tr := strings.TrimSpace(route)
				for _, dm := range []string{"GET", strings.ToUpper(strings.TrimSpace(m)), strings.TrimSpace(m), r.method, strings.ToUpper(r.method)} {
					add(dm, "/"+strings.TrimLeft(tr, "/"))
					add(dm, tr)
					add(dm, r.target)
					add(dm, strings.ToLower(r.target))
					add(dm, strings.TrimSuffix(r.target, "&"))
					add(dm, r.target+"&")
					if p := sentRequest("http_request", "GET", tr); p.why == whyNone {
						add(dm, p.target)
					}
				}
				evs := callEvents(t0, time.Minute, callSpan{tool, m, route, 0, time.Second})
				for _, withEntry := range []bool{true, false} {
					es := decoys
					if withEntry && key != "" {
						es = append(append([]pxEntry{}, decoys...), pxEntry{"px-exact", 500 * time.Millisecond, r.method, r.target})
					}
					dir := proxyDir(t, t0, es...)
					a := loadArtifacts(dir, evs)
					s := newRunState()
					for _, e := range evs {
						s.apply(e)
					}
					k := s.agents[0].Calls[0]
					src := callExchange(k, a).Source
					name := strconv.Quote(tool) + " " + strconv.Quote(m) + " " + strconv.Quote(route)
					switch {
					case !k.routed():
						outcomes["no route shown"]++
						if src != head {
							t.Errorf("%s: no route shown, yet the pane says %q", name, src)
						}
					case r.why != whyNone:
						outcomes["reason"]++
						why, _ := r.why.text()
						if src != head+"; "+why {
							t.Errorf("%s: source %q, want the reason %q", name, src, why)
						}
					case withEntry:
						outcomes["paired"]++
						want := "proxy.jsonl px-exact · logged while the call ran"
						if tool == "xss_check" {
							want = "proxy.jsonl px-exact · the request this check's victim browser would send, logged while the call ran"
						}
						if !strings.HasPrefix(src, want) {
							t.Errorf("%s: source %q, want it paired with px-exact", name, src)
						}
					default:
						outcomes["no entry"]++
						want := head + "; proxy.jsonl has no entry with its method and route at all"
						if viewHides(m) || viewHides(route) {
							want += hiddenNote(k)
						}
						if src != want {
							t.Errorf("%s: source %q, want %q", name, src, want)
						}
						for _, d := range es {
							if sentKey(d.method, d.url) == key {
								t.Errorf("%s: says no entry has its method and route, but %s has", name, d.id)
							}
						}
					}
				}
			}
		}
	}
	if n < 126 || len(outcomes) != 4 {
		t.Fatalf("%d cases, outcomes %v", n, outcomes)
	}
	t.Logf("%d cases, outcomes %v", n, outcomes)
}

// cutGuardEvents is two calls of agent x on routes a and b, from aStart to
// aEnd and from bStart to bEnd after t0.
func cutGuardEvents(t0 time.Time, a, b string, aStart, aEnd, bStart, bEnd time.Duration) []events.Event {
	return callEvents(t0, time.Minute, callSpan{"", "GET", a, aStart, aEnd}, callSpan{"", "GET", b, bStart, bEnd})
}

// TestCutCallsKeepTheGuards: a call past the matching limit is keyed on
// the request worked out from its full route, so it still takes part in
// the overlap and order of the calls on that request, though it is never
// matched itself. Two routes that read alike but are sent differently
// (Q and Q& below, "/"+"%61"x3000 and "/"+"a"x3000) are two keys; two that
// are sent alike ("<" and "%3C") are one, cut or not.
func TestCutCallsKeepTheGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	const limit = "longer than the matching limit"
	q := "/q?a=" + strings.Repeat("b", 100)
	qAmp := q + "&" + strings.Repeat("c", 8200) // cut
	for _, tc := range []struct {
		name   string
		a, b   string // a's route is the cut one
		es     []pxEntry
		aS, aE time.Duration
		bS, bE time.Duration
		want   string // b's source starts with or holds this
	}{
		{"Q and Q& at once, both logged", qAmp, q,
			[]pxEntry{{"px-1", 300 * ms, "GET", qAmp}, {"px-2", 400 * ms, "GET", q}}, 0, time.Second, 100 * ms, 900 * ms, "proxy.jsonl px-2 ·"},
		{"Q and Q&, the proxy's clock ahead", qAmp, q,
			[]pxEntry{{"px-1", 1050 * ms, "GET", qAmp}, {"px-2", 2050 * ms, "GET", q}}, 0, 100 * ms, time.Second, 1100 * ms, "the one proxy.jsonl entry with its method and route was not logged while it ran"},
		{"Q& logged alone in Q's window", qAmp, q,
			[]pxEntry{{"px-1", 500 * ms, "GET", qAmp}}, 0, time.Second, 100 * ms, 900 * ms, "proxy.jsonl has no entry with its method and route at all"},
		{"%61 cut and a uncut at once", "/" + strings.Repeat("%61", 3000), "/" + strings.Repeat("a", 3000),
			[]pxEntry{{"px-1", 300 * ms, "GET", "/" + strings.Repeat("%61", 3000)}, {"px-2", 400 * ms, "GET", "/" + strings.Repeat("a", 3000)}},
			0, time.Second, 100 * ms, 900 * ms, "proxy.jsonl px-2 ·"},
		{"one request, cut and uncut, at once", "/" + strings.Repeat("%3C", 3000), "/" + strings.Repeat("<", 3000),
			[]pxEntry{{"px-1", 500 * ms, "GET", "/" + strings.Repeat("%3C", 3000)}}, 0, time.Second, 100 * ms, 900 * ms,
			"it ran at the same time as another call with its method and route"},
		{"one request, cut then uncut, the proxy's clock ahead", "/" + strings.Repeat("%3C", 3000), "/" + strings.Repeat("<", 3000),
			[]pxEntry{{"px-1", 1050 * ms, "GET", "/" + strings.Repeat("%3C", 3000)}, {"px-2", 2050 * ms, "GET", "/" + strings.Repeat("%3C", 3000)}},
			0, 100 * ms, time.Second, 1100 * ms, "proxy.jsonl entry px-1 was logged while it ran but is the 1st on this method and route in proxy.jsonl up to the end of the attack stage, and this is the 2nd call on it"},
		{"one request, cut then uncut, in step", "/" + strings.Repeat("%3C", 3000), "/" + strings.Repeat("<", 3000),
			[]pxEntry{{"px-1", 50 * ms, "GET", "/" + strings.Repeat("%3C", 3000)}, {"px-2", 1050 * ms, "GET", "/" + strings.Repeat("%3C", 3000)}},
			0, 100 * ms, time.Second, 1100 * ms, "proxy.jsonl px-2 ·"},
	} {
		evs := cutGuardEvents(t0, tc.a, tc.b, tc.aS, tc.aE, tc.bS, tc.bE)
		src := sources(t, evs, proxyDir(t, t0, tc.es...))
		if !strings.Contains(src[0], limit) {
			t.Errorf("%s: the cut call: %q", tc.name, src[0])
		}
		if !strings.HasPrefix(src[1], tc.want) && !strings.Contains(src[1], tc.want) {
			t.Errorf("%s: the other call: %q, want %q", tc.name, src[1], tc.want)
		}
	}
	// Two cut calls on one request and an uncut one after them: the
	// order counts all three.
	one := "/" + strings.Repeat("%3C", 3000)
	mixed := "/" + strings.Repeat("%3C", 2730) + strings.Repeat("<", 270)
	uncut := "/" + strings.Repeat("<", 3000)
	evs := callEvents(t0, time.Minute, callSpan{"", "GET", one, 0, 100 * ms}, callSpan{"", "GET", mixed, 500 * ms, 600 * ms}, callSpan{"", "GET", uncut, time.Second, 1100 * ms})
	for _, tc := range []struct {
		skew time.Duration
		want string
	}{
		{0, "proxy.jsonl px-3 ·"},
		{500 * ms, "proxy.jsonl entry px-2 was logged while it ran but is the 2nd on this method and route in proxy.jsonl up to the end of the attack stage, and this is the 3rd call on it"},
	} {
		src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 50*ms + tc.skew, "GET", one}, pxEntry{"px-2", 550*ms + tc.skew, "GET", one}, pxEntry{"px-3", 1050*ms + tc.skew, "GET", one}))
		if !strings.Contains(src[0], limit) || !strings.Contains(src[1], limit) || !strings.Contains(src[2], tc.want) {
			t.Errorf("skew %v: %q", tc.skew, src)
		}
	}
}

// TestEventCutCallKeepsTheGuard: a call whose route events.jsonl may have
// cut has no key, but a matchable call that ran at the same time, whose
// request starts with what the cut call's must start with, is not shown
// an entry; one that did not run at the same time, or whose request does
// not start so, is.
func TestEventCutCallKeepsTheGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	cut := "/" + strings.Repeat("a", core.MaxEventDetail-2)
	full := cut + strings.Repeat("b", 10) // past MaxEventDetail: whole
	for _, tc := range []struct {
		name, method, other string
		start, end          time.Duration
		want                string
	}{
		{"same start, at once", "GET", full, 100 * ms, 900 * ms, "a call whose route events.jsonl may have cut short"},
		{"same start, after", "GET", full, 2 * time.Second, 3 * time.Second, "proxy.jsonl px-1 ·"},
		{"another start, at once", "GET", "/b", 100 * ms, 900 * ms, "proxy.jsonl px-1 ·"},
		{"another method, at once", "POST", full, 100 * ms, 900 * ms, "proxy.jsonl px-1 ·"},
	} {
		evs := callEvents(t0, time.Minute, callSpan{"", "GET", cut, 0, time.Second}, callSpan{"", tc.method, tc.other, tc.start, tc.end})
		src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", tc.start + 50*ms, tc.method, tc.other}))
		if !strings.Contains(src[0], "events.jsonl keeps a route only to") || !strings.Contains(src[1], tc.want) {
			t.Errorf("%s: %q", tc.name, src)
		}
	}
}

// TestOrphanCallKeepsTheGuard: a call no execute_tool began may have sent
// its request at any time before its return, so a call on its request
// that began before that return is not shown an entry; one after it is,
// and the orphan counts in its order.
func TestOrphanCallKeepsTheGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := callEvents(t0, time.Minute, callSpan{"", "GET", "/items", -1, time.Second}, callSpan{"", "GET", "/items", 2 * time.Second, 3 * time.Second})
	src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * ms, "GET", "/items"}, pxEntry{"px-2", 2500 * ms, "GET", "/items"}))
	if !strings.Contains(src[0], "no execute_tool event began it") || !strings.HasPrefix(src[1], "proxy.jsonl px-2 ·") {
		t.Errorf("orphan before the call: %q", src)
	}
	evs = callEvents(t0, time.Minute, callSpan{"", "GET", "/items", 0, time.Second}, callSpan{"", "GET", "/items", -1, 1500 * ms})
	src = sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * ms, "GET", "/items"}))
	if !strings.Contains(src[0], "it ran at the same time as another call with its method and route") {
		t.Errorf("orphan returning after the call began: %q", src)
	}
	// Alone, with an entry logged at the very time of its return.
	evs = callEvents(t0, time.Minute, callSpan{"", "GET", "/items", -1, time.Second})
	src = sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", time.Second, "GET", "/items"}))
	if !strings.Contains(src[0], "no execute_tool event began it") {
		t.Errorf("orphan alone: %q", src)
	}
}

// TestCallWithNoStartTime: a call whose execute_tool event has no time
// has no window, so it is not matched, and says so.
func TestCallWithNoStartTime(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute, callSpan{"", "GET", "/items", 0, time.Second})
	for i := range evs {
		if evs[i].Kind == events.EventToolCalled {
			evs[i].Time = time.Time{}
		}
	}
	src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * time.Millisecond, "GET", "/items"}))
	if !strings.Contains(src[0], "its execute_tool event has no time, so it has no time window") {
		t.Errorf("source %q", src[0])
	}
}

// TestReturnPairsOnTheWholeRoute: two open calls whose routes differ only
// past the length the view keeps are told apart by their returns, which
// are paired on the whole route.
func TestReturnPairsOnTheWholeRoute(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	long := "/" + strings.Repeat("a", 9000)
	s := newRunState()
	for _, e := range []events.Event{
		{Seq: 1, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: long + "x"},
		{Seq: 2, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: long + "y"},
		{Seq: 3, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: long + "x", HTTPStatus: 201},
	} {
		s.apply(e)
	}
	if ks := s.agents[0].Calls; !ks[0].Done || ks[0].Status != 201 || ks[1].Done {
		t.Errorf("the return ended the wrong call: first %v %d, second %v", ks[0].Done, ks[0].Status, ks[1].Done)
	}
}

// TestDisagreeingReturnIsNotMatched: a return that ends a call but names
// another route (no open call has its own) leaves the call unmatched,
// even with its own request logged while it ran.
func TestDisagreeingReturnIsNotMatched(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	evs := callEvents(t0, time.Minute, callSpan{"", "GET", "/items", 0, -1}, callSpan{"", "GET", "/other", -1, time.Second})
	src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-1", 500 * time.Millisecond, "GET", "/items"}))
	why, _ := whyMismatch.text()
	if len(src) != 1 || !strings.HasSuffix(src[0], why) {
		t.Errorf("sources %q", src)
	}
}

// TestNoStatusCallIsNotMatched: an http_request whose tool got no HTTP
// status may have sent nothing (net/http refused a header, say), so a
// request another client sent on the same route while it ran (curl from
// run_tool) is not taken for its own; the pane says why. With a status
// the same entry is matched.
func TestNoStatusCallIsNotMatched(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	for _, status := range []int{0, 200} {
		evs := callEvents(t0, time.Minute, callSpan{"", "GET", "/items", 0, time.Second}, callSpan{"run_tool", "", "", 100 * time.Millisecond, 900 * time.Millisecond})
		for i := range evs {
			if evs[i].Tool == "http_request" && evs[i].Kind == events.EventToolReturned {
				evs[i].HTTPStatus = status
			}
		}
		src := sources(t, evs, proxyDir(t, t0, pxEntry{"px-curl", 500 * time.Millisecond, "GET", "/items"}))
		want := "events.jsonl · the agent's tool call; the tool got no HTTP status, so its request may never have been sent and no proxy.jsonl entry is matched to it"
		if status > 0 {
			want = "proxy.jsonl px-curl ·"
		}
		if !strings.HasPrefix(src[0], want) {
			t.Errorf("status %d: source %q, want %q", status, src[0], want)
		}
	}
}

// TestClockBehindTheStageStart: three GET /items calls at 0-1s, 2-3s and
// 4-5s, the attack stage from t0-1s, the proxy's clock 1.6s behind. The
// first call's entry is stamped before the stage began; counted from the
// start of proxy.jsonl, the order still sees it, so no call is shown the
// one before it.
func TestClockBehindTheStageStart(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := callEvents(t0, time.Minute,
		callSpan{"", "GET", "/items", 0, time.Second},
		callSpan{"", "GET", "/items", 2 * time.Second, 3 * time.Second},
		callSpan{"", "GET", "/items", 4 * time.Second, 5 * time.Second})
	skew := -1600 * ms
	src := sources(t, evs, proxyDir(t, t0,
		pxEntry{"px-1", 500*ms + skew, "GET", "/items"},
		pxEntry{"px-2", 2500*ms + skew, "GET", "/items"},
		pxEntry{"px-3", 4500*ms + skew, "GET", "/items"}))
	for i, want := range []string{
		"proxy.jsonl entry px-2 was logged while it ran but is the 2nd on this method and route in proxy.jsonl up to the end of the attack stage, and this is the 1st call on it",
		"proxy.jsonl entry px-3 was logged while it ran but is the 3rd on this method and route in proxy.jsonl up to the end of the attack stage, and this is the 2nd call on it",
		"none of the 3 proxy.jsonl entries with its method and route was logged while it ran",
	} {
		if !strings.Contains(src[i], want) {
			t.Errorf("call %d: %q, want %q", i+1, src[i], want)
		}
	}
}

// TestDisagreeingReturnCountsUnderBoth: a call whose return names another
// request than its call may have sent either, so it overlaps a matchable
// call on the return's request (another agent's, here), which is then
// not shown the entry logged while both ran.
func TestDisagreeingReturnCountsUnderBoth(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	ms := time.Millisecond
	evs := []events.Event{
		{Seq: 1, Time: t0.Add(-time.Second), Kind: events.EventStageStarted, Stage: "attack"},
		{Seq: 2, Time: t0, Kind: events.EventToolCalled, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/a"},
		{Seq: 3, Time: t0.Add(500 * ms), Kind: events.EventToolCalled, Stage: "attack", Agent: "y", Tool: "http_request", Method: "GET", Route: "/b"},
		{Seq: 4, Time: t0.Add(900 * ms), Kind: events.EventToolReturned, Stage: "attack", Agent: "y", Tool: "http_request", Method: "GET", Route: "/b", HTTPStatus: 200},
		{Seq: 5, Time: t0.Add(time.Second), Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/b", HTTPStatus: 200},
	}
	a := loadArtifacts(proxyDir(t, t0, pxEntry{"px-1", 700 * ms, "GET", "/b"}), evs)
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	if x := callExchange(agentNamed(t, s, "y").Calls[0], a); !strings.Contains(x.Source, "it ran at the same time as another call with its method and route") {
		t.Errorf("the call on the return's request: %q", x.Source)
	}
	// An event-cut return's request blocks as a cut call's does.
	cut := "/" + strings.Repeat("a", core.MaxEventDetail-2)
	evs[4].Route = cut
	evs[2].Route, evs[3].Route = cut+strings.Repeat("b", 10), cut+strings.Repeat("b", 10)
	a = loadArtifacts(proxyDir(t, t0, pxEntry{"px-1", 700 * ms, "GET", cut + strings.Repeat("b", 10)}), evs)
	s = newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	if x := callExchange(agentNamed(t, s, "y").Calls[0], a); !strings.Contains(x.Source, "a call whose route events.jsonl may have cut short") {
		t.Errorf("the call under an event-cut return's request: %q", x.Source)
	}
}
