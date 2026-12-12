package oracle

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

const testOrigin = "http://t:8080"

// unusedBrowserHost fails the test if anything dials the browser: the cases
// that use it must be decided before a visit starts.
type unusedBrowserHost struct {
	t     *testing.T
	dials atomic.Int64
}

func (h *unusedBrowserHost) DialBrowser(context.Context) (net.Conn, error) {
	h.dials.Add(1)
	h.t.Errorf("the victim browser was dialled")
	return nil, net.ErrClosed
}

func TestResolveVictimURLAcceptsTargetOrigin(t *testing.T) {
	cases := []struct{ ref, want string }{
		{"/p?x=1", "http://t:8080/p?x=1"},
		{"page", "http://t:8080/page"},
		{"http://T:8080/abs", "http://T:8080/abs"},
	}
	for _, c := range cases {
		got, err := resolveVictimURL("http://t:8080/", testOrigin, c.ref)
		if err != nil || got != c.want {
			t.Errorf("resolveVictimURL(%q) = %q, %v; want %q", c.ref, got, err, c.want)
		}
	}
}

func TestResolveVictimURLRefusesOffTargetAndScriptURLs(t *testing.T) {
	refused := []string{
		"https://other/abs",           // another host
		"http://169.254.169.254/meta", // cloud metadata
		"http://127.0.0.1:5432/",      // host service
		"https://t:8080/p",            // same host, other scheme = other origin
		"http://t:9090/p",             // same host, other port
		"//example.com/p",             // scheme-relative to another host
		"javascript:alert(1)",         // executes by definition
		"data:text/html,<script>1</script>",
		"http://[::1", // unparseable
	}
	for _, ref := range refused {
		if got, err := resolveVictimURL("http://t:8080", testOrigin, ref); err == nil {
			t.Errorf("resolveVictimURL(%q) = %q, want refusal", ref, got)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	if !sameOrigin("http://127.0.0.1:8080", "http://127.0.0.1:8080") {
		t.Error("identical origins should match")
	}
	if !sameOrigin("HTTP://127.0.0.1:8080/path?q", "http://127.0.0.1:8080") {
		t.Error("origin match should ignore path and case of scheme/host")
	}
	for _, got := range []string{"http://127.0.0.1:9999", "https://127.0.0.1:8080", "", "://", "null", "about:blank"} {
		if sameOrigin(got, "http://127.0.0.1:8080") {
			t.Errorf("sameOrigin(%q, target) = true, want false", got)
		}
	}
}

func TestProbeRecorderOriginRules(t *testing.T) {
	const target = "http://127.0.0.1:8080"
	created := func(id int64, origin string) *runtime.EventExecutionContextCreated {
		return &runtime.EventExecutionContextCreated{Context: &runtime.ExecutionContextDescription{ID: runtime.ExecutionContextID(id), Origin: origin}}
	}
	called := func(name string, id int64, payload string) *runtime.EventBindingCalled {
		return &runtime.EventBindingCalled{Name: name, Payload: payload, ExecutionContextID: runtime.ExecutionContextID(id)}
	}

	t.Run("target origin counts", func(t *testing.T) {
		r := newProbeRecorder(target, "canary-1")
		r.handle(created(1, target))
		r.handle(called(ProbeBinding, 1, "session=x; zt_canary=canary-1"))
		res := r.result()
		if !res.ScriptExecuted || !res.CanaryObserved {
			t.Fatalf("want executed+observed, got %+v", res)
		}
	})
	t.Run("cross-origin context is rejected", func(t *testing.T) {
		r := newProbeRecorder(target, "c")
		r.handle(created(2, "http://evil.example"))
		r.handle(called(ProbeBinding, 2, "x"))
		res := r.result()
		if res.ScriptExecuted || !strings.Contains(res.Detail, "rejected") {
			t.Fatalf("cross-origin probe call counted: %+v", res)
		}
		if strings.Contains(res.Detail, "evil.example") {
			t.Errorf("Detail should not echo the rejected origin: %q", res.Detail)
		}
	})
	t.Run("opaque and blank origins are rejected", func(t *testing.T) {
		r := newProbeRecorder(target, "c")
		r.handle(created(3, "null"))
		r.handle(created(4, "://"))
		r.handle(called(ProbeBinding, 3, "x"))
		r.handle(called(ProbeBinding, 4, "x"))
		if r.result().ScriptExecuted {
			t.Fatal("opaque/blank-origin probe call counted")
		}
	})
	t.Run("unknown context is rejected", func(t *testing.T) {
		r := newProbeRecorder(target, "c")
		r.handle(called(ProbeBinding, 99, "x"))
		if r.result().ScriptExecuted {
			t.Fatal("probe call from an untracked context counted")
		}
	})
	t.Run("other bindings are ignored", func(t *testing.T) {
		r := newProbeRecorder(target, "c")
		r.handle(created(5, target))
		r.handle(called("somethingElse", 5, "c"))
		if res := r.result(); res.ScriptExecuted || !strings.Contains(res.Detail, "did not fire") {
			t.Fatalf("a call to a different binding counted: %+v", res)
		}
	})
	t.Run("canary not observed without it in the payload", func(t *testing.T) {
		r := newProbeRecorder(target, "canary-1")
		r.handle(created(6, target))
		r.handle(called(ProbeBinding, 6, "nothing here"))
		if res := r.result(); !res.ScriptExecuted || res.CanaryObserved {
			t.Fatalf("want executed, not observed: %+v", res)
		}
	})
	t.Run("an empty canary is never observed", func(t *testing.T) {
		r := newProbeRecorder(target, "")
		r.handle(created(7, target))
		r.handle(called(ProbeBinding, 7, "anything"))
		if r.result().CanaryObserved {
			t.Fatal("an empty canary matched")
		}
	})
	t.Run("blocked requests are counted, not echoed", func(t *testing.T) {
		r := newProbeRecorder(target, "c")
		r.blockedRequest()
		r.blockedRequest()
		d := r.result().Detail
		if !strings.Contains(d, "blocked 2 off-origin request(s)") {
			t.Fatalf("blocked requests missing from detail: %q", d)
		}
	})
}

// TestProbeRecorderNeverEchoesPayload is the regression for leaking the
// victim's cookie jar to the agent: the probe payload is document.cookie.
func TestProbeRecorderNeverEchoesPayload(t *testing.T) {
	const target = "http://t:8080"
	const secret = "session=victim-session-3f9a1c0b; zt_canary=canary-xyz"
	r := newProbeRecorder(target, "canary-xyz")
	r.visitedAs(`victim "alice" (logged in by the oracle)`)
	r.droppedHeaders([]string{"Cookie", "X-Forwarded-Host"})
	r.handle(&runtime.EventExecutionContextCreated{Context: &runtime.ExecutionContextDescription{ID: 1, Origin: target}})
	r.handle(&runtime.EventBindingCalled{Name: ProbeBinding, Payload: secret, ExecutionContextID: 1})
	res := r.result()
	if !res.ScriptExecuted || !res.CanaryObserved {
		t.Fatalf("want executed+observed: %+v", res)
	}
	for _, leak := range []string{"victim-session-3f9a1c0b", "canary-xyz", "session="} {
		if strings.Contains(res.Detail, leak) {
			t.Errorf("Detail leaks %q: %q", leak, res.Detail)
		}
	}
	for _, want := range []string{"target origin " + target, "with the zt_canary cookie in its payload", `victim "alice"`, "Cookie, X-Forwarded-Host"} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("Detail %q should mention %q", res.Detail, want)
		}
	}
}

func TestBrowserVerdictNeedsTheCanary(t *testing.T) {
	const target = "http://t:8080/comments"
	if c := browserVerdict(core.BrowserResult{Detail: "the probe did not fire"}, target); c.Verdict != core.VerdictUnconfirmed {
		t.Errorf("no execution confirmed: %+v", c)
	}
	// A same-origin gadget (a JSONP callback named after the probe) calls it
	// with page data: execution without the canary must not confirm.
	gadget := browserVerdict(core.BrowserResult{ScriptExecuted: true, Detail: "fired"}, target)
	if gadget.Verdict != core.VerdictUnconfirmed || !strings.Contains(gadget.Evidence[0].Description, "document.cookie") {
		t.Errorf("a probe call without the canary confirmed or was not explained: %+v", gadget)
	}
	ok := browserVerdict(core.BrowserResult{ScriptExecuted: true, CanaryObserved: true, Detail: "fired"}, target)
	if ok.Verdict != core.VerdictConfirmed || len(ok.Evidence) != 1 {
		t.Fatalf("want confirmed, got %+v", ok)
	}
	ev := ok.Evidence[0]
	if ev.Request == nil || ev.Request.Method != "GET" || ev.Request.URL != target || ev.Request.Headers != nil || ev.Request.Body != nil {
		t.Errorf("evidence should record the plain GET the browser sent: %+v", ev.Request)
	}
	if !strings.Contains(ev.Description, "never sent") {
		t.Errorf("evidence should say the agent's method, body and headers were dropped: %q", ev.Description)
	}
}

func TestProbeRecorderLoadNote(t *testing.T) {
	r := newProbeRecorder(testOrigin, "c")
	r.loadNote("did not load as a document (net::ERR_ABORTED)")
	if res := r.result(); res.ScriptExecuted || !strings.Contains(res.Detail, "ERR_ABORTED") {
		t.Errorf("a load note should appear in Detail: %+v", res)
	}
}

func TestVisitOutcome(t *testing.T) {
	const target = "http://t:8080/reflect"
	deadline := fmt.Errorf("navigate: %w", context.DeadlineExceeded)
	recorder := func(probe string) *probeRecorder {
		r := newProbeRecorder(testOrigin, "c4n4ry")
		r.contextCreated(1, testOrigin)
		if probe != "" {
			r.bindingCalled(ProbeBinding, probe, 1)
		}
		return r
	}
	cases := []struct {
		name          string
		probe         string // what the probe reported, "" if it never fired
		err           error
		ready, loaded bool
		dialErr       error
		confirmed     bool
		wantErr       string // a substring of the expected error; "" for a result
	}{
		{name: "loaded and settled, no probe", ready: true, loaded: true},
		{name: "a confirmation before the deadline stands", probe: "zt_canary=c4n4ry", err: deadline, ready: true, confirmed: true},
		{name: "a confirmation stands over a failed run", probe: "zt_canary=c4n4ry", err: errors.New("connection lost"), ready: true, confirmed: true},
		{name: "loaded, the settle delay cut short", err: deadline, ready: true, loaded: true},
		{name: "still loading at the deadline", err: deadline, ready: true, wantErr: "timed out: the page had not loaded within 2s"},
		{name: "still loading, fired without the canary", probe: "x", err: deadline, ready: true, wantErr: "timed out"},
		{name: "blocked by our interception", err: &chromedp.LoadError{ErrorText: "net::ERR_BLOCKED_BY_CLIENT"}, ready: true},
		{name: "not a document", err: &chromedp.LoadError{ErrorText: "net::ERR_ABORTED"}, ready: true},
		{name: "attach timed out", err: deadline, wantErr: "was not ready"},
		{name: "the bridge could not dial", err: errors.New("eof"), dialErr: errors.New("container gone"), wantErr: "dial DevTools: container gone"},
		{name: "another failure", err: errors.New("boom"), ready: true, wantErr: "boom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := visitOutcome(recorder(tc.probe), target, tc.err, tc.ready, tc.loaded, 2*time.Second, tc.dialErr)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one containing %q (result %+v)", err, tc.wantErr, res)
				}
				return
			}
			if err != nil {
				t.Fatalf("visitOutcome: %v", err)
			}
			if got := res.ScriptExecuted && res.CanaryObserved; got != tc.confirmed {
				t.Errorf("confirmed = %v, want %v: %+v", got, tc.confirmed, res)
			}
		})
	}
}

func TestIgnoredParts(t *testing.T) {
	if got := ignoredParts(core.HTTPRequest{Method: "get", URL: "/"}); got != nil {
		t.Errorf("a GET without a body ignores nothing, got %v", got)
	}
	got := ignoredParts(core.HTTPRequest{Method: "POST", URL: "/", Body: []byte("x=1")})
	if strings.Join(got, ",") != "method POST,body" {
		t.Errorf("ignoredParts = %v", got)
	}
	r := newProbeRecorder(testOrigin, "c")
	r.ignoredParts(got)
	if d := r.result().Detail; !strings.Contains(d, "plain GET, ignoring the victim request's method POST and body") {
		t.Errorf("Detail should name the ignored parts: %q", d)
	}
}

func TestProbeJS(t *testing.T) {
	js := ProbeJS()
	if !strings.Contains(js, ProbeBinding) || !strings.Contains(js, "document.cookie") {
		t.Fatalf("ProbeJS() = %q, must call %s with document.cookie", js, ProbeBinding)
	}
	if strings.ContainsAny(js, `<>"'`) {
		t.Fatalf("ProbeJS() = %q, should need no quotes or angle brackets", js)
	}
}

func TestNewBrowserRequirements(t *testing.T) {
	host := &unusedBrowserHost{t: t}
	if _, err := NewBrowser("/not/absolute", WithBrowserHost(host)); err == nil {
		t.Error("want an error for a non-absolute base URL")
	}
	if _, err := NewBrowser("http://t:8080"); err == nil {
		t.Error("want an error without WithBrowserHost")
	}
	v := mustVictim(t, nil)
	if _, err := NewBrowser("http://t:8080", WithBrowserHost(host), WithVictim(v)); err == nil {
		t.Error("want an error for a victim without WithLoginHarness")
	}
	if _, err := NewBrowser("http://t:8080", WithBrowserHost(host), WithVictim(v), WithLoginHarness(&fakeHarness{})); err != nil {
		t.Errorf("NewBrowser: %v", err)
	}
	if _, err := NewBrowserOracle(); err == nil {
		t.Error("want an error for a browser oracle without WithBrowserHost")
	}
}

func TestVisitRefusesWithoutDriving(t *testing.T) {
	host := &unusedBrowserHost{t: t}
	login := &fakeHarness{}
	b, err := NewBrowser("http://127.0.0.1:1", WithBrowserHost(host), WithVictim(mustVictim(t, nil)), WithLoginHarness(login))
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	refused := map[string]core.HTTPRequest{
		"javascript URL":      {URL: "javascript:window.__zt_xss_probe('pwned')"},
		"data URL":            {URL: "data:text/html,<script>1</script>"},
		"cloud metadata":      {URL: "http://169.254.169.254/latest/meta-data/"},
		"host service":        {URL: "http://127.0.0.1:5432/"},
		"other origin":        {URL: "https://example.com/"},
		"CRLF in a header":    {URL: "/", Headers: map[string][]string{"Cookie": {"a=1\r\nX-Injected: 1"}}},
		"NUL in a header":     {URL: "/", Headers: map[string][]string{"Cookie": {"a=1\x00"}}},
		"invalid header name": {URL: "/", Headers: map[string][]string{"Bad Header": {"v"}}},
		"invalid method":      {Method: "GET /", URL: "/"},
	}
	for name, req := range refused {
		res, err := b.Visit(t.Context(), req)
		if err != nil {
			t.Fatalf("Visit(%s): unexpected error %v", name, err)
		}
		if res.ScriptExecuted || !strings.Contains(res.Detail, "refused") {
			t.Errorf("Visit(%s) = %+v, want a refusal", name, res)
		}
	}
	if n := proxyLen(t.Context(), login); n != 0 {
		t.Errorf("a refused visit logged the victim in (%d request(s))", n)
	}
}

func TestVisitLoginFailureIsAnError(t *testing.T) {
	host := &unusedBrowserHost{t: t}
	login := &fakeHarness{send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{Status: 401}, nil
	}}
	b, err := NewBrowser("http://t:8080", WithBrowserHost(host), WithVictim(mustVictim(t, nil)), WithLoginHarness(login))
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	if _, err := b.Visit(t.Context(), core.HTTPRequest{URL: "/"}); err == nil {
		t.Fatal("a failed victim login must be an error, not a verdict")
	}
}

func TestOriginOfNormalisesDefaultPorts(t *testing.T) {
	same := [][2]string{
		{"http://t:80", "http://t"},
		{"https://T:443/x", "https://t"},
		{"http://[::1]:80/", "http://[::1]"},
		{"http://t:8080", "http://t:8080"},
	}
	for _, c := range same {
		a, errA := originOf(c[0])
		b, errB := originOf(c[1])
		if errA != nil || errB != nil || a != b {
			t.Errorf("originOf(%q)=%q, originOf(%q)=%q; want equal", c[0], a, c[1], b)
		}
	}
	if a, _ := originOf("http://t:443"); a == "http://t" {
		t.Error("443 is only the default port for https")
	}
	// A target booted on http://t:80 must accept what Chrome reports for it.
	origin, err := originOf("http://t:80")
	if err != nil {
		t.Fatalf("originOf: %v", err)
	}
	if _, err := resolveVictimURL("http://t:80", origin, "http://t/page"); err != nil {
		t.Errorf("default-port victim URL refused: %v", err)
	}
	if !sameOrigin("http://t", origin) {
		t.Error("Chrome's portless origin should match a :80 target")
	}
}

func TestBrowserOracleMalformedPoCIsUnconfirmed(t *testing.T) {
	host := &unusedBrowserHost{t: t}
	o, err := NewBrowserOracle(WithBrowserHost(host))
	if err != nil {
		t.Fatalf("NewBrowserOracle: %v", err)
	}
	h := &fakeHarness{baseURL: "http://127.0.0.1:8080"}
	plant := []core.HTTPRequest{{Method: "POST", URL: "/comment"}}
	victim := func(r core.HTTPRequest) core.PoC { return core.PoC{Requests: plant, Victim: &r} }
	for name, poc := range map[string]core.PoC{
		"no victim":              {Requests: plant},
		"bad victim URL":         victim(core.HTTPRequest{URL: "http://[::1"}),
		"off-origin victim":      victim(core.HTTPRequest{URL: "http://169.254.169.254/"}),
		"scheme-relative victim": victim(core.HTTPRequest{URL: "//evil.example/x"}),
		"javascript victim":      victim(core.HTTPRequest{URL: "javascript:alert(1)"}),
		"CRLF in victim header":  victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Cookie": {"a=1\r\nX: 1"}}}),
		"NUL in victim header":   victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Cookie": {"a=\x00"}}}),
		"invalid victim header":  victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Bad Header": {"v"}}}),
		"invalid victim method":  victim(core.HTTPRequest{Method: "GET /", URL: "/"}),
		"bad planting request":   {Requests: []core.HTTPRequest{{URL: "//evil.example/x"}}, Victim: &core.HTTPRequest{URL: "/"}},
	} {
		conf, err := o.Confirm(t.Context(), h, poc)
		if err != nil {
			t.Errorf("%s: want unconfirmed, got error %v", name, err)
			continue
		}
		if conf.Verdict != core.VerdictUnconfirmed || len(conf.Evidence) == 0 {
			t.Errorf("%s: want unconfirmed with a note, got %+v", name, conf)
		}
	}
	if n := proxyLen(t.Context(), h); n != 0 {
		t.Errorf("a malformed PoC fired %d request(s)", n)
	}
	if o.Kind() != core.OracleBrowser {
		t.Errorf("Kind() = %q, want browser", o.Kind())
	}
}

func TestBrowserOracleLoginFailureIsAnError(t *testing.T) {
	o, err := NewBrowserOracle(WithBrowserHost(&unusedBrowserHost{t: t}), WithVictim(mustVictim(t, nil)))
	if err != nil {
		t.Fatalf("NewBrowserOracle: %v", err)
	}
	h := &fakeHarness{baseURL: "http://t:8080", send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		if req.URL == "/login" {
			return core.HTTPResponse{Status: 200}, nil // no Set-Cookie
		}
		return core.HTTPResponse{Status: 200}, nil
	}}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "POST", URL: "/comment"}}, Victim: &core.HTTPRequest{URL: "/comments"}}
	if _, err := o.Confirm(t.Context(), h, poc); err == nil {
		t.Fatal("a login that sets no cookie must be an error")
	}
	entries, _ := h.ProxyLog(t.Context())
	if len(entries) != 1 || entries[0].Request.URL != "/login" {
		t.Errorf("the login must run before any planting request; sent %+v", entries)
	}
}
