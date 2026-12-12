package oracle

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/runtime"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

const testOrigin = "http://t:8080"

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
		r := newProbeRecorder(target, []string{"canary-1"})
		r.handle(created(1, target))
		r.handle(called(ProbeBinding, 1, "session=canary-1"))
		res := r.result()
		if !res.ScriptExecuted || !res.CanaryObserved {
			t.Fatalf("want executed+observed, got %+v", res)
		}
	})
	t.Run("cross-origin context is rejected", func(t *testing.T) {
		r := newProbeRecorder(target, nil)
		r.handle(created(2, "http://evil.example"))
		r.handle(called(ProbeBinding, 2, "x"))
		if res := r.result(); res.ScriptExecuted {
			t.Fatalf("cross-origin probe call counted: %+v", res)
		}
	})
	t.Run("opaque and blank origins are rejected", func(t *testing.T) {
		r := newProbeRecorder(target, nil)
		r.handle(created(3, "null"))
		r.handle(created(4, "://"))
		r.handle(called(ProbeBinding, 3, "x"))
		r.handle(called(ProbeBinding, 4, "x"))
		if r.result().ScriptExecuted {
			t.Fatal("opaque/blank-origin probe call counted")
		}
	})
	t.Run("unknown context is rejected", func(t *testing.T) {
		r := newProbeRecorder(target, nil)
		r.handle(called(ProbeBinding, 99, "x"))
		if r.result().ScriptExecuted {
			t.Fatal("probe call from an untracked context counted")
		}
	})
	t.Run("other bindings are ignored", func(t *testing.T) {
		r := newProbeRecorder(target, nil)
		r.handle(created(5, target))
		r.handle(called("somethingElse", 5, "x"))
		if r.result().ScriptExecuted {
			t.Fatal("a call to a different binding counted")
		}
	})
	t.Run("canary not observed without it in the payload", func(t *testing.T) {
		r := newProbeRecorder(target, []string{"canary-1", ""})
		r.handle(created(6, target))
		r.handle(called(ProbeBinding, 6, "nothing here"))
		if res := r.result(); !res.ScriptExecuted || res.CanaryObserved {
			t.Fatalf("want executed, not observed: %+v", res)
		}
	})
	t.Run("blocked requests are reported", func(t *testing.T) {
		r := newProbeRecorder(target, nil)
		r.blockedRequest("http://169.254.169.254/latest")
		if !strings.Contains(r.result().Detail, "169.254.169.254") {
			t.Fatalf("blocked request missing from detail: %q", r.result().Detail)
		}
	})
	t.Run("proxy refusals are labelled as possibly Chrome-internal", func(t *testing.T) {
		r := newProbeRecorder(target, nil)
		r.egressRefused("http://update.example/check")
		d := r.result().Detail
		if !strings.Contains(d, "update.example") || !strings.Contains(d, "possibly Chrome-internal") {
			t.Fatalf("proxy refusal not reported with its label: %q", d)
		}
		if strings.Contains(d, "page request") {
			t.Fatalf("a proxy refusal must not be reported as a page request: %q", d)
		}
	})
}

func TestProbeJS(t *testing.T) {
	js := ProbeJS()
	if !strings.Contains(js, ProbeBinding) {
		t.Fatalf("ProbeJS() = %q, must call %s", js, ProbeBinding)
	}
	if strings.ContainsAny(js, `<>"'`) {
		t.Fatalf("ProbeJS() = %q, should need no quotes or angle brackets", js)
	}
}

func TestNewBrowserRejectsRelativeBase(t *testing.T) {
	if _, err := NewBrowser("/not/absolute"); err == nil {
		t.Fatal("want error for a non-absolute base URL")
	}
}

func TestVisitRefusesWithoutLaunchingBrowser(t *testing.T) {
	b, err := NewBrowser("http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	// Every case returns before a browser is launched, so this is hermetic.
	for _, u := range []string{
		"javascript:window.__zt_xss_probe('pwned')",
		"data:text/html,<script>1</script>",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:5432/",
		"https://example.com/",
	} {
		res, err := b.Visit(t.Context(), core.HTTPRequest{URL: u})
		if err != nil {
			t.Fatalf("Visit(%q): unexpected error %v", u, err)
		}
		if res.ScriptExecuted || !strings.Contains(res.Detail, "refused") {
			t.Errorf("Visit(%q) = %+v, want a refusal", u, res)
		}
	}
	// A header value CDP would reject is refused, not turned into an error.
	for name, req := range map[string]core.HTTPRequest{
		"CRLF in Cookie":      {URL: "/", Headers: map[string][]string{"Cookie": {"a=1\r\nX-Injected: 1"}}},
		"NUL in Cookie":       {URL: "/", Headers: map[string][]string{"Cookie": {"a=1\x00"}}},
		"invalid header name": {URL: "/", Headers: map[string][]string{"Bad Header": {"v"}}},
		"invalid method":      {Method: "GET /", URL: "/"},
	} {
		res, err := b.Visit(t.Context(), req)
		if err != nil {
			t.Fatalf("Visit(%s): unexpected error %v", name, err)
		}
		if res.ScriptExecuted || !strings.Contains(res.Detail, "refused") {
			t.Errorf("Visit(%s) = %+v, want a refusal", name, res)
		}
	}
}

func TestVictimProfileDisablesNonProxiedWebRTC(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir, remove, err := newVictimProfile()
	if err != nil {
		t.Fatalf("newVictimProfile: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "Default", "Preferences"))
	if err != nil {
		t.Fatalf("read Preferences: %v", err)
	}
	var prefs struct {
		WebRTC struct {
			IPHandlingPolicy string `json:"ip_handling_policy"`
		} `json:"webrtc"`
	}
	if err := json.Unmarshal(raw, &prefs); err != nil {
		t.Fatalf("Preferences is not JSON: %v", err)
	}
	if prefs.WebRTC.IPHandlingPolicy != "disable_non_proxied_udp" {
		t.Errorf("webrtc.ip_handling_policy = %q", prefs.WebRTC.IPHandlingPolicy)
	}
	remove()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("profile %s still exists after removal (stat err %v)", dir, err)
	}
}

// TestVisitRemovesProfileWhenChromeFails covers an exit path after the profile
// exists: Chrome cannot start. It is hermetic, since the executable is missing.
func TestVisitRemovesProfileWhenChromeFails(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	b, err := NewBrowser("http://127.0.0.1:1", WithChromePath(filepath.Join(tmp, "no-such-chrome")))
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	if _, err := b.Visit(t.Context(), core.HTTPRequest{URL: "/"}); err == nil {
		t.Fatal("Visit with no Chrome executable should fail")
	}
	if left, _ := filepath.Glob(filepath.Join(tmp, "zt-victim-*")); len(left) != 0 {
		t.Fatalf("victim profile left behind: %v", left)
	}
}

func TestCookieCarriesProbe(t *testing.T) {
	probe := "<script>" + ProbeJS() + "</script>"
	carries := map[string]string{
		"literal":         "pref=" + probe,
		"percent-encoded": "pref=" + url.QueryEscape(probe),
		"base64":          "pref=" + base64.StdEncoding.EncodeToString([]byte(probe)),
		"split name":      "pref=window['__zt_'+'xss_probe'](1)",
		"name only":       "x=__ZT_XSS_PROBE",
		"rest of probe":   "x=String(document.cookie)",
	}
	for name, cookie := range carries {
		if !cookieCarriesProbe(map[string][]string{"cookie": {cookie}}) {
			t.Errorf("%s: %q not recognised as carrying the probe", name, cookie)
		}
	}
	clean := []string{
		"session=3f9a1c0b7e2d4a6f8c1e5b9d0a2f4c6e",
		"session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ2aWN0aW0ifQ.c2lnbmF0dXJl; theme=dark",
	}
	for _, cookie := range clean {
		if cookieCarriesProbe(map[string][]string{"Cookie": {cookie}}) {
			t.Errorf("session cookie %q flagged as carrying the probe", cookie)
		}
	}
	// Only the Cookie header counts: the victim URL legitimately carries a
	// reflected payload.
	if cookieCarriesProbe(map[string][]string{"X-Other": {probe}}) {
		t.Error("a non-Cookie header must not be inspected")
	}
}

func TestVictimHeadersKeepOnlyCookie(t *testing.T) {
	if h, dropped := victimHeaders(nil); h != nil || dropped != nil {
		t.Errorf("no headers should yield nothing, got %v %v", h, dropped)
	}
	h, dropped := victimHeaders(map[string][]string{
		"cookie":           {"a=1", "b=2"},
		"X-Forwarded-Host": {"<script>x</script>"},
		"Referer":          {"http://evil/"},
	})
	if len(h) != 1 || h["Cookie"] != "a=1; b=2" {
		t.Errorf("headers = %v, want only the joined Cookie", h)
	}
	if strings.Join(dropped, ",") != "Referer,X-Forwarded-Host" {
		t.Errorf("dropped = %v, want the non-Cookie headers, sorted", dropped)
	}
	r := newProbeRecorder(testOrigin, nil)
	r.droppedHeaders(dropped)
	if !strings.Contains(r.result().Detail, "X-Forwarded-Host") {
		t.Errorf("dropped headers missing from detail: %q", r.result().Detail)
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
	// A missing executable: any case that wrongly reached the browser would
	// fail with an error instead of passing.
	o := NewBrowserOracle(WithChromePath(filepath.Join(t.TempDir(), "no-such-chrome")))
	h := &fakeHarness{baseURL: "http://127.0.0.1:8080"}
	plant := []core.HTTPRequest{{Method: "POST", URL: "/comment"}}
	victim := func(r core.HTTPRequest) core.PoC { return core.PoC{Requests: plant, Victim: &r} }
	for name, poc := range map[string]core.PoC{
		"no victim":              {Requests: plant},
		"bad victim URL":         victim(core.HTTPRequest{URL: "http://[::1"}),
		"off-origin victim":      victim(core.HTTPRequest{URL: "http://169.254.169.254/"}),
		"scheme-relative victim": victim(core.HTTPRequest{URL: "//evil.example/x"}),
		"javascript victim":      victim(core.HTTPRequest{URL: "javascript:alert(1)"}),
		"CRLF in victim Cookie":  victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Cookie": {"a=1\r\nX: 1"}}}),
		"NUL in victim Cookie":   victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Cookie": {"a=\x00"}}}),
		"invalid victim header":  victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Bad Header": {"v"}}}),
		"invalid victim method":  victim(core.HTTPRequest{Method: "GET /", URL: "/"}),
		"probe in victim Cookie": victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Cookie": {"pref=<script>" + ProbeJS() + "</script>"}}}),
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
		t.Errorf("a malformed PoC fired %d planting request(s)", n)
	}
	conf, _ := o.Confirm(t.Context(), h, victim(core.HTTPRequest{URL: "/", Headers: map[string][]string{"Cookie": {"x=" + ProbeJS()}}}))
	if !strings.Contains(conf.Evidence[0].Description, "self-XSS") {
		t.Errorf("a probe-carrying Cookie should be explained as self-XSS: %+v", conf.Evidence)
	}
	if o.Kind() != core.OracleBrowser {
		t.Errorf("Kind() = %q, want browser", o.Kind())
	}
}
