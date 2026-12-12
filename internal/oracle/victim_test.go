package oracle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// formLogin is a typical victim login template.
var formLogin = core.HTTPRequest{
	Method:  "POST",
	URL:     "/login",
	Headers: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}},
	Body:    []byte("username={{username}}&password={{password}}"),
}

// mustVictim builds the victim "alice" with formLogin and the given seed.
func mustVictim(t *testing.T, seed *VictimSeed) *Victim {
	t.Helper()
	v, err := NewVictim("alice", seed, formLogin)
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	return v
}

// loginTarget is a fake harness whose /login accepts v's credentials and sets
// the given Set-Cookie lines.
func loginTarget(v *Victim, setCookies ...string) *fakeHarness {
	return &fakeHarness{baseURL: "http://zt-target:5000", send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		if req.URL == "/login" && string(req.Body) == "username="+v.username+"&password="+v.password {
			return core.HTTPResponse{Status: 302, Headers: map[string][]string{"Set-Cookie": setCookies, "Location": {"/"}}}, nil
		}
		return core.HTTPResponse{Status: 401}, nil
	}}
}

func TestNewVictimValidates(t *testing.T) {
	bad := map[string]func() (*Victim, error){
		"empty username":   func() (*Victim, error) { return NewVictim("", nil, formLogin) },
		"spaced username":  func() (*Victim, error) { return NewVictim("a b", nil, formLogin) },
		"quoted username":  func() (*Victim, error) { return NewVictim(`a"b`, nil, formLogin) },
		"CRLF in username": func() (*Victim, error) { return NewVictim("a\r\nb", nil, formLogin) },
		"seed without service": func() (*Victim, error) {
			return NewVictim("alice", &VictimSeed{Argv: []string{"seed"}}, formLogin)
		},
		"seed without command": func() (*Victim, error) {
			return NewVictim("alice", &VictimSeed{Service: "web"}, formLogin)
		},
		"password on the seed command line": func() (*Victim, error) {
			return NewVictim("alice", &VictimSeed{Service: "web", Argv: []string{"seed", "--pw={{password}}"}}, formLogin)
		},
		"login without URL": func() (*Victim, error) { return NewVictim("alice", nil, core.HTTPRequest{Method: "POST"}) },
		"password in the login URL": func() (*Victim, error) {
			return NewVictim("alice", nil, core.HTTPRequest{Method: "POST", URL: "/login?p={{password}}"})
		},
		"login with bad verb": func() (*Victim, error) { return NewVictim("alice", nil, core.HTTPRequest{Method: "PO ST", URL: "/l"}) },
		"login with bad header": func() (*Victim, error) {
			return NewVictim("alice", nil, core.HTTPRequest{URL: "/l", Headers: map[string][]string{"X": {"a\nb"}}})
		},
	}
	for name, build := range bad {
		if _, err := build(); err == nil {
			t.Errorf("%s: NewVictim succeeded, want an error", name)
		}
	}
	for _, name := range []string{"alice", "victim@example.com", "v.ictim_1-2"} {
		if _, err := NewVictim(name, nil, formLogin); err != nil {
			t.Errorf("NewVictim(%q): %v", name, err)
		}
	}
}

func TestVictimPasswordIsRandomPerVictimAndFixed(t *testing.T) {
	a, b := mustVictim(t, nil), mustVictim(t, nil)
	if a.password == b.password {
		t.Fatal("two victims share a password")
	}
	if len(a.password) < 32 {
		t.Errorf("password %q is too short to carry 128 bits", a.password)
	}
	want := "username=alice&password=" + a.password
	for range 2 {
		if got := string(a.loginRequest().Body); got != want {
			t.Errorf("login body = %q, want the fixed password %q every time", got, want)
		}
	}
}

func TestVictimLoginSubstitutesPlaceholders(t *testing.T) {
	tmpl := core.HTTPRequest{
		Method:  "POST",
		URL:     "/login?u={{username}}",
		Headers: map[string][]string{"X-User": {"{{username}}"}, "Authorization": {"Basic {{username}}:{{password}}"}},
		Body:    []byte(`{"user":"{{username}}","pass":"{{password}}"}`),
	}
	v, err := NewVictim("alice", nil, tmpl)
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	got := v.loginRequest()
	if got.URL != "/login?u=alice" {
		t.Errorf("URL = %q", got.URL)
	}
	if got.Headers["X-User"][0] != "alice" || got.Headers["Authorization"][0] != "Basic alice:"+v.password {
		t.Errorf("headers = %v", got.Headers)
	}
	if string(got.Body) != `{"user":"alice","pass":"`+v.password+`"}` {
		t.Errorf("body = %s", got.Body)
	}
	if strings.Contains(tmpl.URL, v.password) || tmpl.Headers["X-User"][0] != "{{username}}" || strings.Contains(string(tmpl.Body), "alice") {
		t.Error("substitution mutated the caller's template")
	}
	if again := v.loginRequest(); again.Headers["X-User"][0] != "alice" || string(again.Body) != string(got.Body) {
		t.Error("a second login request should substitute the same values")
	}
}

func TestVictimPlantPutsPasswordOnStdin(t *testing.T) {
	v := mustVictim(t, &VictimSeed{Service: "web", Argv: []string{"python", "/app/zt_seed.py", "victim", "{{username}}"}})
	h := &fakeHarness{}
	for range 2 { // the seed re-runs after every Reset and must plant the same password
		if err := v.plant(t.Context(), h); err != nil {
			t.Fatalf("plant: %v", err)
		}
	}
	if len(h.serviceCalls) != 2 {
		t.Fatalf("seed ran %d time(s), want 2", len(h.serviceCalls))
	}
	for _, call := range h.serviceCalls {
		if call.service != "web" || string(call.req.Stdin) != v.password {
			t.Errorf("seed call %+v: want service web and the password on stdin", call)
		}
		if strings.Join(call.req.Argv, " ") != "python /app/zt_seed.py victim alice" {
			t.Errorf("seed argv = %v, want {{username}} substituted", call.req.Argv)
		}
		for _, a := range call.req.Argv {
			if strings.Contains(a, v.password) {
				t.Errorf("the password reached the command line: %v", call.req.Argv)
			}
		}
	}

	failing := &fakeHarness{execService: func(_ context.Context, _ string, req core.ExecRequest) (core.ExecResult, error) {
		// The password straddles the snippet cap, so truncating before
		// redacting would leave a prefix of it behind.
		return core.ExecResult{ExitCode: 1, Stderr: []byte(strings.Repeat("x", 177) + "pw=" + string(req.Stdin))}, nil
	}}
	if err := v.plant(t.Context(), failing); err == nil {
		t.Error("a seed that exits non-zero must fail")
	} else if strings.Contains(err.Error(), v.password[:20]) {
		t.Errorf("the seed error leaks (a prefix of) the password: %v", err)
	}

	quiet := &fakeHarness{}
	if err := mustVictim(t, nil).plant(t.Context(), quiet); err != nil || quiet.serviceCallCount() != 0 {
		t.Errorf("a victim without a seed should run nothing: err=%v calls=%d", err, quiet.serviceCallCount())
	}
}

func TestBrowserOracleSeedsVictim(t *testing.T) {
	v := mustVictim(t, &VictimSeed{Service: "web", Argv: []string{"seed"}})
	o, err := NewBrowserOracle(WithBrowserHost(&unusedBrowserHost{t: t}), WithVictim(v))
	if err != nil {
		t.Fatalf("NewBrowserOracle: %v", err)
	}
	h := &fakeHarness{}
	canaries, err := o.Seed(t.Context(), h)
	if err != nil || len(canaries) != 0 {
		t.Fatalf("Seed = %v, %v; want no canaries (the password is never shown to the agent)", canaries, err)
	}
	if h.serviceCallCount() != 1 || string(h.serviceCalls[0].req.Stdin) != v.password {
		t.Fatalf("Seed should plant the victim once with its password, got %+v", h.serviceCalls)
	}
	failing := &fakeHarness{execService: func(context.Context, string, core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{ExitCode: 1}, nil
	}}
	if _, err := o.Seed(t.Context(), failing); err == nil {
		t.Error("a failed victim seed must fail Seed")
	}
	anon, err := NewBrowserOracle(WithBrowserHost(&unusedBrowserHost{t: t}))
	if err != nil {
		t.Fatalf("NewBrowserOracle: %v", err)
	}
	if _, err := anon.Seed(t.Context(), h); err != nil || h.serviceCallCount() != 1 {
		t.Errorf("an oracle without a victim should seed nothing: err=%v", err)
	}
}

func TestSessionCookiesParsesSetCookie(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	headers := map[string][]string{
		"set-cookie": {
			"session=abc123; Path=/; HttpOnly; SameSite=Lax",
			"csrf=tok; Secure; SameSite=Strict",
			"wide=1; SameSite=None; Secure",
			"gone=; Max-Age=-1",
			"old=1; Expires=Thu, 01 Jan 2015 00:00:00 GMT",
			"=novalue",
			"pref=dark; Domain=evil.example; Path=/app",
		},
		"Content-Type": {"text/html"},
	}
	got := sessionCookies("http://zt-target:5000/login", headers, now)
	byName := map[string]*network.CookieParam{}
	for _, c := range got {
		byName[c.Name] = c
	}
	if len(got) != 4 || byName["gone"] != nil || byName["old"] != nil {
		t.Fatalf("got %d cookies %v, want session, csrf, wide, pref", len(got), byName)
	}
	s := byName["session"]
	if s.Value != "abc123" || !s.HTTPOnly || s.Path != "/" || s.SameSite != network.CookieSameSiteLax || s.URL != "http://zt-target:5000/login" {
		t.Errorf("session cookie = %+v", s)
	}
	if c := byName["csrf"]; c.Secure || c.SameSite != network.CookieSameSiteStrict || c.Path != "" {
		t.Errorf("on plain http Secure should be dropped and the default path left to the URL: %+v", c)
	}
	if c := byName["wide"]; c.Secure || c.SameSite != "" {
		t.Errorf("on plain http SameSite=None (which needs Secure) should be dropped: %+v", c)
	}
	if c := byName["pref"]; c.Domain != "" || c.Path != "/app" {
		t.Errorf("Domain must not widen a cookie beyond the target host: %+v", c)
	}

	tls := sessionCookies("https://zt-target/login", map[string][]string{"Set-Cookie": {"wide=1; SameSite=None; Secure"}}, now)
	if len(tls) != 1 || !tls[0].Secure || tls[0].SameSite != network.CookieSameSiteNone {
		t.Errorf("on https Secure and SameSite=None are kept: %+v", tls)
	}
	if none := sessionCookies("http://t/login", map[string][]string{"Location": {"/"}}, now); len(none) != 0 {
		t.Errorf("no Set-Cookie should yield no cookies: %v", none)
	}
}

func TestNewVictimSessionLogsIn(t *testing.T) {
	v := mustVictim(t, nil)
	h := loginTarget(v, "session=s3cr3t; HttpOnly")
	sess, err := newVictimSession(t.Context(), v, h, h.baseURL)
	if err != nil {
		t.Fatalf("newVictimSession: %v", err)
	}
	if len(sess.cookies) != 2 || sess.cookies[0].Name != "session" || !sess.cookies[0].HTTPOnly {
		t.Fatalf("cookies = %+v, want the session cookie then the canary", sess.cookies)
	}
	c := sess.cookies[1]
	if c.Name != CanaryCookie || c.Value != sess.canary || c.HTTPOnly || c.URL != "http://zt-target:5000/" || c.Path != "/" {
		t.Errorf("canary cookie = %+v; want a script-readable cookie on the target origin", c)
	}
	if !strings.Contains(sess.who, "alice") {
		t.Errorf("who = %q", sess.who)
	}
	entries, _ := h.ProxyLog(t.Context())
	if len(entries) != 1 || entries[0].Request.URL != "/login" {
		t.Fatalf("login traffic = %+v, want one request through the harness", entries)
	}
	again, err := newVictimSession(t.Context(), v, h, h.baseURL)
	if err != nil || again.canary == sess.canary {
		t.Errorf("each visit needs a fresh canary: %q then %q (err %v)", sess.canary, again.canary, err)
	}
}

func TestNewVictimSessionAnonymous(t *testing.T) {
	sess, err := newVictimSession(t.Context(), nil, nil, "http://zt-target:5000")
	if err != nil {
		t.Fatalf("newVictimSession: %v", err)
	}
	if len(sess.cookies) != 1 || sess.cookies[0].Name != CanaryCookie || len(sess.canary) != 32 {
		t.Fatalf("an anonymous victim carries only the canary cookie: %+v", sess.cookies)
	}
	if !strings.Contains(sess.who, "anonymous") {
		t.Errorf("who = %q", sess.who)
	}
}

func TestNewVictimSessionLoginFailures(t *testing.T) {
	v := mustVictim(t, nil)
	cases := map[string]*fakeHarness{
		"transport error": {send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
			return core.HTTPResponse{}, errors.New("proxy down")
		}},
		"wrong password": loginTarget(mustVictim(t, nil), "session=x"),
		"server error": {send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
			return core.HTTPResponse{Status: 500, Headers: map[string][]string{"Set-Cookie": {"session=x"}}}, nil
		}},
		"no cookie":        loginTarget(v),
		"only a deletion":  loginTarget(v, "session=; Max-Age=0; Max-Age=-1"),
		"malformed cookie": loginTarget(v, "=x"),
	}
	for name, h := range cases {
		if _, err := newVictimSession(t.Context(), v, h, "http://zt-target:5000"); err == nil {
			t.Errorf("%s: want an error", name)
		} else if strings.Contains(err.Error(), v.password) {
			t.Errorf("%s: the error leaks the password: %v", name, err)
		}
	}

	offOrigin, err := NewVictim("alice", nil, core.HTTPRequest{Method: "POST", URL: "http://evil.example/login"})
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	h := &fakeHarness{}
	_, err = newVictimSession(t.Context(), offOrigin, h, "http://zt-target:5000")
	if err == nil || strings.Contains(err.Error(), offOrigin.password) {
		t.Errorf("an off-origin login must fail without leaking the password: %v", err)
	}
	if n := proxyLen(t.Context(), h); n != 0 {
		t.Errorf("an off-origin login was sent (%d request(s))", n)
	}
	if _, err := newVictimSession(t.Context(), v, nil, "http://zt-target:5000"); err == nil {
		t.Error("a victim without a login harness must fail")
	}
}

// TestVictimLoginErrorsNeverCarryThePassword is the regression for a
// transport error that repeats the request (a *url.Error, or a helper that
// echoes the body): its text reaches the agent through xss_check.
func TestVictimLoginErrorsNeverCarryThePassword(t *testing.T) {
	v := mustVictim(t, nil)
	echoing := &fakeHarness{send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{}, &url.Error{Op: "Post", URL: "http://zt-target:5000" + req.URL,
			Err: fmt.Errorf("connection reset while sending %s", req.Body)}
	}}
	_, err := newVictimSession(t.Context(), v, echoing, "http://zt-target:5000")
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), v.password) || strings.Contains(err.Error(), v.password[:12]) {
		t.Fatalf("the login error leaks the password: %v", err)
	}
	if !strings.Contains(err.Error(), redactedPassword) {
		t.Errorf("the error should show where the password was redacted: %v", err)
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		t.Error("the redacted error must not unwrap to the original, which still holds the password")
	}

	cancelled := &fakeHarness{send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{}, fmt.Errorf("send: %w", context.Canceled)
	}}
	if _, err := newVictimSession(t.Context(), v, cancelled, "http://zt-target:5000"); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled login should still match context.Canceled: %v", err)
	}
}

func TestDroppedHeaderNames(t *testing.T) {
	if got := droppedHeaderNames(nil); got != nil {
		t.Errorf("no headers should yield nothing, got %v", got)
	}
	got := droppedHeaderNames(map[string][]string{
		"cookie":           {"a=1"},
		"X-Forwarded-Host": {"<script>x</script>"},
		"Referer":          {"http://evil/"},
	})
	if strings.Join(got, ",") != "Referer,X-Forwarded-Host,cookie" {
		t.Errorf("dropped = %v, want every header name, Cookie included, sorted", got)
	}
}

// TestSetCookieCanonicalisation guards the header-name match used when a
// sandbox reports headers in a non-canonical case.
func TestSetCookieCanonicalisation(t *testing.T) {
	if http.CanonicalHeaderKey("SET-COOKIE") != "Set-Cookie" {
		t.Fatal("unexpected canonicalisation")
	}
	got := sessionCookies("http://t/login", map[string][]string{"SET-COOKIE": {"a=1"}}, time.Now())
	if len(got) != 1 {
		t.Fatalf("got %d cookies, want 1", len(got))
	}
}
