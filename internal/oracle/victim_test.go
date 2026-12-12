package oracle

import (
	"context"
	"errors"
	"fmt"
	"maps"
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
		"check without URL": func() (*Victim, error) {
			return NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{Method: "GET"}))
		},
		"password in the check": func() (*Victim, error) {
			return NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox", Body: []byte("p={{password}}")}))
		},
		"Cookie on the check": func() (*Victim, error) {
			return NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox", Headers: map[string][]string{"cookie": {"a=1"}}}))
		},
		"check with a bad header": func() (*Victim, error) {
			return NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox", Headers: map[string][]string{"Bad Header": {"v"}}}))
		},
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

func TestNewVictimSessionWithoutCheckIsUnverified(t *testing.T) {
	v := mustVictim(t, nil)
	sess, err := newVictimSession(t.Context(), v, loginTarget(v, "flash=welcome"), "http://zt-target:5000")
	if err != nil {
		t.Fatalf("newVictimSession: %v", err)
	}
	if !strings.Contains(sess.who, "login unverified") {
		t.Errorf("without a check the visit must say the login is unverified: %q", sess.who)
	}
}

// inboxTarget accepts v's login (302 with a session cookie, plus a flash
// cookie) at /login and answers its check routes: /inbox only for a valid
// session, /bounce always with a redirect, /u/<name> for the session's user.
func inboxTarget(v *Victim) *fakeHarness {
	return &fakeHarness{baseURL: "http://zt-target:5000", send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		switch {
		case req.URL == "/login" && string(req.Body) == "username="+v.username+"&password="+v.password:
			return core.HTTPResponse{Status: 302, Headers: map[string][]string{
				"Set-Cookie": {"session=good; Path=/; HttpOnly", "flash=hi", "api=1; Path=/api"},
			}}, nil
		case req.URL == "/login":
			// A failed login that still redirects and sets a flash cookie.
			return core.HTTPResponse{Status: 302, Headers: map[string][]string{"Set-Cookie": {"flash=bad credentials"}}}, nil
		case req.URL == "/inbox" || req.URL == "/u/"+v.username:
			for _, c := range req.Headers["Cookie"] {
				if strings.Contains(c, "session=good") {
					return core.HTTPResponse{Status: 200}, nil
				}
			}
			return core.HTTPResponse{Status: 302, Headers: map[string][]string{"Location": {"/login"}}}, nil
		case req.URL == "/bounce":
			return core.HTTPResponse{Status: 302}, nil
		}
		return core.HTTPResponse{Status: 404}, nil
	}}
}

func TestNewVictimSessionVerifiesWithCheck(t *testing.T) {
	v, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{Method: "GET", URL: "/inbox"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	h := inboxTarget(v)
	sess, err := newVictimSession(t.Context(), v, h, h.baseURL)
	if err != nil {
		t.Fatalf("newVictimSession: %v", err)
	}
	if !strings.Contains(sess.who, "verified by GET /inbox") {
		t.Errorf("who = %q, want the check named", sess.who)
	}
	entries, _ := h.ProxyLog(t.Context())
	if len(entries) != 2 || entries[1].Request.URL != "/inbox" {
		t.Fatalf("traffic = %+v, want the login then the check", entries)
	}
	jar := strings.Join(entries[1].Request.Headers["Cookie"], ";")
	if !strings.Contains(jar, "session=good") || !strings.Contains(jar, "flash=hi") {
		t.Errorf("the check should carry the login's cookies: %q", jar)
	}
	if strings.Contains(jar, "api=1") || strings.Contains(jar, CanaryCookie) {
		t.Errorf("the check should carry only the cookies a browser would send there: %q", jar)
	}

	byName, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/u/{{username}}"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	if _, err := newVictimSession(t.Context(), byName, inboxTarget(byName), "http://zt-target:5000"); err != nil {
		t.Errorf("{{username}} should be substituted in the check: %v", err)
	}
}

// TestNewVictimSessionKeepsRotatedSession covers an app that rotates the
// session on the first request after login and retires the old value: the
// check is re-sent with the rotated session, and that session is what the
// browser gets.
func TestNewVictimSessionKeepsRotatedSession(t *testing.T) {
	v, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	h := &fakeHarness{baseURL: "http://zt-target:5000", send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		switch req.URL {
		case "/login":
			return core.HTTPResponse{Status: 302, Headers: map[string][]string{
				"Set-Cookie": {"session=first; Path=/; HttpOnly", "flash=hi", "api=1; Path=/api"},
			}}, nil
		case "/inbox":
			switch jar := strings.Join(req.Headers["Cookie"], ";"); {
			case strings.Contains(jar, "session=first"):
				return core.HTTPResponse{Status: 200, Headers: map[string][]string{
					"set-cookie": {"session=rotated; Path=/; HttpOnly"},
				}}, nil
			case strings.Contains(jar, "session=rotated"):
				return core.HTTPResponse{Status: 200}, nil
			}
			return core.HTTPResponse{Status: 302}, nil
		}
		return core.HTTPResponse{Status: 404}, nil
	}}
	sess, err := newVictimSession(t.Context(), v, h, h.baseURL)
	if err != nil {
		t.Fatalf("newVictimSession: %v", err)
	}
	got := map[string]string{}
	for _, c := range sess.cookies {
		got[c.Name] = c.Value
	}
	if got["session"] != "rotated" || got["flash"] != "hi" || got["api"] != "1" || got[CanaryCookie] != sess.canary {
		t.Errorf("cookies = %v, want the rotated session, the login's other cookies and the canary", got)
	}
	n := 0
	for _, c := range sess.cookies {
		if c.Name == "session" {
			n++
			if !c.HTTPOnly || c.Path != "/" {
				t.Errorf("rotated session cookie = %+v, want HttpOnly on /", c)
			}
		}
	}
	if n != 1 {
		t.Errorf("want exactly one session cookie, got %d", n)
	}
	entries, _ := h.ProxyLog(t.Context())
	if len(entries) != 3 || !strings.Contains(strings.Join(entries[2].Request.Headers["Cookie"], ";"), "session=rotated") {
		t.Errorf("traffic = %+v, want the login, the check, and the check re-sent with the rotated session", entries)
	}
}

// TestNewVictimSessionChecksTheJarItInstalls covers check responses that
// change the cookies the check was sent. The app accepts a request whose
// session value is in its valid set; the login sets session=good, a messages
// cookie (as Django's cookie-backed messages do) and an /api cookie the check
// is not sent.
func TestNewVictimSessionChecksTheJarItInstalls(t *testing.T) {
	v, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	all := map[string]string{"session": "good", "messages": "hi", "api": "1"}
	without := func(name string) map[string]string {
		m := maps.Clone(all)
		delete(m, name)
		return m
	}
	with := func(name, value string) map[string]string {
		m := maps.Clone(all)
		m[name] = value
		return m
	}
	const pastExpires = "Expires=Thu, 01 Jan 1970 00:00:00 GMT"
	cases := []struct {
		name          string
		first, second []string          // Set-Cookie of the first and second check responses
		valid         []string          // session values the app accepts besides "good"
		checks        int               // check requests sent
		want          map[string]string // cookies installed, besides the canary; nil when an error is expected
		err           string            // a substring of the expected error
		note          string            // a substring of the visit's description of the victim
	}{
		{name: "nothing changed", checks: 1, want: all},
		{
			name:   "Django deletes its messages cookie once shown",
			first:  []string{`messages=""; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=/; SameSite=Lax`},
			checks: 2, want: without("messages"),
		},
		{
			name:   "a Secure deletion on plain http",
			first:  []string{"messages=; Max-Age=0; Path=/; Secure"},
			checks: 2, want: without("messages"),
		},
		{
			name:   "Max-Age wins over a past Expires",
			first:  []string{"session=good; Path=/; Max-Age=3600; " + pastExpires},
			checks: 1, want: all,
		},
		{
			name:   "a rotated session",
			first:  []string{"session=rotated; Path=/"},
			valid:  []string{"rotated"},
			checks: 2, want: with("session", "rotated"),
		},
		{
			name:   "a deletion of a cookie the check was not sent",
			first:  []string{"api=; Path=/api; Max-Age=0"},
			checks: 1, want: without("api"),
		},
		{
			name:   "a cookie set outside the check's path is not installed",
			first:  []string{"sid=B; Path=/app"},
			checks: 1, want: all, note: `not installed (set by the check response for a path outside the check URL, so no check vouched for it): cookie "sid"`,
		},
		{
			name:   "a login cookie replaced outside the check's path is dropped",
			first:  []string{"api=2; Path=/api"},
			checks: 1, want: without("api"), note: `cookie "api"`,
		},
		{
			name:   "a deletion with a two-digit-year Expires Go does not parse",
			first:  []string{"session=deleted; Path=/; Expires=Thu, 01-Jan-70 00:00:01 GMT"},
			checks: 2, err: "re-sent victim check GET http://zt-target:5000/inbox answered status 302",
		},
		{
			name:   "a deletion with an asctime Expires",
			first:  []string{"session=deleted; Path=/; Expires=Thu Jan  1 00:00:01 1970"},
			checks: 2, err: "re-sent victim check GET http://zt-target:5000/inbox answered status 302",
		},
		{
			name:   "an emptied session",
			first:  []string{"session=; Path=/"},
			checks: 2, err: "re-sent victim check GET http://zt-target:5000/inbox answered status 302",
		},
		{
			name:   "a replacement on a foreign Domain",
			first:  []string{"session=evil; Path=/; Domain=other.example"},
			checks: 2, err: "re-sent victim check GET http://zt-target:5000/inbox answered status 302",
		},
		{
			name:   "every cookie the check is sent, deleted",
			first:  []string{"session=; Path=/; Max-Age=0", "messages=; Max-Age=0"},
			checks: 1, err: "deleted every cookie that applies to the check URL",
		},
		{
			name:   "the re-sent check deletes a cookie it was sent",
			first:  []string{"session=rotated; Path=/"},
			second: []string{"messages=; Path=/; Max-Age=0"},
			valid:  []string{"rotated"},
			checks: 2, err: `deleted the cookie "messages" it was sent`,
		},
		{
			name:   "the re-sent check's own rotation is not installed",
			first:  []string{"session=r1; Path=/"},
			second: []string{"session=r2; Path=/"},
			valid:  []string{"r1"},
			checks: 2, want: with("session", "r1"),
			note: `the re-sent check's response rotated cookie "session" again`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			valid := map[string]bool{"good": true}
			for _, s := range tc.valid {
				valid[s] = true
			}
			checks := 0
			h := &fakeHarness{baseURL: "http://zt-target:5000", send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
				if req.URL == "/login" {
					return core.HTTPResponse{Status: 302, Headers: map[string][]string{
						"Set-Cookie": {"session=good; Path=/; HttpOnly", "messages=hi; Path=/", "api=1; Path=/api"},
					}}, nil
				}
				checks++
				session := ""
				for _, part := range strings.Split(strings.Join(req.Headers["Cookie"], "; "), "; ") {
					if v, ok := strings.CutPrefix(part, "session="); ok {
						session = v
					}
				}
				if !valid[session] {
					return core.HTTPResponse{Status: 302, Headers: map[string][]string{"Location": {"/login"}}}, nil
				}
				set := tc.first
				if checks > 1 {
					set = tc.second
				}
				return core.HTTPResponse{Status: 200, Headers: map[string][]string{"Set-Cookie": set}}, nil
			}}
			sess, err := newVictimSession(t.Context(), v, h, h.baseURL)
			if checks != tc.checks {
				t.Errorf("the check was sent %d time(s), want %d", checks, tc.checks)
			}
			if tc.want == nil {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want one containing %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("newVictimSession: %v", err)
			}
			got := map[string]string{}
			for _, c := range sess.cookies {
				if c.Name != CanaryCookie {
					got[c.Name] = c.Value
				}
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("installed cookies = %v, want %v", got, tc.want)
			}
			if !strings.Contains(sess.who, "session verified") || !strings.Contains(sess.who, tc.note) {
				t.Errorf("who = %q, want the session verified and %q", sess.who, tc.note)
			}
		})
	}
}

func TestMergeSetCookiesKeysByNameAndPath(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	jar := []*network.CookieParam{
		{Name: "sid", Value: "root", URL: "http://t/login", Path: "/"},
		{Name: "sid", Value: "api", URL: "http://t/login", Path: "/api"},
		{Name: "pref", Value: "1", URL: "http://t/auth/login"}, // default path /auth
	}
	out := mergeSetCookies(jar, "http://t/auth/check", map[string][]string{"Set-Cookie": {
		"sid=new; Path=/api", // replaces only the /api one
		"pref=2",             // default path /auth: replaces pref
		"other=x; Path=/",
	}}, now)
	got := map[string]string{}
	for _, c := range out {
		got[c.Name+"@"+cookiePath(c)] = c.Value
	}
	want := map[string]string{"sid@/": "root", "sid@/api": "new", "pref@/auth": "2", "other@/": "x"}
	if len(got) != len(want) {
		t.Fatalf("merged = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("merged[%s] = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if jar[1].Value != "api" || len(jar) != 3 {
		t.Error("mergeSetCookies modified its input")
	}
}

func TestNewVictimSessionCheckFailures(t *testing.T) {
	good, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	// A wrong password: the login still answers 302 and sets a flash
	// cookie, so only the check can tell.
	wrong := inboxTarget(mustVictim(t, nil))
	if _, err := newVictimSession(t.Context(), good, wrong, wrong.baseURL); err == nil {
		t.Error("a failed login that redirects with a flash cookie must not pass the check")
	}
	bounce, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/bounce"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	if _, err := newVictimSession(t.Context(), bounce, inboxTarget(bounce), "http://zt-target:5000"); err == nil {
		t.Error("a check answered by a redirect must fail")
	}
	scoped, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	onlyAPI := loginTarget(scoped, "api=1; Path=/api")
	if _, err := newVictimSession(t.Context(), scoped, onlyAPI, onlyAPI.baseURL); err == nil {
		t.Error("a check no session cookie applies to must fail")
	}
}

func TestCookieHeaderPathMatching(t *testing.T) {
	cookies := []*network.CookieParam{
		{Name: "root", Value: "1", URL: "http://t/login", Path: "/"},
		{Name: "dflt", Value: "2", URL: "http://t/auth/login"}, // default path /auth
		{Name: "api", Value: "3", URL: "http://t/login", Path: "/api"},
		{Name: "slash", Value: "4", URL: "http://t/login", Path: "/app/"},
		{Name: "sid", Value: "A", URL: "http://t/login", Path: "/"},
		{Name: "sid", Value: "B", URL: "http://t/app/inbox", Path: "/app"},
	}
	// Longest path first, as a browser sends them; jar order among equals.
	cases := map[string]string{
		"http://t/":            "root=1; sid=A",
		"http://t/auth":        "dflt=2; root=1; sid=A",
		"http://t/auth/me":     "dflt=2; root=1; sid=A",
		"http://t/authx":       "root=1; sid=A",
		"http://t/api/v1?x=1":  "api=3; root=1; sid=A",
		"http://t/apix":        "root=1; sid=A",
		"http://t/app/inbox":   "slash=4; sid=B; root=1; sid=A",
		"http://t/app":         "sid=B; root=1; sid=A",
		"http://t/application": "root=1; sid=A",
	}
	for target, want := range cases {
		if got := cookieHeader(cookies, target); got != want {
			t.Errorf("cookieHeader(%s) = %q, want %q", target, got, want)
		}
	}
}

// TestNewVictimSessionSendsCookiesInBrowserOrder covers an app that reads the
// first of two same-named cookies. The check to /app/inbox sets sid=B on /app
// beside the login's sid=A on /, and only A is a session. A browser sends
// "sid=B; sid=A" to /app/*, so the visit would be anonymous: the re-sent check
// must send that order too, and fail.
func TestNewVictimSessionSendsCookiesInBrowserOrder(t *testing.T) {
	v, err := NewVictim("alice", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/app/inbox"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	var jars []string
	h := &fakeHarness{baseURL: "http://zt-target:5000", send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		if req.URL == "/login" {
			return core.HTTPResponse{Status: 302, Headers: map[string][]string{"Set-Cookie": {"sid=A; Path=/"}}}, nil
		}
		jar := strings.Join(req.Headers["Cookie"], "; ")
		jars = append(jars, jar)
		if !strings.HasPrefix(jar, "sid=A") { // the first sid wins
			return core.HTTPResponse{Status: 302}, nil
		}
		return core.HTTPResponse{Status: 200, Headers: map[string][]string{"Set-Cookie": {"sid=B; Path=/app"}}}, nil
	}}
	if _, err := newVictimSession(t.Context(), v, h, h.baseURL); err == nil {
		t.Errorf("want an error: the visit would send sid=B first; checks sent %q", jars)
	}
	if len(jars) != 2 || jars[1] != "sid=B; sid=A" {
		t.Errorf("checks sent %q, want the re-sent one as a browser orders it, %q", jars, "sid=B; sid=A")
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
