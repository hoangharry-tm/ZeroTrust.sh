package oracle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// CanaryCookie is the name of the cookie every victim visit carries in
// addition to the victim's session. Its value is a fresh random token per
// visit and it is not HttpOnly, so it reaches a probe payload only when
// injected script read the victim's cookie jar (document.cookie, as [ProbeJS]
// does); that is what [core.BrowserResult.CanaryObserved] reports, and
// [BrowserOracle] confirms only when it is observed.
const CanaryCookie = "zt_canary"

// Placeholders a victim login template may use. They are replaced literally
// (no escaping), which is safe because the username is restricted to
// characters that need none and the password is minted that way.
const (
	usernamePlaceholder = "{{username}}"
	passwordPlaceholder = "{{password}}"
)

// victimUsername is the character set a victim username may use: it needs no
// escaping in a URL, a form body, a JSON string or a header value.
var victimUsername = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)

// Victim is the browser oracle's victim account. The oracle owns it end to
// end, so nothing the agent sends can choose the victim's session: the
// password is minted here, per run, from crypto/rand and never shown to the
// agent; the harness spec's seed command plants the account; and the browser
// logs the account in itself, through a harness, before every visit.
//
// The password is fixed for the Victim's lifetime, so re-running the seed
// after a Reset is idempotent and a Browser and a BrowserOracle sharing one
// Victim agree on it.
type Victim struct {
	username string
	password string
	seed     *VictimSeed
	login    core.HTTPRequest
	check    *core.HTTPRequest
}

// VictimOption configures a [Victim].
type VictimOption func(*Victim)

// VictimCheck sets a request that only a logged-in victim can make
// successfully, such as GET /inbox. After every login the oracle sends it
// through the same harness, with the session cookies the login set, and
// requires an exact 2xx answer (a redirect, typically back to the login page,
// fails). A check that fails is a Go error: the login did not produce a usable
// session. "{{username}}" is substituted as in the login; "{{password}}" and a
// Cookie header are not allowed. Without a check, a login that answers 2xx or
// 3xx and sets a cookie is accepted unverified, and the visit's Detail says
// so.
func VictimCheck(req core.HTTPRequest) VictimOption {
	return func(v *Victim) {
		c := cloneRequest(req)
		v.check = &c
	}
}

// VictimSeed is a command that creates or updates the victim account inside a
// target service, run through [core.Harness.ExecService]. The password
// arrives on stdin, as its exact bytes with no trailing newline, and never on
// the command line; "{{username}}" in Argv is replaced by the username. The
// command must upsert, because it re-runs after every Reset.
type VictimSeed struct {
	Service string
	Argv    []string
}

// NewVictim builds a victim account with a fresh random password. username may
// use only letters, digits and "._@-". seed is optional; without one, the
// login cannot depend on the password, since nothing else knows it. login is
// the request template that logs the account in: "{{username}}" in its URL,
// header values and body, and "{{password}}" in its header values and body,
// are substituted. "{{password}}" may not appear in the URL, which transport
// errors and logs repeat. The login must answer 2xx or 3xx and set at least
// one cookie.
func NewVictim(username string, seed *VictimSeed, login core.HTTPRequest, opts ...VictimOption) (*Victim, error) {
	if !victimUsername.MatchString(username) {
		return nil, fmt.Errorf("oracle: victim username %q must be non-empty and use only letters, digits and ._@-", username)
	}
	if seed != nil {
		if seed.Service == "" || len(seed.Argv) == 0 {
			return nil, fmt.Errorf("oracle: victim seed needs a service and a command")
		}
		for _, arg := range seed.Argv {
			if strings.Contains(arg, passwordPlaceholder) {
				return nil, fmt.Errorf("oracle: victim seed command must read the password from stdin, not %s on its command line", passwordPlaceholder)
			}
		}
		seed = &VictimSeed{Service: seed.Service, Argv: append([]string(nil), seed.Argv...)}
	}
	if strings.TrimSpace(login.URL) == "" {
		return nil, fmt.Errorf("oracle: victim login request needs a URL")
	}
	if strings.Contains(login.URL, passwordPlaceholder) {
		return nil, fmt.Errorf("oracle: victim login request must carry %s in its body or a header, not its URL", passwordPlaceholder)
	}
	if note := checkRequest("", "victim login request", withoutURL(login)); note != "" {
		return nil, fmt.Errorf("oracle: %s", note)
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	v := &Victim{
		username: username,
		// The prefix gives the password an upper-case letter, a digit and a
		// symbol, so a seed that goes through the app's own password policy
		// accepts it; the hex token carries the entropy.
		password: "Zt9-" + token,
		seed:     seed,
		login:    cloneRequest(login),
	}
	for _, opt := range opts {
		opt(v)
	}
	if err := validCheck(v.check); err != nil {
		return nil, err
	}
	return v, nil
}

// validCheck validates a VictimCheck request template (nil is valid).
func validCheck(c *core.HTTPRequest) error {
	if c == nil {
		return nil
	}
	if strings.TrimSpace(c.URL) == "" {
		return fmt.Errorf("oracle: victim check request needs a URL")
	}
	if note := checkRequest("", "victim check request", withoutURL(*c)); note != "" {
		return fmt.Errorf("oracle: %s", note)
	}
	if requestContainsFold(*c, passwordPlaceholder) {
		return fmt.Errorf("oracle: victim check request must not use %s", passwordPlaceholder)
	}
	for name := range c.Headers {
		if http.CanonicalHeaderKey(name) == "Cookie" {
			return fmt.Errorf("oracle: victim check request must not set Cookie; the oracle sends the login's session cookies")
		}
	}
	return nil
}

// Username returns the victim's username (not a secret).
func (v *Victim) Username() string { return v.username }

// plant runs the seed command, if any, with the password on stdin. A failure
// is an error whose message cannot carry the password, even if the command
// echoed it to stderr: stderr is redacted before it is truncated, so no
// prefix of the password survives either.
func (v *Victim) plant(ctx context.Context, h core.Harness) error {
	if v.seed == nil {
		return nil
	}
	res, err := h.ExecService(ctx, v.seed.Service, v.seedRequest())
	if err != nil {
		return v.redact(fmt.Errorf("oracle: exec victim seed in service %q: %w", v.seed.Service, err))
	}
	if res.ExitCode != 0 {
		stderr := strings.ReplaceAll(string(res.Stderr), v.password, redactedPassword)
		return v.redact(fmt.Errorf("oracle: victim seed in service %q exited %d: %s", v.seed.Service, res.ExitCode, snippet([]byte(stderr))))
	}
	return nil
}

// seedRequest is the seed command as it is executed.
func (v *Victim) seedRequest() core.ExecRequest {
	argv := make([]string, len(v.seed.Argv))
	for i, a := range v.seed.Argv {
		argv[i] = strings.ReplaceAll(a, usernamePlaceholder, v.username)
	}
	return core.ExecRequest{Argv: argv, Stdin: []byte(v.password)}
}

// loginRequest is the login template with the placeholders substituted.
func (v *Victim) loginRequest() core.HTTPRequest {
	sub := strings.NewReplacer(usernamePlaceholder, v.username, passwordPlaceholder, v.password)
	r := cloneRequest(v.login)
	r.URL = sub.Replace(r.URL)
	for name, values := range r.Headers {
		for i, val := range values {
			r.Headers[name][i] = sub.Replace(val)
		}
	}
	if r.Body != nil {
		r.Body = []byte(sub.Replace(string(r.Body)))
	}
	return r
}

// checkRequest is the check template with "{{username}}" substituted.
func (v *Victim) checkRequest() core.HTTPRequest {
	r := cloneRequest(*v.check)
	r.URL = strings.ReplaceAll(r.URL, usernamePlaceholder, v.username)
	for name, values := range r.Headers {
		for i, val := range values {
			r.Headers[name][i] = strings.ReplaceAll(val, usernamePlaceholder, v.username)
		}
	}
	if r.Body != nil {
		r.Body = []byte(strings.ReplaceAll(string(r.Body), usernamePlaceholder, v.username))
	}
	return r
}

// verify sends the check request with the session cookies that apply to its
// URL, in browser order, and requires an exact 2xx answer. It returns the
// cookies to install in the victim's browser, and notes for the visit's
// description of the victim. Of the installed cookies, those that apply to
// the check URL are exactly the ones the last check was sent and answered 2xx
// for. Login cookies on other paths are installed as the login set them,
// unverified, since no check is sent them; a cookie the check response sets
// on such a path is not installed at all.
//
// If the check response changes the cookies the check is sent (it rotates,
// deletes, empties or adds one), the check is sent again with the cookies as
// changed, and that answer must be 2xx too. So a rotated session is followed,
// a deleted flash cookie is dropped, and a Set-Cookie the browser would read
// differently from this parser (an Expires format Go does not parse, a
// foreign Domain) ends in a jar the app has accepted once more, or in an
// error. The second response may not delete a cookie it was sent without
// setting a replacement; any other change it makes is not applied. If it
// rotates a cookie it was sent, the browser still gets the value it was sent,
// which an app that retires a value on every request has already retired; a
// note says so.
func (v *Victim) verify(ctx context.Context, h core.Harness, baseURL string, cookies []*network.CookieParam) ([]*network.CookieParam, []string, error) {
	req := v.checkRequest()
	checkURL, err := resolveOnOrigin(baseURL, req.URL)
	if err != nil {
		return nil, nil, v.redact(fmt.Errorf("oracle: victim check request: %w", err))
	}
	if note := checkRequest(baseURL, "victim check request", req); note != "" {
		return nil, nil, v.redact(fmt.Errorf("oracle: %s", note))
	}
	sent := cookiesFor(cookies, checkURL)
	if len(sent) == 0 {
		return nil, nil, fmt.Errorf("oracle: none of the victim login's cookies applies to the check URL %q", checkURL)
	}
	resp, err := v.sendCheck(ctx, h, req, checkURL, sent, "victim check",
		"the login did not produce a usable session (check the harness spec's victim login, seed and check)")
	if err != nil {
		return nil, nil, err
	}
	// A cookie set for a path the check URL is not under is never sent to a
	// check, so nothing would vouch for it: it is dropped, not installed.
	merged, unvouched := applySetCookies(cookies, checkURL, resp.Headers, time.Now(), func(c *network.CookieParam) bool {
		return len(cookiesFor([]*network.CookieParam{c}, checkURL)) == 1
	})
	var notes []string
	if len(unvouched) > 0 {
		notes = append(notes, "not installed (set by the check response for a path outside the check URL, so no check vouched for it): "+quotedNames(unvouched))
	}
	resent := cookiesFor(merged, checkURL)
	if sameCookies(sent, resent) {
		return merged, notes, nil
	}
	if len(resent) == 0 {
		return nil, nil, fmt.Errorf("oracle: the victim check response deleted every cookie that applies to the check URL %q", checkURL)
	}
	resp, err = v.sendCheck(ctx, h, req, checkURL, resent, "re-sent victim check",
		"the cookies the first check response set are not a usable session")
	if err != nil {
		return nil, nil, err
	}
	after := mergeSetCookies(merged, checkURL, resp.Headers, time.Now())
	for _, c := range resent {
		kept := slices.ContainsFunc(after, func(m *network.CookieParam) bool {
			return m.Name == c.Name && cookiePath(m) == cookiePath(c)
		})
		if !kept {
			return nil, nil, fmt.Errorf("oracle: the re-sent victim check's response deleted the cookie %q it was sent and set no replacement, so the session is not verified (use a check whose response keeps the session's cookies)",
				truncateStr(c.Name, 64))
		}
	}
	var rotated []string
	for _, c := range resent {
		if slices.ContainsFunc(after, func(m *network.CookieParam) bool {
			return m.Name == c.Name && cookiePath(m) == cookiePath(c) && m.Value != c.Value
		}) {
			rotated = append(rotated, c.Name)
		}
	}
	if len(rotated) > 0 {
		notes = append(notes, "the re-sent check's response rotated "+quotedNames(rotated)+
			" again; the visit carries the value that check accepted, which an app that retires a value on every request has already retired")
	}
	return merged, notes, nil
}

// sendCheck sends the check request with jar as its Cookie header and
// requires an exact 2xx answer. what names the request in errors; why says
// what a non-2xx answer means.
func (v *Victim) sendCheck(ctx context.Context, h core.Harness, req core.HTTPRequest, checkURL string, jar []*network.CookieParam, what, why string) (core.HTTPResponse, error) {
	req = cloneRequest(req)
	if req.Headers == nil {
		req.Headers = map[string][]string{}
	}
	req.Headers["Cookie"] = []string{cookieHeader(jar, checkURL)}
	resp, err := h.Send(ctx, req)
	if err != nil {
		return core.HTTPResponse{}, v.redact(fmt.Errorf("oracle: send %s: %w", what, err))
	}
	if resp.Status < 200 || resp.Status > 299 {
		return core.HTTPResponse{}, fmt.Errorf("oracle: %s %s %s answered status %d, want 2xx without a redirect: %s",
			what, methodOr(req.Method), checkURL, resp.Status, why)
	}
	return resp, nil
}

// sameCookies reports whether a and b hold the same cookies: the same names,
// effective paths and values, in any order.
func sameCookies(a, b []*network.CookieParam) bool {
	if len(a) != len(b) {
		return false
	}
	values := make(map[[2]string]string, len(a))
	for _, c := range a {
		values[[2]string{c.Name, cookiePath(c)}] = c.Value
	}
	for _, c := range b {
		v, ok := values[[2]string{c.Name, cookiePath(c)}]
		if !ok || v != c.Value {
			return false
		}
	}
	return true
}

// cookiesFor returns the cookies a browser would send to target, in the order
// it would send them: those whose path (explicit, or the default path of the
// URL that set them) path-matches target's path, longest path first, and in
// jar order among equal lengths (RFC 6265, section 5.4). The jar's order is
// the order the cookies are installed in the browser, which is the creation
// order it breaks ties by. An app that reads the first of two same-named
// cookies then sees in the check what it will see in the visit.
func cookiesFor(cookies []*network.CookieParam, target string) []*network.CookieParam {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	reqPath := u.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	var out []*network.CookieParam
	for _, c := range cookies {
		if pathMatch(reqPath, cookiePath(c)) {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b *network.CookieParam) int {
		return len(cookiePath(b)) - len(cookiePath(a))
	})
	return out
}

// cookieHeader renders the cookies a browser would send to target as a
// Cookie header value.
func cookieHeader(cookies []*network.CookieParam, target string) string {
	sent := cookiesFor(cookies, target)
	parts := make([]string, 0, len(sent))
	for _, c := range sent {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// defaultCookiePath is the RFC 6265 default-path of a cookie set by rawURL.
func defaultCookiePath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") {
		return "/"
	}
	i := strings.LastIndex(p, "/")
	if i == 0 {
		return "/"
	}
	return p[:i]
}

// pathMatch reports whether reqPath path-matches cookiePath (RFC 6265,
// section 5.1.4).
func pathMatch(reqPath, cookiePath string) bool {
	if reqPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	return strings.HasSuffix(cookiePath, "/") || reqPath[len(cookiePath)] == '/'
}

// methodOr returns m, or GET when it is empty.
func methodOr(m string) string {
	if m == "" {
		return http.MethodGet
	}
	return m
}

// redactedPassword stands in for the victim password in error messages.
const redactedPassword = "<password>"

// redact returns err with the password replaced in its message. The result
// does not unwrap to err (whose own message, a *url.Error's URL for instance,
// may still hold the password); it only still matches context cancellation,
// so callers can tell an aborted run apart.
func (v *Victim) redact(err error) error {
	if err == nil {
		return nil
	}
	return &redactedError{msg: strings.ReplaceAll(err.Error(), v.password, redactedPassword), cause: err}
}

// redactedError is an error whose message had the victim password removed.
type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }

// Is matches only context cancellation of the cause.
func (e *redactedError) Is(target error) bool {
	return (target == context.Canceled || target == context.DeadlineExceeded) && errors.Is(e.cause, target)
}

// victimSession is what one visit installs in its fresh browser context.
type victimSession struct {
	cookies []*network.CookieParam
	canary  string // value of the CanaryCookie
	who     string // human note on who the victim is, for Detail
}

// newVictimSession logs v in through h (when v is not nil), verifies the
// session with v's check request if it has one, and returns the session
// cookies plus a fresh CanaryCookie. Without a victim the visit is anonymous
// and carries only the canary cookie. A login that cannot be sent, answers an
// unexpected status, or sets no cookie, and a check that does not answer 2xx,
// are a harness misconfiguration and are returned as an error, never as an
// unconfirmed verdict. The error never carries the password.
func newVictimSession(ctx context.Context, v *Victim, h core.Harness, baseURL string) (victimSession, error) {
	token, err := randomToken()
	if err != nil {
		return victimSession{}, err
	}
	s := victimSession{canary: token, who: "an anonymous victim"}
	if v != nil {
		if h == nil {
			return victimSession{}, fmt.Errorf("oracle: victim login needs a harness")
		}
		req := v.loginRequest()
		loginURL, err := resolveOnOrigin(baseURL, req.URL)
		if err != nil {
			return victimSession{}, v.redact(fmt.Errorf("oracle: victim login request: %w", err))
		}
		if note := checkRequest(baseURL, "victim login request", req); note != "" {
			return victimSession{}, v.redact(fmt.Errorf("oracle: %s", note))
		}
		resp, err := h.Send(ctx, req)
		if err != nil {
			return victimSession{}, v.redact(fmt.Errorf("oracle: send victim login: %w", err))
		}
		if resp.Status < 200 || resp.Status >= 400 {
			return victimSession{}, v.redact(fmt.Errorf("oracle: victim login answered status %d, want 2xx or 3xx (check the harness spec's victim login and seed)", resp.Status))
		}
		cookies := sessionCookies(loginURL, resp.Headers, time.Now())
		if len(cookies) == 0 {
			return victimSession{}, v.redact(fmt.Errorf("oracle: victim login set no cookie (check the harness spec's victim login)"))
		}
		if v.check != nil {
			var notes []string
			if cookies, notes, err = v.verify(ctx, h, baseURL, cookies); err != nil {
				return victimSession{}, err
			}
			s.who = fmt.Sprintf("victim %q (logged in by the oracle; session verified by %s %s",
				v.username, methodOr(v.check.Method), truncateStr(v.checkRequest().URL, 100))
			for _, n := range notes {
				s.who += "; " + n
			}
			s.who += ")"
		} else {
			s.who = fmt.Sprintf("victim %q (logged in by the oracle; login unverified: no victim check configured)", v.username)
		}
		s.cookies = cookies
	}
	s.cookies = append(s.cookies, canaryCookieParam(baseURL, token))
	return s, nil
}

// sessionCookies turns the Set-Cookie headers of a login response into the
// cookies to install in the victim's browser context. loginURL is the absolute
// URL the login was sent to; each cookie is scoped by it exactly as a browser
// would scope a cookie that URL set (host-only, default path from the URL).
// Malformed cookies and deletions (Max-Age 0 or less, or without a Max-Age an
// Expires in the past) are
// skipped. On a plain-http target, Secure and SameSite=None are dropped, since
// Chrome would refuse or never send such a cookie there and the sandbox serves
// the app without TLS.
func sessionCookies(loginURL string, headers map[string][]string, now time.Time) []*network.CookieParam {
	return mergeSetCookies(nil, loginURL, headers, now)
}

// mergeSetCookies applies the Set-Cookie headers of a response from setURL to
// jar, as a browser's cookie store would: a cookie replaces the one with the
// same name and path (explicit, or the default path of the URL that set it),
// and a deletion removes it. The result is a new slice; jar is not modified.
func mergeSetCookies(jar []*network.CookieParam, setURL string, headers map[string][]string, now time.Time) []*network.CookieParam {
	out, _ := applySetCookies(jar, setURL, headers, now, nil)
	return out
}

// applySetCookies is mergeSetCookies with a filter: a cookie that install
// rejects is not added, though it still removes the cookie it would have
// replaced, as it would in a browser. It also returns the names of the
// rejected cookies. A nil install accepts every cookie.
func applySetCookies(jar []*network.CookieParam, setURL string, headers map[string][]string, now time.Time, install func(*network.CookieParam) bool) ([]*network.CookieParam, []string) {
	var rejected []string
	secure := strings.HasPrefix(strings.ToLower(setURL), "https:")
	out := append([]*network.CookieParam(nil), jar...)
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if http.CanonicalHeaderKey(name) != "Set-Cookie" {
			continue
		}
		for _, line := range headers[name] {
			c, err := http.ParseSetCookie(line)
			if err != nil {
				continue
			}
			p := &network.CookieParam{
				Name:     c.Name,
				Value:    c.Value,
				URL:      setURL,
				Path:     c.Path,
				HTTPOnly: c.HttpOnly,
				Secure:   secure && c.Secure,
			}
			switch c.SameSite {
			case http.SameSiteStrictMode:
				p.SameSite = network.CookieSameSiteStrict
			case http.SameSiteLaxMode:
				p.SameSite = network.CookieSameSiteLax
			case http.SameSiteNoneMode:
				if p.Secure {
					p.SameSite = network.CookieSameSiteNone
				}
			}
			key := cookiePath(p)
			out = slices.DeleteFunc(out, func(o *network.CookieParam) bool {
				return o.Name == p.Name && cookiePath(o) == key
			})
			// Max-Age wins over Expires (RFC 6265, section 5.3); Go reports
			// "Max-Age=0" as a negative MaxAge and no Max-Age as 0.
			if c.MaxAge < 0 || (c.MaxAge == 0 && !c.Expires.IsZero() && c.Expires.Before(now)) {
				continue // a deletion
			}
			if install != nil && !install(p) {
				rejected = append(rejected, p.Name)
				continue
			}
			out = append(out, p)
		}
	}
	return out, rejected
}

// quotedNames renders cookie names for a note, each quoted and capped.
func quotedNames(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = fmt.Sprintf("%q", truncateStr(n, 64))
	}
	return "cookie " + strings.Join(q, ", ")
}

// cookiePath is a cookie's effective path: its Path attribute, or the default
// path of the URL that set it.
func cookiePath(c *network.CookieParam) string {
	if c.Path != "" {
		return c.Path
	}
	return defaultCookiePath(c.URL)
}

// canaryCookieParam is the per-visit CanaryCookie for the target origin:
// host-only, path "/", readable by script.
func canaryCookieParam(baseURL, token string) *network.CookieParam {
	origin, err := originOf(baseURL)
	if err != nil {
		origin = baseURL
	}
	return &network.CookieParam{Name: CanaryCookie, Value: token, URL: origin + "/", Path: "/"}
}

// droppedHeaderNames returns the sorted names of every header of an
// agent-supplied victim request. The browser sends none of them: the oracle
// owns the victim's session, and a header no real victim's browser would send
// (a forged Cookie, a reflected X-Forwarded-Host) is not a victim-side XSS.
func droppedHeaderNames(h map[string][]string) []string {
	if len(h) == 0 {
		return nil
	}
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// resolveOnOrigin resolves ref against base and returns the absolute URL,
// refusing anything off base's origin.
func resolveOnOrigin(base, ref string) (string, error) {
	origin, err := originOf(base)
	if err != nil {
		return "", fmt.Errorf("target base URL: %w", err)
	}
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "", fmt.Errorf("unparseable URL: %w", err)
	}
	resolved := b.ResolveReference(r).String()
	if !sameOrigin(resolved, origin) {
		return "", fmt.Errorf("%q is outside the target origin %s", resolved, origin)
	}
	return resolved, nil
}

// cloneRequest deep-copies a request so a template is never mutated.
func cloneRequest(r core.HTTPRequest) core.HTTPRequest {
	c := core.HTTPRequest{Method: r.Method, URL: r.URL}
	if r.Body != nil {
		c.Body = append([]byte(nil), r.Body...)
	}
	if r.Headers != nil {
		c.Headers = make(map[string][]string, len(r.Headers))
		for k, vs := range r.Headers {
			c.Headers[k] = append([]string(nil), vs...)
		}
	}
	return c
}

// withoutURL returns r with a path-only URL, so checkRequest validates only
// its method and headers.
func withoutURL(r core.HTTPRequest) core.HTTPRequest {
	r.URL = "/"
	return r
}
