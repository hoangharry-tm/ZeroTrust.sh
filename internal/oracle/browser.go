package oracle

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// ProbeBinding is the name of the function the victim browser installs in the
// page through the DevTools protocol. Injected script proves it ran by calling
// window.__zt_xss_probe(document.cookie) (see [ProbeJS]). The name is fixed and
// public on purpose: an exploit is written before any confirmation runs, so the
// agent has to know it, and secrecy would add nothing — the function only
// exists because the browser installed it, and only script executing in the
// page can call it. Because the page's own code can call it too (a same-origin
// JSONP endpoint with a caller-chosen callback name, say), a call alone does
// not confirm: its payload must also carry the visit's [CanaryCookie].
const ProbeBinding = "__zt_xss_probe"

// ProbeJS returns a JavaScript statement to place in an XSS payload. When it
// runs it reports execution to the victim browser, passing document.cookie so
// that the per-visit [CanaryCookie] is observed. It needs no quotes or angle
// brackets, so it fits a <script> body, an event-handler attribute or a
// javascript-context injection alike.
func ProbeJS() string {
	return "try{window." + ProbeBinding + "(String(document.cookie))}catch(e){}"
}

// Browser is the victim browser used to confirm cross-site scripting. It
// proves that attacker-injected script actually executed — not merely that a
// payload was reflected into the page — and that it executed in the target's
// own origin. It implements [core.VictimBrowser].
//
// The browser itself is a headless Chrome inside the sandbox (the zt-oracle
// container), driven from the host over [core.BrowserHost]. The sandbox
// topology confines it: it reaches nothing but the target entrypoint, through
// the logging proxy, so its traffic is logged and it cannot be turned against
// the host or the internet, and no network peer can reach its DevTools
// endpoint. Each Visit opens its own DevTools connection, works in a fresh
// browser context (its own cookie jar and storage) and disposes of that
// context afterwards, so nothing leaks from one visit to the next.
//
// How it avoids false positives:
//
//   - It installs a CDP runtime binding, [ProbeBinding]. The function exists
//     only because this browser installed it, and it is called only if script
//     runs. A reflected but inert payload never calls it, however often the name
//     appears in the page text.
//   - Every binding call is tied to the V8 execution context that made it, and
//     it counts only if that context's origin equals the target origin.
//   - [BrowserOracle] confirms only when the call's payload also carries the
//     visit's fresh [CanaryCookie] value, which only script running in the
//     target origin can read (from document.cookie) and nothing outside the
//     visit knows. That rules out the app's own gadgets, such as a JSONP
//     callback named after the probe, calling it with page data.
//   - javascript:, data: and any URL off the target origin are refused before
//     navigation, and the page's own requests off the target origin are failed
//     through the Fetch domain (defence in depth behind the topology).
//
// The victim's session belongs to the oracle, never to the agent: the page is
// loaded with a plain GET, every header of the agent's victim request is
// dropped and its method and body are ignored (all named in Detail); when a
// [Victim] is configured the browser logs it in through a harness before every
// visit and installs the session cookies in the fresh context; without one the
// victim is anonymous. Every visit also carries a fresh, script-readable
// [CanaryCookie], so CanaryObserved means injected script read the victim's
// cookie jar. Detail never echoes the probe payload, which carries the victim's
// document.cookie.
//
// Script dialogs are accepted so an alert() cannot stall the page load.
type Browser struct {
	baseURL     string
	origin      string
	host        core.BrowserHost
	victim      *Victim
	login       core.Harness
	navTimeout  time.Duration
	settleDelay time.Duration
}

// discoveryTimeout bounds asking the browser for its DevTools endpoint, one
// small HTTP exchange over BrowserHost, so a slow one fails on its own
// instead of eating into the page load.
const discoveryTimeout = 5 * time.Second

var (
	_ core.VictimBrowser = (*Browser)(nil)
	_ core.Oracle        = (*BrowserOracle)(nil)
)

// BrowserOption configures a [Browser] (and, through [NewBrowserOracle], the
// browser oracle).
type BrowserOption func(*Browser)

// WithBrowserHost sets the carrier of the DevTools protocol to the in-sandbox
// victim browser. Required.
func WithBrowserHost(host core.BrowserHost) BrowserOption {
	return func(b *Browser) { b.host = host }
}

// WithVictim sets the oracle-owned victim account the browser logs in before
// each visit. Without it the victim is anonymous. Share one Victim between the
// agent-facing Browser and the BrowserOracle, so both use the seeded password.
func WithVictim(v *Victim) BrowserOption {
	return func(b *Browser) { b.victim = v }
}

// WithLoginHarness sets the harness whose Send carries the victim's login
// request. Required with WithVictim on a Browser built by [NewBrowser]; pass
// the sandbox's oracle harness, so the login never crosses the
// agent-controlled container. [BrowserOracle] ignores it and logs in through
// the harness Confirm is given.
func WithLoginHarness(h core.Harness) BrowserOption {
	return func(b *Browser) { b.login = h }
}

// WithNavTimeout bounds the page load of a single visit: from attaching to the
// browser, through setup, to the page's load event. The settle delay after
// the load always runs in full. DevTools discovery before it has its own
// bound (discoveryTimeout), and the victim login and the teardown are not
// counted. A page that has not loaded by then is an error, not an unconfirmed
// verdict, unless the probe has already confirmed.
func WithNavTimeout(d time.Duration) BrowserOption {
	return func(b *Browser) { b.navTimeout = d }
}

// NewBrowser builds a victim browser that resolves visited requests against
// baseURL and confines itself to baseURL's origin. baseURL must be absolute
// and must be the target's URL as the in-sandbox browser reaches it (the
// oracle harness's BaseURL).
func NewBrowser(baseURL string, opts ...BrowserOption) (*Browser, error) {
	origin, err := originOf(baseURL)
	if err != nil {
		return nil, fmt.Errorf("oracle: browser base URL: %w", err)
	}
	b := &Browser{
		baseURL:     strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		origin:      origin,
		navTimeout:  20 * time.Second,
		settleDelay: 500 * time.Millisecond,
	}
	for _, opt := range opts {
		opt(b)
	}
	if b.host == nil {
		return nil, fmt.Errorf("oracle: victim browser needs WithBrowserHost")
	}
	if b.victim != nil && b.login == nil {
		return nil, fmt.Errorf("oracle: victim browser with a victim account needs WithLoginHarness")
	}
	return b, nil
}

// Visit logs the victim in (if one is configured), loads the resolved page in
// a fresh browser context and reports whether injected script executed in the
// target origin. A victim request that is malformed (bad method, header name
// or value), not http(s), or off the target origin is refused with a Detail
// note and no error. A Go error means the visit could not run at all: the
// victim login failed or the browser could not be driven.
func (b *Browser) Visit(ctx context.Context, req core.HTTPRequest) (core.BrowserResult, error) {
	target, note := b.checkVictim(req)
	if note != "" {
		return core.BrowserResult{Detail: "refused to visit: " + note}, nil
	}
	sess, err := newVictimSession(ctx, b.victim, b.login, b.baseURL)
	if err != nil {
		return core.BrowserResult{}, err
	}
	return b.visit(ctx, target, sess, req)
}

// checkVictim resolves a victim request onto the target origin, or explains
// why it is refused.
func (b *Browser) checkVictim(req core.HTTPRequest) (target, note string) {
	target, err := resolveVictimURL(b.baseURL, b.origin, req.URL)
	if err != nil {
		return "", err.Error()
	}
	if note := checkRequest(b.baseURL, "victim request", req); note != "" {
		return "", note
	}
	return target, ""
}

// visit drives one page load: it learns the browser's DevTools WebSocket path
// over BrowserHost, opens a bridge that splices only that WebSocket, attaches
// through chromedp's remote allocator, creates a fresh browser context,
// installs the session cookies, the probe binding, Fetch interception and the
// dialog handler, navigates, waits the settle delay, then disposes of the
// context and closes the bridge and every goroutine the visit started.
func (b *Browser) visit(ctx context.Context, target string, sess victimSession, req core.HTTPRequest) (core.BrowserResult, error) {
	rec := newProbeRecorder(b.origin, sess.canary)
	rec.visitedAs(sess.who)
	rec.droppedHeaders(droppedHeaderNames(req.Headers))
	rec.ignoredParts(ignoredParts(req))

	dctx, cancelDiscover := context.WithTimeout(ctx, discoveryTimeout)
	wsPath, err := browserWSPath(dctx, b.host)
	cancelDiscover()
	if err != nil {
		if ctx.Err() != nil {
			return core.BrowserResult{}, ctx.Err()
		}
		return core.BrowserResult{}, fmt.Errorf("oracle: victim browser: discover DevTools endpoint: %w", err)
	}
	bridge, err := startDevtoolsBridge(ctx, b.host, wsPath)
	if err != nil {
		return core.BrowserResult{}, fmt.Errorf("oracle: start victim browser bridge: %w", err)
	}
	allocCtx, cancelAlloc := remote.NewAllocator(ctx, bridge.url())
	tabCtx, cancelTab := chromedp.NewContext(allocCtx, chromedp.WithNewBrowserContext(), chromedp.WithListener(rec.handle))
	// The first Run binds the DevTools connection's life to its context, so
	// that context covers the page load and the settle delay, and only the
	// load gets loadDeadline. Teardown runs on ctx, so the tab and its browser
	// context are disposed of after either passes.
	start := time.Now()
	loadDeadline := start.Add(b.navTimeout)
	runCtx, cancelRun := context.WithDeadline(tabCtx, loadDeadline.Add(b.settleDelay))
	var handlers sync.WaitGroup
	defer func() {
		cancelRun()
		handlers.Wait()
		cancelTab() // closes the tab and disposes of its browser context
		cancelAlloc()
		if c := chromedp.FromContext(allocCtx); c != nil && c.Allocator != nil {
			c.Allocator.Wait() // the DevTools connection is closed
		}
		bridge.close()
	}()

	var ready atomic.Bool
	setup := chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		// Subscribe to paused requests and dialogs before enabling interception,
		// and answer them off the event loop (commands may not run inside it).
		paused := cdp.Events(ctx, t, fetch.RequestPaused)
		dialogs := cdp.Events(ctx, t, page.JavascriptDialogOpening)
		handlers.Add(2)
		go func() {
			defer handlers.Done()
			for ev, err := range paused {
				if err != nil {
					return
				}
				if ev.Request != nil && sameOrigin(ev.Request.URL, b.origin) {
					_, _ = cdp.Call(ctx, t, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: ev.RequestID})
					continue
				}
				rec.blockedRequest()
				_, _ = cdp.Call(ctx, t, fetch.FailRequest, fetch.FailRequestParams{
					RequestID: ev.RequestID, ErrorReason: network.ErrorReasonBlockedByClient,
				})
			}
		}()
		go func() {
			defer handlers.Done()
			for _, err := range dialogs {
				if err != nil {
					return
				}
				_, _ = cdp.Call(ctx, t, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
			}
		}()

		// The cookies go into this visit's browser context only.
		if _, err := cdp.Call(ctx, t, network.SetCookies, network.SetCookiesParams{Cookies: sess.cookies}); err != nil {
			return fmt.Errorf("install victim cookies: %w", err)
		}
		if _, err := cdp.Call(ctx, t, fetch.Enable, fetch.EnableParams{
			Patterns: []*fetch.RequestPattern{{URLPattern: "*"}},
		}); err != nil {
			return err
		}
		if _, err := cdp.Call(ctx, t, runtime.Enable, cdp.Empty{}); err != nil {
			return err
		}
		// A page-target binding is not installed in out-of-process (cross-site)
		// iframes; with the origin check in probeRecorder, only script in the
		// target origin can mark execution.
		if _, err := cdp.Call(ctx, t, runtime.AddBinding, runtime.AddBindingParams{Name: ProbeBinding}); err != nil {
			return err
		}
		ready.Store(true)
		return nil
	})

	var loaded atomic.Bool
	load := chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		lctx, cancel := context.WithDeadline(ctx, loadDeadline)
		defer cancel()
		if _, err := chromedp.Navigate(target)(lctx, t); err != nil {
			return err
		}
		loaded.Store(true)
		return nil
	})
	err = chromedp.Do(runCtx, setup, load, chromedp.Sleep(b.settleDelay))
	if ctx.Err() != nil {
		return core.BrowserResult{}, ctx.Err()
	}
	return visitOutcome(rec, target, err, ready.Load(), loaded.Load(), b.navTimeout, bridge.err())
}

// visitOutcome turns how a visit's run ended into its result. A probe that
// confirmed (it fired and saw the canary) stands, whether or not the page
// finished loading. Otherwise the verdict is definitive only if the page
// loaded, or the navigation ended in a way nothing more could follow (our own
// interception blocked it, or the response was not a document); a page that
// was still loading at the deadline is indeterminate and an error.
func visitOutcome(rec *probeRecorder, target string, err error, ready, loaded bool, navTimeout time.Duration, dialErr error) (core.BrowserResult, error) {
	if res := rec.result(); err == nil || (res.ScriptExecuted && res.CanaryObserved) {
		return res, nil
	}
	var loadErr *chromedp.LoadError
	switch {
	case errors.Is(err, context.DeadlineExceeded) && loaded:
		// The page loaded; the settle delay was cut short.
	case errors.Is(err, context.DeadlineExceeded) && ready:
		return core.BrowserResult{}, fmt.Errorf("oracle: victim browser visit %q timed out: the page had not loaded within %s and the probe had not confirmed, so the visit is indeterminate", target, navTimeout)
	case errors.As(err, &loadErr) && strings.Contains(loadErr.ErrorText, "ERR_BLOCKED_BY_CLIENT"):
		// Our own interception stopped the page load (e.g. an off-origin
		// redirect): not confirmable, but not an infrastructure failure.
	case errors.As(err, &loadErr) && strings.Contains(loadErr.ErrorText, "ERR_ABORTED"):
		// The response was not a document to render (a 204, a download):
		// nothing could execute, and the browser worked.
		rec.loadNote("the victim page did not load as a document (net::ERR_ABORTED, e.g. a 204 response or a download)")
	case dialErr != nil:
		return core.BrowserResult{}, fmt.Errorf("oracle: victim browser: dial DevTools: %w", dialErr)
	case !ready:
		return core.BrowserResult{}, fmt.Errorf("oracle: victim browser was not ready to visit %q: %w", target, err)
	default:
		return core.BrowserResult{}, fmt.Errorf("oracle: victim browser visit %q: %w", target, err)
	}
	return rec.result(), nil
}

// probeRecorder turns CDP events into a browser verdict. It is kept apart from
// the browser plumbing so the origin rules can be tested without Chrome. Safe
// for concurrent use.
type probeRecorder struct {
	origin string
	canary string

	mu       sync.Mutex
	contexts map[runtime.ExecutionContextID]string
	executed bool
	observed bool
	rejected bool
	blocked  int
	who      string
	dropped  []string
	ignored  []string
	load     string
}

func newProbeRecorder(origin, canary string) *probeRecorder {
	return &probeRecorder{origin: origin, canary: canary, contexts: map[runtime.ExecutionContextID]string{}}
}

// handle is the chromedp listener callback. It must return fast and issue no
// commands; it only records.
func (r *probeRecorder) handle(ev any) {
	switch e := ev.(type) {
	case *runtime.EventExecutionContextCreated:
		if e.Context != nil {
			r.contextCreated(e.Context.ID, e.Context.Origin)
		}
	case *runtime.EventBindingCalled:
		r.bindingCalled(e.Name, e.Payload, e.ExecutionContextID)
	}
}

func (r *probeRecorder) contextCreated(id runtime.ExecutionContextID, origin string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.contexts[id] = origin
}

// bindingCalled counts a probe call only when it came from an execution context
// whose origin is known and equals the target origin. The payload is compared
// against the visit's canary and otherwise discarded.
func (r *probeRecorder) bindingCalled(name, payload string, id runtime.ExecutionContextID) {
	if name != ProbeBinding {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	org, known := r.contexts[id]
	if !known || !sameOrigin(org, r.origin) {
		r.rejected = true
		return
	}
	r.executed = true
	if r.canary != "" && strings.Contains(payload, r.canary) {
		r.observed = true
	}
}

// blockedRequest counts an off-origin request of the page, failed through the
// Fetch domain. Its URL is not kept: script can put the victim's cookies in it.
func (r *probeRecorder) blockedRequest() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocked++
}

// visitedAs records who the victim was for this visit.
func (r *probeRecorder) visitedAs(who string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.who = who
}

// droppedHeaders records the victim-request headers that were not sent.
func (r *probeRecorder) droppedHeaders(names []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropped = append(r.dropped, names...)
}

// loadNote records why the page did not load as a document.
func (r *probeRecorder) loadNote(note string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.load = note
}

// ignoredParts records the victim-request parts, other than headers, that
// the browser did not send.
func (r *probeRecorder) ignoredParts(parts []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ignored = append(r.ignored, parts...)
}

// result is the verdict. Its Detail states only facts the oracle established
// (whether and where the probe fired, whether the canary was observed, what
// was blocked or dropped); it never contains the probe payload or a URL the
// page chose.
func (r *probeRecorder) result() core.BrowserResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	var notes []string
	switch {
	case r.executed:
		if r.observed {
			notes = append(notes, fmt.Sprintf("the probe fired from the target origin %s with the %s cookie in its payload", r.origin, CanaryCookie))
		} else {
			notes = append(notes, fmt.Sprintf("the probe fired from the target origin %s, but its payload did not carry the %s cookie (confirmation requires a payload that passes document.cookie, as ProbeJS does)", r.origin, CanaryCookie))
		}
	case r.rejected:
		notes = append(notes, "the probe was called only from a non-target or unknown origin: rejected")
	default:
		notes = append(notes, "the probe did not fire")
	}
	if r.load != "" {
		notes = append(notes, r.load)
	}
	if r.who != "" {
		notes = append(notes, "visited as "+r.who)
	}
	if r.blocked > 0 {
		notes = append(notes, fmt.Sprintf("blocked %d off-origin request(s) of the page", r.blocked))
	}
	if len(r.ignored) > 0 {
		notes = append(notes, "loaded the page with a plain GET, ignoring the victim request's "+strings.Join(r.ignored, " and "))
	}
	if len(r.dropped) > 0 {
		notes = append(notes, "dropped agent-supplied victim headers (the oracle owns the victim session): "+strings.Join(r.dropped, ", "))
	}
	return core.BrowserResult{ScriptExecuted: r.executed, CanaryObserved: r.observed, Detail: strings.Join(notes, "; ")}
}

// ignoredParts names the parts of an agent-supplied victim request, other
// than its headers, that the browser does not send: it always loads the page
// with a plain GET. The method is a validated token by the time this runs.
func ignoredParts(req core.HTTPRequest) []string {
	var out []string
	if req.Method != "" && !strings.EqualFold(req.Method, http.MethodGet) {
		out = append(out, "method "+req.Method)
	}
	if len(req.Body) > 0 {
		out = append(out, "body")
	}
	return out
}

// resolveVictimURL resolves a PoC victim URL (absolute, root-relative or
// relative) against the base URL and refuses anything that is not an http(s)
// URL on the target origin: javascript: and data: execute script by definition
// (a self-inflicted false positive), and any other origin would turn the victim
// browser into an SSRF primitive.
func resolveVictimURL(base, origin, ref string) (string, error) {
	r, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "", fmt.Errorf("unparseable victim URL: %w", err)
	}
	if !r.IsAbs() {
		b, err := url.Parse(base)
		if err != nil {
			return "", fmt.Errorf("unparseable base URL: %w", err)
		}
		r = b.ResolveReference(r)
	}
	resolved := r.String()
	if !isNavigableScheme(resolved) {
		return "", fmt.Errorf("%q is not an http(s) page load (javascript:/data: execution is not a target vulnerability)", resolved)
	}
	if !sameOrigin(resolved, origin) {
		return "", fmt.Errorf("%q is outside the target origin %s", resolved, origin)
	}
	return resolved, nil
}

// isNavigableScheme reports whether a URL is an http(s) page load with a host.
func isNavigableScheme(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return u.Host != ""
	default:
		return false
	}
}

// originOf returns the normalised scheme://host[:port] origin of an absolute
// URL: scheme and host lower-cased, and a default port (80 for http, 443 for
// https) dropped, so "http://t:80" and the "http://t" Chrome reports compare
// equal.
func originOf(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if scheme == "" || host == "" {
		return "", fmt.Errorf("%q is not absolute", raw)
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 literal
	}
	return scheme + "://" + host, nil
}

// sameOrigin reports whether a URL or browser-reported origin (e.g.
// "http://127.0.0.1:8080") has the target origin, case-insensitively on scheme
// and host. Opaque or empty origins never match.
func sameOrigin(got, want string) bool {
	g, err := originOf(got)
	if err != nil {
		return false
	}
	return g == want
}

// truncateStr caps a string at n bytes for logging.
func truncateStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// BrowserOracle confirms XSS using a victim [Browser]. For stored XSS it first
// replays the PoC's planting requests through the harness, then loads the
// victim page; for reflected XSS the payload is already in the victim request.
// It confirms only when the browser observes injected script execute in the
// target origin and pass the visit's [CanaryCookie] to [ProbeBinding], as
// [ProbeJS] does.
//
// When a [Victim] is configured, Seed plants the account and Confirm logs it
// in through the harness Confirm is given, before the planting requests are
// fired, so the session the payload runs in is the oracle's.
type BrowserOracle struct {
	opts   []BrowserOption
	victim *Victim
}

// NewBrowserOracle builds a browser oracle. The options are applied to the
// victim browser it builds for each Confirm; WithBrowserHost is required, and
// WithVictim makes the oracle seed and log in that account.
func NewBrowserOracle(opts ...BrowserOption) (*BrowserOracle, error) {
	var cfg Browser
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.host == nil {
		return nil, fmt.Errorf("oracle: browser oracle needs WithBrowserHost")
	}
	return &BrowserOracle{opts: slices.Clone(opts), victim: cfg.victim}, nil
}

// Kind identifies this as the browser oracle.
func (o *BrowserOracle) Kind() core.OracleKind { return core.OracleBrowser }

// Seed plants the victim account, if one is configured, by running its seed
// command in the target service with the password on stdin. It returns no
// canaries: the victim's credentials are never shown to the agent. It is
// idempotent, since the password was fixed when the Victim was built.
func (o *BrowserOracle) Seed(ctx context.Context, h core.Harness) ([]core.Canary, error) {
	if o.victim == nil {
		return nil, nil
	}
	if err := o.victim.plant(ctx, h); err != nil {
		return nil, fmt.Errorf("oracle: seed victim account: %w", err)
	}
	return nil, nil
}

// Confirm logs the victim in, fires any planting requests, then loads the
// PoC's victim page in a fresh browser context and confirms if injected script
// executed in the target origin and its probe payload carried the visit's
// canary cookie. A PoC with no victim page, or a malformed or
// off-origin victim or planting request, is unconfirmed with a note, not an
// error; a failed victim login is an error (a harness misconfiguration).
func (o *BrowserOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	if poc.Victim == nil {
		return unconfirmed(core.OracleBrowser, "PoC has no victim page to load"), nil
	}
	browser, err := NewBrowser(h.BaseURL(), append(slices.Clone(o.opts), WithLoginHarness(h))...)
	if err != nil {
		return core.Confirmation{}, err
	}
	target, note := browser.checkVictim(*poc.Victim)
	if note != "" {
		return unconfirmed(core.OracleBrowser, note), nil
	}
	if note := checkRequests(h.BaseURL(), poc.Requests); note != "" {
		return unconfirmed(core.OracleBrowser, note), nil
	}
	// Log in before the planting requests, so nothing the PoC does to the
	// account can turn into a spurious login failure.
	sess, err := newVictimSession(ctx, o.victim, h, browser.baseURL)
	if err != nil {
		return core.Confirmation{}, err
	}
	if _, err := fireRequests(ctx, h, poc.Requests); err != nil {
		return core.Confirmation{}, err
	}

	res, err := browser.visit(ctx, target, sess, *poc.Victim)
	if err != nil {
		return core.Confirmation{}, err
	}
	return browserVerdict(res, target), nil
}

// browserVerdict turns a visit's result into the oracle's verdict. It confirms
// only when the probe fired from the target origin and carried the visit's
// canary cookie. The evidence records the victim request as the plain GET of
// target the browser actually sent.
func browserVerdict(res core.BrowserResult, target string) core.Confirmation {
	switch {
	case !res.ScriptExecuted:
		return unconfirmed(core.OracleBrowser, "no injected script executed in the target origin ("+res.Detail+")")
	case !res.CanaryObserved:
		return unconfirmed(core.OracleBrowser, "the probe fired without the visit's "+CanaryCookie+
			" cookie, so it is not proven to be injected script (the page's own code, such as a JSONP callback, can call it): "+
			"use a payload that passes document.cookie, as ProbeJS does ("+res.Detail+")")
	}
	visited := core.HTTPRequest{Method: http.MethodGet, URL: target}
	return core.Confirmation{
		Verdict: core.VerdictConfirmed,
		Evidence: []core.Evidence{{
			Kind: core.OracleBrowser,
			Description: res.Detail + "; the request below is the GET the browser sent " +
				"(the agent's method, body and headers are never sent)",
			Request: &visited,
		}},
	}
}
