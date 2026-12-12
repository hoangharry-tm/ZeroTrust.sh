package oracle

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// ProbeBinding is the name of the function the victim browser installs in the
// page through the DevTools protocol. Injected script proves it ran by calling
// window.__zt_xss_probe(data). The name is fixed and public on purpose: an
// exploit is written before any confirmation runs, so the agent has to know it,
// and secrecy would add nothing — the function only exists because the browser
// installed it, and only script executing in the page can call it.
const ProbeBinding = "__zt_xss_probe"

// ProbeJS returns a JavaScript statement to place in an XSS payload. When it
// runs it reports execution to the victim browser, passing document.cookie so
// that a canary planted in a cookie is observed. It needs no quotes or angle
// brackets, so it fits a <script> body, an event-handler attribute or a
// javascript-context injection alike.
func ProbeJS() string {
	return "try{window." + ProbeBinding + "(String(document.cookie))}catch(e){}"
}

// Browser is a headless victim browser used to confirm cross-site scripting. It
// proves that attacker-injected script actually executed — not merely that a
// payload was reflected into the page — and that it executed in the target's own
// origin. It implements [core.VictimBrowser].
//
// How it avoids false positives:
//
//   - It installs a CDP runtime binding, [ProbeBinding]. The function exists
//     only because this browser installed it, and it is called only if script
//     runs. A reflected but inert payload never calls it, however often the name
//     appears in the page text.
//   - Every binding call is tied to the V8 execution context that made it, and
//     it counts only if that context's origin equals the target origin.
//   - javascript:, data: and any URL off the target origin are refused before
//     navigation.
//
// How it stays inside the target, so a payload cannot use it for SSRF or host
// access:
//
//   - It navigates only to the target origin.
//   - All of Chrome's traffic goes through an in-process egress proxy (loopback
//     included) that forwards only plain-HTTP requests to the target origin and
//     refuses everything else, CONNECT tunnels included. Being browser-wide, it
//     also covers popups, new tabs and workers.
//   - As defence in depth, the page's own requests are intercepted through the
//     Fetch domain and failed unless they are to the target origin.
//   - WebRTC is limited to proxied traffic. The proxy carries no UDP, so STUN
//     and ICE cannot reach the host or the LAN. Chrome ignores the
//     --force-webrtc-ip-handling-policy switch, so each visit runs on a fresh
//     temporary profile whose Preferences set webrtc.ip_handling_policy to
//     disable_non_proxied_udp. The profile is deleted afterwards.
//   - The popup blocker and Chrome's sandbox stay on, and DNS prefetching is
//     disabled.
//
// Script dialogs are accepted so an alert() cannot stall the page load.
//
// The victim carries only the agent-supplied Cookie header; every other header
// is dropped (and reported), because a header no real victim's browser would
// send — say a reflected X-Forwarded-Host — is not a victim-side XSS. For the
// same reason [BrowserOracle] refuses a Cookie that carries the probe itself.
// Wave 2 moves the victim session under the oracle's control.
//
// Wave-1 limitation: the browser is a local headless Chrome on the host, so its
// traffic to the target does not pass through the sandbox's logging proxy and
// its isolation rests on the controls above. Wave-2 wiring moves it into the
// attacker container (chromedp's remote allocator), where the sandbox's network
// isolation applies as well.
type Browser struct {
	baseURL     string
	origin      string
	canaries    []string
	execPath    string
	navTimeout  time.Duration
	settleDelay time.Duration
}

var (
	_ core.VictimBrowser = (*Browser)(nil)
	_ core.Oracle        = (*BrowserOracle)(nil)
)

// BrowserOption configures a [Browser] (and, through [NewBrowserOracle], the
// browser oracle).
type BrowserOption func(*Browser)

// WithChromePath sets the Chromium/Chrome executable to drive. When unset the
// browser auto-detects a system install.
func WithChromePath(path string) BrowserOption {
	return func(b *Browser) { b.execPath = path }
}

// WithCanaries sets oracle-planted values whose appearance in a probe payload
// means the injected script read a secret (reported as CanaryObserved). Pass
// tokens the oracle layer minted — never agent-supplied strings.
func WithCanaries(canaries []string) BrowserOption {
	return func(b *Browser) { b.canaries = append([]string(nil), canaries...) }
}

// WithNavTimeout bounds how long a single Visit may take.
func WithNavTimeout(d time.Duration) BrowserOption {
	return func(b *Browser) { b.navTimeout = d }
}

// NewBrowser builds a victim browser that resolves visited requests against
// baseURL and confines itself to baseURL's origin. baseURL must be absolute.
func NewBrowser(baseURL string, opts ...BrowserOption) (*Browser, error) {
	origin, err := originOf(baseURL)
	if err != nil {
		return nil, fmt.Errorf("oracle: browser base URL: %w", err)
	}
	b := &Browser{
		baseURL:     strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		origin:      origin,
		navTimeout:  15 * time.Second,
		settleDelay: 500 * time.Millisecond,
		execPath:    findChrome(),
	}
	for _, opt := range opts {
		opt(b)
	}
	return b, nil
}

// Visit loads the resolved page in a fresh headless browser and reports whether
// injected script executed in the target origin. A victim request that is
// malformed (bad method, header name or value), not http(s), or off the target
// origin is refused with a Detail note and no error. A Go error means the
// browser could not run the visit at all.
func (b *Browser) Visit(ctx context.Context, req core.HTTPRequest) (core.BrowserResult, error) {
	target, err := resolveVictimURL(b.baseURL, b.origin, req.URL)
	if err != nil {
		return core.BrowserResult{Detail: "refused to visit: " + err.Error()}, nil
	}
	if note := checkRequest(b.baseURL, "victim request", req); note != "" {
		return core.BrowserResult{Detail: "refused to visit: " + note}, nil
	}

	rec := newProbeRecorder(b.origin, b.canaries)
	headers, dropped := victimHeaders(req.Headers)
	rec.droppedHeaders(dropped)

	proxy, err := startEgressProxy(ctx, b.origin, rec.egressRefused)
	if err != nil {
		return core.BrowserResult{}, fmt.Errorf("oracle: start victim browser egress proxy: %w", err)
	}
	defer proxy.close()
	// Registered before the allocator's cancel, so it runs after Chrome exits.
	profile, removeProfile, err := newVictimProfile()
	if err != nil {
		return core.BrowserResult{}, fmt.Errorf("oracle: create victim browser profile: %w", err)
	}
	defer removeProfile()

	allocOpts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	allocOpts = append(allocOpts,
		chromedp.Headless,
		// Not chromedp.DisableGPU, which also adds --enable-unsafe-swiftshader.
		chromedp.Flag("disable-gpu", true),
		chromedp.UserDataDir(profile),
		// Undo chromedp defaults that weaken containment: it disables the popup
		// blocker, and adds --no-sandbox when run as root.
		chromedp.Flag("disable-popup-blocking", false),
		chromedp.Flag("no-sandbox", false),
		// Every request, loopback included, goes through the egress proxy.
		chromedp.ProxyServer(proxy.url()),
		chromedp.Flag("proxy-bypass-list", "<-loopback>"),
		chromedp.Flag("dns-prefetch-disable", true),
	)
	if b.execPath != "" {
		allocOpts = append(allocOpts, chromedp.ExecPath(b.execPath))
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, allocOpts...)
	defer cancelAlloc()
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()
	runCtx, cancelRun := context.WithTimeout(browserCtx, b.navTimeout)
	defer cancelRun()

	// Subscribe before navigating so no event is missed. The listener fn must
	// return fast and must not issue commands (chromedp rule); it only records.
	if err := chromedp.Listen(runCtx, rec.handle); err != nil {
		return core.BrowserResult{}, fmt.Errorf("oracle: attach victim browser listener: %w", err)
	}

	setup := chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		// Subscribe to paused requests and dialogs before enabling interception,
		// and answer them off the event loop (commands may not run inside it).
		paused := cdp.Events(ctx, t, fetch.RequestPaused)
		dialogs := cdp.Events(ctx, t, page.JavascriptDialogOpening)
		go func() {
			for ev, err := range paused {
				if err != nil {
					return
				}
				if ev.Request != nil && sameOrigin(ev.Request.URL, b.origin) {
					_, _ = cdp.Call(ctx, t, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: ev.RequestID})
					continue
				}
				if ev.Request != nil {
					rec.blockedRequest(ev.Request.URL)
				}
				_, _ = cdp.Call(ctx, t, fetch.FailRequest, fetch.FailRequestParams{
					RequestID: ev.RequestID, ErrorReason: network.ErrorReasonBlockedByClient,
				})
			}
		}()
		go func() {
			for _, err := range dialogs {
				if err != nil {
					return
				}
				_, _ = cdp.Call(ctx, t, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
			}
		}()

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
		if len(headers) > 0 {
			if _, err := cdp.Call(ctx, t, network.Enable, network.EnableParams{}); err != nil {
				return err
			}
			if _, err := cdp.Call(ctx, t, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: headers}); err != nil {
				return err
			}
		}
		return nil
	})

	err = chromedp.Do(runCtx, setup, chromedp.Navigate(target), chromedp.Sleep(b.settleDelay))
	var loadErr *chromedp.LoadError
	switch {
	case err == nil, errors.Is(err, context.DeadlineExceeded):
		// Timing out just means nothing (more) happened in time.
	case errors.As(err, &loadErr) && strings.Contains(loadErr.ErrorText, "ERR_BLOCKED_BY_CLIENT"):
		// Our own interception stopped the page load (e.g. an off-origin
		// redirect): not confirmable, but not an infrastructure failure.
	default:
		return core.BrowserResult{}, fmt.Errorf("oracle: victim browser visit %q: %w", target, err)
	}
	return rec.result(), nil
}

// probeRecorder turns CDP events into a browser verdict. It is kept apart from
// the browser plumbing so the origin rules can be tested without Chrome. Safe
// for concurrent use.
type probeRecorder struct {
	origin   string
	canaries []string

	mu       sync.Mutex
	contexts map[runtime.ExecutionContextID]string
	executed bool
	observed bool
	detail   string
	blocked  []string // off-origin requests the page made, failed by Fetch
	refused  []string // requests the egress proxy refused, from any target
	dropped  []string
}

func newProbeRecorder(origin string, canaries []string) *probeRecorder {
	return &probeRecorder{origin: origin, canaries: canaries, contexts: map[runtime.ExecutionContextID]string{}}
}

// handle is the chromedp.Listen callback.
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
// whose origin is known and equals the target origin.
func (r *probeRecorder) bindingCalled(name, payload string, id runtime.ExecutionContextID) {
	if name != ProbeBinding {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	org, known := r.contexts[id]
	if !known || !sameOrigin(org, r.origin) {
		if !r.executed {
			r.detail = fmt.Sprintf("probe called from non-target or unknown origin %q: rejected", org)
		}
		return
	}
	r.executed = true
	r.detail = fmt.Sprintf("probe called from target origin %s with payload %q", org, truncateStr(payload, 256))
	for _, c := range r.canaries {
		if c != "" && strings.Contains(payload, c) {
			r.observed = true
		}
	}
}

// blockedRequest records an off-origin request of the page, failed through the
// Fetch domain.
func (r *probeRecorder) blockedRequest(u string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocked = append(r.blocked, truncateStr(u, 128))
}

// egressRefused records a request the egress proxy refused.
func (r *probeRecorder) egressRefused(u string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refused = append(r.refused, truncateStr(u, 128))
}

// droppedHeaders records the victim-request headers that were not sent.
func (r *probeRecorder) droppedHeaders(names []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropped = append(r.dropped, names...)
}

func (r *probeRecorder) result() core.BrowserResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	var notes []string
	if r.detail != "" {
		notes = append(notes, r.detail)
	}
	if len(r.blocked) > 0 {
		notes = append(notes, fmt.Sprintf("blocked %d off-origin page request(s), first %q", len(r.blocked), r.blocked[0]))
	}
	if len(r.refused) > 0 {
		// The proxy is browser-wide, so it also sees Chrome's own background
		// requests, not only what the page or its popups and workers asked for.
		notes = append(notes, fmt.Sprintf("egress proxy refused %d request(s), first %q (possibly Chrome-internal)", len(r.refused), r.refused[0]))
	}
	if len(r.dropped) > 0 {
		notes = append(notes, "dropped agent-supplied victim headers (only Cookie is sent): "+strings.Join(r.dropped, ", "))
	}
	return core.BrowserResult{ScriptExecuted: r.executed, CanaryObserved: r.observed, Detail: strings.Join(notes, "; ")}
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

// victimHeaders keeps only the Cookie header of an agent-supplied victim request
// (a stand-in for the victim's session) in CDP's extra-header shape, and returns
// the sorted names of every other header, which are dropped: a header no real
// victim's browser would send must not be able to carry the payload.
func victimHeaders(h map[string][]string) (network.Headers, []string) {
	var (
		out     network.Headers
		dropped []string
	)
	for name, values := range h {
		if http.CanonicalHeaderKey(name) != "Cookie" {
			dropped = append(dropped, name)
			continue
		}
		if out == nil {
			out = network.Headers{}
		}
		out["Cookie"] = strings.Join(values, "; ")
	}
	sort.Strings(dropped)
	return out, dropped
}

// cookieCarriesProbe reports whether an agent-supplied Cookie header carries the
// XSS probe: the binding name (also when split by punctuation, as in
// '__zt_'+'xss_probe') or a run of [ProbeJS], under the encodings the
// reflection guard undoes. A page that reflects such a cookie is self-XSS:
// a real victim's browser never carries a cookie the attacker chose. It is a
// heuristic backstop until Wave 2 makes the oracle own the victim session.
func cookieCarriesProbe(headers map[string][]string) bool {
	binding := alnumOnly(strings.ToLower(ProbeBinding))
	runs := tokenRuns(strings.ToLower(ProbeJS()))
	for name, values := range headers {
		if http.CanonicalHeaderKey(name) != "Cookie" {
			continue
		}
		for _, v := range values {
			for _, form := range decodedForms(v) {
				if strings.Contains(alnumOnly(form), binding) {
					return true
				}
				for _, run := range runs {
					if strings.Contains(form, run) {
						return true
					}
				}
			}
		}
	}
	return false
}

// alnumOnly keeps only the ASCII letters and digits of s.
func alnumOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// victimProfilePrefs is the Preferences file of a victim browser profile. Chrome
// honours the WebRTC IP-handling policy only as a profile preference (or
// enterprise policy), not through its command-line switch. With an HTTP proxy
// that cannot carry UDP, disable_non_proxied_udp leaves WebRTC no path at all.
const victimProfilePrefs = `{"webrtc":{"ip_handling_policy":"disable_non_proxied_udp"}}`

// newVictimProfile creates a fresh temporary Chrome user-data directory whose
// default profile carries victimProfilePrefs, and returns it with a function
// that deletes it. Chrome helper processes (the crashpad handler) can still
// write into the directory briefly after the browser exits, so the remover
// retries for a few seconds, as chromedp does for the profiles it creates.
func newVictimProfile() (dir string, remove func(), err error) {
	dir, err = os.MkdirTemp("", "zt-victim-")
	if err != nil {
		return "", nil, err
	}
	remove = func() {
		deadline := time.Now().Add(5 * time.Second)
		for os.RemoveAll(dir) != nil && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	}
	def := filepath.Join(dir, "Default")
	if err := os.Mkdir(def, 0o700); err != nil {
		remove()
		return "", nil, err
	}
	if err := os.WriteFile(filepath.Join(def, "Preferences"), []byte(victimProfilePrefs), 0o600); err != nil {
		remove()
		return "", nil, err
	}
	return dir, remove, nil
}

// truncateStr caps a string at n bytes for logging.
func truncateStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// chromeNames are the executable names a system Chromium/Chrome install uses.
var chromeNames = []string{
	"headless-shell", "chromium", "chromium-browser",
	"google-chrome", "google-chrome-stable", "chrome",
}

// chromeAppPaths are well-known macOS application bundle locations.
var chromeAppPaths = []string{
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	"/Applications/Chromium.app/Contents/MacOS/Chromium",
}

// findChrome locates a system Chromium/Chrome executable, returning "" if none
// is found. Callers gate the headless browser on a non-empty result.
func findChrome() string {
	for _, name := range chromeNames {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	for _, path := range chromeAppPaths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

// BrowserOracle confirms XSS using a victim [Browser]. For stored XSS it first
// replays the PoC's planting requests through the harness, then loads the victim
// page; for reflected XSS the payload is already in the victim request. It
// confirms only when the browser observes injected script (calling
// [ProbeBinding], e.g. via [ProbeJS]) execute in the target origin.
type BrowserOracle struct {
	opts []BrowserOption
}

// NewBrowserOracle builds a browser oracle. The options are applied to the
// victim browser it constructs for each Confirm; pass WithCanaries with
// oracle-minted tokens to have CanaryObserved reported.
func NewBrowserOracle(opts ...BrowserOption) *BrowserOracle {
	return &BrowserOracle{opts: append([]BrowserOption(nil), opts...)}
}

// Kind identifies this as the browser oracle.
func (o *BrowserOracle) Kind() core.OracleKind { return core.OracleBrowser }

// Seed plants nothing: XSS confirmation needs no server-side secret, only a
// victim browser.
func (o *BrowserOracle) Seed(_ context.Context, _ core.Harness) ([]core.Canary, error) {
	return nil, nil
}

// Confirm fires any planting requests, then loads the PoC's victim page in the
// headless browser and confirms if injected script executed in the target
// origin. A PoC with no victim page, a malformed or off-origin victim request, a
// victim Cookie carrying the probe (self-XSS), or a malformed planting request
// is unconfirmed with a note, not an error.
func (o *BrowserOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	if poc.Victim == nil {
		return unconfirmed(core.OracleBrowser, "PoC has no victim page to load"), nil
	}
	browser, err := NewBrowser(h.BaseURL(), o.opts...)
	if err != nil {
		return core.Confirmation{}, err
	}
	if _, err := resolveVictimURL(browser.baseURL, browser.origin, poc.Victim.URL); err != nil {
		return unconfirmed(core.OracleBrowser, err.Error()), nil
	}
	if note := checkRequest(h.BaseURL(), "victim request", *poc.Victim); note != "" {
		return unconfirmed(core.OracleBrowser, note), nil
	}
	if cookieCarriesProbe(poc.Victim.Headers) {
		return unconfirmed(core.OracleBrowser, "victim Cookie carries the XSS probe: a real victim's browser never sends an attacker-chosen cookie, so its reflection is self-XSS"), nil
	}
	if note := checkRequests(h.BaseURL(), poc.Requests); note != "" {
		return unconfirmed(core.OracleBrowser, note), nil
	}
	if _, err := fireRequests(ctx, h, poc.Requests); err != nil {
		return core.Confirmation{}, err
	}

	res, err := browser.Visit(ctx, *poc.Victim)
	if err != nil {
		return core.Confirmation{}, err
	}
	if !res.ScriptExecuted {
		return unconfirmed(core.OracleBrowser, "no injected script executed in the target origin ("+res.Detail+")"), nil
	}
	victim := *poc.Victim
	return core.Confirmation{
		Verdict: core.VerdictConfirmed,
		Evidence: []core.Evidence{{
			Kind:        core.OracleBrowser,
			Description: res.Detail,
			Request:     &victim,
		}},
	}, nil
}
