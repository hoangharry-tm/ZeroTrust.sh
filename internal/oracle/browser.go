package oracle

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Browser is a headless victim browser used to confirm cross-site scripting. It
// proves that attacker-injected script actually executed — not merely that a
// payload was reflected into the page — and that it executed in the target's own
// origin. It implements [core.VictimBrowser].
//
// How it avoids false positives:
//
//   - It installs a CDP runtime binding whose name carries a per-run random
//     nonce (window.__ztxss_<nonce>). That function exists only because this
//     browser installed it, and it is called only if script runs. A reflected
//     but inert payload, or the nonce merely appearing in the page text, never
//     calls it — so a "same-nonce coincidence" cannot be mistaken for execution.
//   - Every binding call is tied to the V8 execution context that made it, and
//     it counts only if that context's origin equals the target origin. Script
//     running in a cross-origin iframe, or in about:blank, is rejected.
//   - javascript: and data: URLs are refused before navigation: those execute
//     script by definition and would be a self-inflicted false positive, not a
//     vulnerability in the target.
type Browser struct {
	baseURL     string
	origin      string
	binding     string
	nonce       string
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

// WithCanaries sets values whose appearance in a binding-call payload means the
// injected script exfiltrated a secret (the unforgeable XSS-plus-read signal,
// reported as CanaryObserved).
func WithCanaries(canaries []string) BrowserOption {
	return func(b *Browser) { b.canaries = append([]string(nil), canaries...) }
}

// WithNavTimeout bounds how long a single Visit may take.
func WithNavTimeout(d time.Duration) BrowserOption {
	return func(b *Browser) { b.navTimeout = d }
}

// NewBrowser builds a victim browser that resolves visited requests against
// baseURL and verifies script executes in baseURL's origin. baseURL must be
// absolute.
func NewBrowser(baseURL string, opts ...BrowserOption) (*Browser, error) {
	origin, err := originOf(baseURL)
	if err != nil {
		return nil, fmt.Errorf("oracle: browser base URL: %w", err)
	}
	nonce, err := randomToken()
	if err != nil {
		return nil, err
	}
	b := &Browser{
		baseURL:     strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		origin:      origin,
		nonce:       nonce,
		binding:     "__ztxss_" + nonce,
		navTimeout:  15 * time.Second,
		settleDelay: 500 * time.Millisecond,
		execPath:    findChrome(),
	}
	for _, opt := range opts {
		opt(b)
	}
	return b, nil
}

// Visit loads the resolved page in a fresh headless browser context and reports
// whether attacker-injected script executed in the target origin. A non-HTTP(S)
// URL is refused up front (not an infrastructure error, just not confirmable). A
// Go error means the browser could not run the visit at all.
func (b *Browser) Visit(ctx context.Context, req core.HTTPRequest) (core.BrowserResult, error) {
	target, err := resolveURL(b.baseURL, req.URL)
	if err != nil {
		return core.BrowserResult{}, fmt.Errorf("oracle: resolve victim URL: %w", err)
	}
	if !isNavigableScheme(target) {
		return core.BrowserResult{
			Detail: fmt.Sprintf("refused to visit non-HTTP(S) URL %q: javascript:/data: execution is not a target vulnerability", target),
		}, nil
	}

	allocOpts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	allocOpts = append(allocOpts, chromedp.Headless, chromedp.DisableGPU, chromedp.NoSandbox)
	if b.execPath != "" {
		allocOpts = append(allocOpts, chromedp.ExecPath(b.execPath))
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, allocOpts...)
	defer cancelAlloc()
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()
	runCtx, cancelRun := context.WithTimeout(browserCtx, b.navTimeout)
	defer cancelRun()

	var (
		mu       sync.Mutex
		origins  = map[runtime.ExecutionContextID]string{}
		executed bool
		observed bool
		detail   string
	)
	// Subscribe to events before navigating so no binding call is missed. The
	// listener fn must return fast and must not issue commands (chromedp rule),
	// so it only records under the mutex.
	if err := chromedp.Listen(runCtx, func(ev any) {
		switch e := ev.(type) {
		case *runtime.EventExecutionContextCreated:
			if e.Context == nil {
				return
			}
			mu.Lock()
			origins[e.Context.ID] = e.Context.Origin
			mu.Unlock()
		case *runtime.EventBindingCalled:
			if e.Name != b.binding {
				return
			}
			mu.Lock()
			org := origins[e.ExecutionContextID]
			if sameOrigin(org, b.origin) {
				executed = true
				detail = fmt.Sprintf("binding %s called from target origin %s with payload %q",
					b.binding, org, truncateStr(e.Payload, 256))
				if b.payloadCarriesCanary(e.Payload) {
					observed = true
				}
			} else if detail == "" {
				detail = fmt.Sprintf("binding called from non-target origin %q: rejected", org)
			}
			mu.Unlock()
		}
	}); err != nil {
		return core.BrowserResult{}, fmt.Errorf("oracle: attach victim browser listener: %w", err)
	}

	headers := extraHeaders(req.Headers)
	setup := chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		if _, err := cdp.Call(ctx, t, runtime.Enable, cdp.Empty{}); err != nil {
			return err
		}
		// A page-target binding is not installed in cross-origin (out-of-process)
		// iframes, which are separate targets; combined with the origin check
		// below, only script in the target origin can mark execution.
		if _, err := cdp.Call(ctx, t, runtime.AddBinding, runtime.AddBindingParams{Name: b.binding}); err != nil {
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
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return core.BrowserResult{}, fmt.Errorf("oracle: victim browser visit %q: %w", target, err)
	}

	mu.Lock()
	defer mu.Unlock()
	return core.BrowserResult{ScriptExecuted: executed, CanaryObserved: observed, Detail: detail}, nil
}

// payloadCarriesCanary reports whether a binding-call payload contains one of
// the configured canary values.
func (b *Browser) payloadCarriesCanary(payload string) bool {
	for _, c := range b.canaries {
		if c != "" && strings.Contains(payload, c) {
			return true
		}
	}
	return false
}

// resolveURL resolves a PoC request URL (which may be absolute, root-relative,
// or relative) against the sandbox base URL.
func resolveURL(base, ref string) (string, error) {
	r, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "", err
	}
	if r.IsAbs() {
		return r.String(), nil
	}
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	return b.ResolveReference(r).String(), nil
}

// isNavigableScheme reports whether a URL is an http(s) page load. It rejects
// javascript:, data: and everything else.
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

// originOf returns the scheme://host origin of an absolute URL.
func originOf(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("%q is not absolute", raw)
	}
	// u.Host already carries the port when present.
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

// sameOrigin compares a browser-reported origin (e.g. "http://127.0.0.1:8080")
// against the target origin, case-insensitively on scheme and host.
func sameOrigin(got, want string) bool {
	if got == "" || got == "://" {
		return false
	}
	g, err := originOf(got)
	if err != nil {
		return false
	}
	return g == want
}

// extraHeaders converts request headers into CDP's extra-header shape, joining
// multi-valued headers. Used to carry a victim session cookie into the visit.
func extraHeaders(h map[string][]string) network.Headers {
	if len(h) == 0 {
		return nil
	}
	out := network.Headers{}
	for k, vs := range h {
		out[k] = strings.Join(vs, ", ")
	}
	return out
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
// confirms only when the browser observes injected script execute in the target
// origin.
type BrowserOracle struct {
	opts []BrowserOption
}

// NewBrowserOracle builds a browser oracle. The options are applied to the
// victim browser it constructs for each Confirm.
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
// origin. A PoC with no victim page cannot be confirmed by this oracle and is
// unconfirmed, not an error.
func (o *BrowserOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	if poc.Victim == nil {
		return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
	}
	if _, err := fireRequests(ctx, h, poc.Requests); err != nil {
		return core.Confirmation{}, err
	}

	opts := append(append([]BrowserOption(nil), o.opts...), WithCanaries(poc.Expect))
	browser, err := NewBrowser(h.BaseURL(), opts...)
	if err != nil {
		return core.Confirmation{}, err
	}
	res, err := browser.Visit(ctx, *poc.Victim)
	if err != nil {
		return core.Confirmation{}, err
	}
	if !res.ScriptExecuted {
		return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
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
