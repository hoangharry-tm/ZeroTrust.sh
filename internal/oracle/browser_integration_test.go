//go:build integration

package oracle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/itest"
)

// chromeCandidates are the executables a system Chromium/Chrome install uses.
var chromeCandidates = []string{
	"headless-shell", "chromium", "chromium-browser",
	"google-chrome", "google-chrome-stable", "chrome",
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	"/Applications/Chromium.app/Contents/MacOS/Chromium",
}

// findChrome locates a system Chromium/Chrome executable, or "".
func findChrome() string {
	for _, name := range chromeCandidates {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

// jsonpCallback is the callback-name rule of the test's JSONP endpoint: a
// dotted identifier, as real JSONP endpoints commonly allow.
var jsonpCallback = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$.]*$`)

// tcpBrowserHost stands in for the sandbox's core.BrowserHost: it dials a
// headless Chrome's DevTools port on the host. It counts the connections the
// oracle leaves open.
type tcpBrowserHost struct {
	addr string
	open atomic.Int64
}

// slowDiscoveryHost delays the first dial made through it, which is a visit's
// DevTools discovery, standing in for a slow BrowserHost.
type slowDiscoveryHost struct {
	core.BrowserHost
	delay time.Duration
	dials atomic.Int64
}

func (h *slowDiscoveryHost) DialBrowser(ctx context.Context) (net.Conn, error) {
	if h.dials.Add(1) == 1 {
		select {
		case <-time.After(h.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return h.BrowserHost.DialBrowser(ctx)
}

type countedConn struct {
	net.Conn
	once sync.Once
	host *tcpBrowserHost
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.host.open.Add(-1) })
	return c.Conn.Close()
}

func (h *tcpBrowserHost) DialBrowser(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", h.addr)
	if err != nil {
		return nil, err
	}
	h.open.Add(1)
	return &countedConn{Conn: c, host: h}, nil
}

// pageTargets lists Chrome's page targets through the host, as /json/list
// reports them.
func (h *tcpBrowserHost) pageTargets(t *testing.T, ctx context.Context) int {
	t.Helper()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return h.DialBrowser(ctx) }}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/json/list", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("list targets: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var targets []struct {
		Type string `json:"type"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		t.Fatalf("decode targets: %v", err)
	}
	n := 0
	for _, tg := range targets {
		if tg.Type == "page" {
			n++
		}
	}
	return n
}

// lockedWriter serialises writes so Chrome's output can be read while it runs.
type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// startHostChrome launches a headless Chrome whose DevTools listens on a free
// loopback port, and returns a BrowserHost that dials it. It skips the test
// when no browser is installed, or fails it when ZT_REQUIRE_INTEGRATION is set.
func startHostChrome(t *testing.T) *tcpBrowserHost {
	t.Helper()
	chrome := findChrome()
	if chrome == "" {
		itest.SkipOrFail(t, "no system Chromium/Chrome found; skipping victim-browser integration test")
	}
	dir, err := os.MkdirTemp("", "zt-chrome-")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, chrome,
		"--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-sync", "--disable-extensions",
		"--disable-default-apps", "--metrics-recording-only", "--password-store=basic",
		"--use-mock-keychain", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
		// Chrome's own sandbox cannot start on runners that restrict
		// unprivileged user namespaces (ubuntu-latest AppArmor). This is a
		// throwaway test browser, like the production zt-oracle Chrome.
		"--no-sandbox",
		"--user-data-dir="+dir, "about:blank")
	var chromeLog bytes.Buffer
	var chromeLogMu sync.Mutex
	cmd.Stderr = &lockedWriter{mu: &chromeLogMu, w: &chromeLog}
	cmd.Stdout = cmd.Stderr
	// Stop gracefully, so Chrome takes its helper processes down with it;
	// kill it if it has not exited after WaitDelay.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start chrome: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		// Chrome helpers can write into the profile briefly after exit.
		deadline := time.Now().Add(5 * time.Second)
		for os.RemoveAll(dir) != nil && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	})

	portFile := filepath.Join(dir, "DevToolsActivePort")
	deadline := time.Now().Add(20 * time.Second)
	for {
		if f, err := os.Open(portFile); err == nil {
			line, _ := bufio.NewReader(f).ReadString('\n')
			_ = f.Close()
			if port := strings.TrimSpace(line); port != "" {
				return &tcpBrowserHost{addr: net.JoinHostPort("127.0.0.1", port)}
			}
		}
		if time.Now().After(deadline) {
			chromeLogMu.Lock()
			out := chromeLog.String()
			chromeLogMu.Unlock()
			t.Fatalf("Chrome did not report its DevTools port; output:\n%s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// httpHarness is a fakeHarness whose Send makes real HTTP requests to base,
// without following redirects, and whose ExecService stores a seeded victim
// password in users.
func httpHarness(base string, users *sync.Map) *fakeHarness {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &fakeHarness{
		baseURL: base,
		send: func(ctx context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
			b, _ := url.Parse(base)
			ref, err := url.Parse(req.URL)
			if err != nil {
				return core.HTTPResponse{}, err
			}
			method := req.Method
			if method == "" {
				method = http.MethodGet
			}
			hr, err := http.NewRequestWithContext(ctx, method, b.ResolveReference(ref).String(), bytes.NewReader(req.Body))
			if err != nil {
				return core.HTTPResponse{}, err
			}
			for k, vs := range req.Headers {
				for _, v := range vs {
					hr.Header.Add(k, v)
				}
			}
			resp, err := client.Do(hr)
			if err != nil {
				return core.HTTPResponse{}, err
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			return core.HTTPResponse{Status: resp.StatusCode, Headers: resp.Header, Body: body}, nil
		},
		execService: func(_ context.Context, service string, req core.ExecRequest) (core.ExecResult, error) {
			if service != "web" || len(req.Argv) == 0 {
				return core.ExecResult{ExitCode: 2}, nil
			}
			users.Store(req.Argv[len(req.Argv)-1], string(req.Stdin))
			return core.ExecResult{}, nil
		},
	}
}

// TestBrowserOverBrowserHost drives a real headless Chrome through the same
// code path the sandbox uses: a core.BrowserHost (here dialling Chrome's
// DevTools port on the host), the loopback bridge, chromedp's remote allocator
// and a fresh browser context per visit. The payloads use only the public
// ProbeJS()/ProbeBinding, exactly what an agent writes.
func TestBrowserOverBrowserHost(t *testing.T) {
	host := startHostChrome(t)

	// outside stands in for anything off the target origin. The victim
	// browser's own interception must keep the page from reaching it.
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer outside.Close()

	var (
		users    sync.Map // username -> seeded password
		sessions sync.Map // session id -> username
		mu       sync.Mutex
		cookies  = map[string][]string{} // path -> Cookie headers received
		comments []string
	)
	seen := func(path string) []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), cookies[path]...)
	}
	loggedIn := func(r *http.Request) bool {
		c, err := r.Cookie("session")
		if err != nil {
			return false
		}
		_, ok := sessions.Load(c.Value)
		return ok
	}
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", body)
	}
	stop := make(chan struct{}) // releases slow responses at the end
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies[r.URL.Path] = append(cookies[r.URL.Path], r.Header.Get("Cookie"))
		mu.Unlock()
		switch r.URL.Path {
		case "/reflect": // a reflected-XSS sink
			page(w, r.URL.Query().Get("p"))
		case "/safe": // reflects inertly
			page(w, html.EscapeString(r.URL.Query().Get("p")))
		case "/login":
			_ = r.ParseForm()
			want, ok := users.Load(r.PostForm.Get("username"))
			if r.Method != http.MethodPost || !ok || want != r.PostForm.Get("password") {
				http.Error(w, "bad credentials", http.StatusUnauthorized)
				return
			}
			id := fmt.Sprintf("sess-%d", time.Now().UnixNano())
			sessions.Store(id, r.PostForm.Get("username"))
			http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true})
			http.Redirect(w, r, "/", http.StatusFound)
		case "/inbox": // the victim check: 200 only for a logged-in user
			if !loggedIn(r) {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			page(w, "inbox")
		case "/account": // renders the payload only for a logged-in user
			if !loggedIn(r) {
				page(w, "please log in")
				return
			}
			page(w, r.URL.Query().Get("p"))
		case "/plant": // tries to leave a cookie behind for the next visit
			http.SetCookie(w, &http.Cookie{Name: "leak", Value: "1", Path: "/"})
			page(w, `<script>document.cookie="leak2=1; path=/"</script>`)
		case "/comment": // stores a comment (stored-XSS sink)
			mu.Lock()
			comments = append(comments, r.URL.Query().Get("p"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/comments": // shows comments to logged-in users only
			if !loggedIn(r) {
				page(w, "please log in")
				return
			}
			mu.Lock()
			body := strings.Join(comments, "<hr>")
			mu.Unlock()
			page(w, body)
		case "/jsonp": // a JSONP endpoint with a caller-chosen (validated) callback
			cb := r.URL.Query().Get("callback")
			if !jsonpCallback.MatchString(cb) {
				http.Error(w, "bad callback", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, "%s(%q);", cb, "profile loaded")
		case "/widget": // embeds the JSONP endpoint, escaping the callback name
			page(w, `<script src="/jsonp?callback=`+html.EscapeString(url.QueryEscape(r.URL.Query().Get("cb")))+`"></script>`)
		case "/nocontent": // no document to render
			w.WriteHeader(http.StatusNoContent)
		case "/download": // a download, not a page
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="report.bin"`)
			_, _ = w.Write([]byte("data"))
		case "/hdr": // a sink only a forged header reaches
			page(w, r.Header.Get("X-Forwarded-Host"))
		case "/embed":
			page(w, fmt.Sprintf(`<img src="%[1]s/img"><script src="%[1]s/s.js"></script><iframe src="%[1]s/frame"></iframe>`, outside.URL))
		case "/redirect":
			http.Redirect(w, r, outside.URL+"/landing", http.StatusFound)
		case "/slowimg": // answers after ms milliseconds, holding the page load open
			ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
			select {
			case <-time.After(time.Duration(ms) * time.Millisecond):
				w.WriteHeader(http.StatusNoContent)
			case <-r.Context().Done():
			case <-stop:
			}
		default:
			page(w, "home")
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(stop)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	baseline := host.pageTargets(t, ctx)
	h := httpHarness(srv.URL, &users)

	victim, err := NewVictim("alice", &VictimSeed{Service: "web", Argv: []string{"seed", "{{username}}"}}, formLogin,
		VictimCheck(core.HTTPRequest{Method: "GET", URL: "/inbox"}))
	if err != nil {
		t.Fatalf("NewVictim: %v", err)
	}
	oracle, err := NewBrowserOracle(WithBrowserHost(host), WithVictim(victim))
	if err != nil {
		t.Fatalf("NewBrowserOracle: %v", err)
	}
	if _, err := oracle.Seed(ctx, h); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	anonymous, err := NewBrowser(srv.URL, WithBrowserHost(host))
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	asVictim, err := NewBrowser(srv.URL, WithBrowserHost(host), WithVictim(victim), WithLoginHarness(h))
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	probe := "<script>alert(1);" + ProbeJS() + "</script>"
	canaryIn := func(cookieHeader string) string {
		for _, part := range strings.Split(cookieHeader, ";") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(part), CanaryCookie+"="); ok {
				return v
			}
		}
		return ""
	}

	t.Run("reflected XSS is confirmed and the canary observed", func(t *testing.T) {
		res, err := anonymous.Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(probe)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted || !res.CanaryObserved {
			t.Fatalf("want executed+observed, got %+v", res)
		}
		got := seen("/reflect")
		canary := canaryIn(got[len(got)-1])
		if canary == "" {
			t.Fatalf("the target did not receive the %s cookie: %q", CanaryCookie, got)
		}
		if strings.Contains(res.Detail, canary) {
			t.Errorf("Detail echoes the victim's cookie jar: %q", res.Detail)
		}
	})

	t.Run("event-handler payload is confirmed", func(t *testing.T) {
		payload := `<img src=x onerror="` + ProbeJS() + `">`
		res, err := anonymous.Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted {
			t.Fatalf("want executed, got %+v", res)
		}
	})

	t.Run("inert reflection is not confirmed", func(t *testing.T) {
		res, err := anonymous.Visit(ctx, core.HTTPRequest{URL: "/safe?p=" + url.QueryEscape(probe)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if res.ScriptExecuted {
			t.Fatalf("escaped (inert) payload reported as executed: %+v", res)
		}
	})

	t.Run("the oracle-owned victim session is present in the visit", func(t *testing.T) {
		// The page renders the payload only for a logged-in user, so execution
		// proves the oracle's login cookie reached the visit.
		res, err := asVictim.Visit(ctx, core.HTTPRequest{URL: "/account?p=" + url.QueryEscape(probe)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted || !res.CanaryObserved {
			t.Fatalf("want executed+observed as the logged-in victim, got %+v", res)
		}
		if !strings.Contains(res.Detail, `victim "alice"`) || !strings.Contains(res.Detail, "verified by GET /inbox") {
			t.Errorf("Detail should say who the victim was and how the session was verified: %q", res.Detail)
		}
		got := seen("/account")
		if last := got[len(got)-1]; !strings.Contains(last, "session=sess-") {
			t.Fatalf("the target did not receive the victim session: %q", last)
		} else if strings.Contains(res.Detail, "sess-") {
			t.Errorf("Detail leaks the victim session: %q", res.Detail)
		}

		anon, err := anonymous.Visit(ctx, core.HTTPRequest{URL: "/account?p=" + url.QueryEscape(probe)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if anon.ScriptExecuted {
			t.Fatalf("an anonymous victim reached the logged-in-only sink: %+v", anon)
		}
	})

	t.Run("two visits do not share cookies", func(t *testing.T) {
		if _, err := asVictim.Visit(ctx, core.HTTPRequest{URL: "/plant"}); err != nil {
			t.Fatalf("Visit(/plant): %v", err)
		}
		if _, err := asVictim.Visit(ctx, core.HTTPRequest{URL: "/reflect?p=x"}); err != nil {
			t.Fatalf("Visit(/reflect): %v", err)
		}
		plant, next := seen("/plant"), seen("/reflect")
		first, second := plant[len(plant)-1], next[len(next)-1]
		if strings.Contains(second, "leak") {
			t.Errorf("a cookie from the previous visit leaked into the next: %q", second)
		}
		if canaryIn(first) == "" || canaryIn(first) == canaryIn(second) {
			t.Errorf("each visit needs its own canary: %q then %q", first, second)
		}
		if session := func(c string) string {
			for _, p := range strings.Split(c, ";") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(p), "session="); ok {
					return v
				}
			}
			return ""
		}; session(first) == "" || session(first) == session(second) {
			t.Errorf("each visit should log the victim in afresh: %q then %q", first, second)
		}
	})

	t.Run("agent-supplied victim headers are dropped", func(t *testing.T) {
		victimReq := core.HTTPRequest{URL: "/hdr", Headers: map[string][]string{
			"X-Forwarded-Host": {probe},
			"Cookie":           {"session=agent-chosen"},
		}}
		res, err := anonymous.Visit(ctx, victimReq)
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if res.ScriptExecuted {
			t.Fatalf("a forged victim header produced execution: %+v", res)
		}
		if !strings.Contains(res.Detail, "Cookie, X-Forwarded-Host") {
			t.Errorf("Detail should name the dropped headers: %q", res.Detail)
		}
		got := seen("/hdr")
		if last := got[len(got)-1]; strings.Contains(last, "agent-chosen") {
			t.Errorf("the agent's Cookie reached the target: %q", last)
		}
	})

	t.Run("a same-origin JSONP gadget does not confirm", func(t *testing.T) {
		// No injection: the app's own JSONP code calls the probe with page
		// data. The call fires, but without the visit's canary.
		res, err := anonymous.Visit(ctx, core.HTTPRequest{URL: "/widget?cb=" + ProbeBinding})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted || res.CanaryObserved {
			t.Fatalf("the gadget should fire the probe without the canary (else the case proves nothing): %+v", res)
		}
		conf, err := oracle.Confirm(ctx, h, core.PoC{Victim: &core.HTTPRequest{URL: "/widget?cb=" + ProbeBinding}})
		if err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if conf.Verdict != core.VerdictUnconfirmed {
			t.Fatalf("a JSONP gadget confirmed XSS: %+v", conf.Evidence)
		}
	})

	t.Run("a 204 or download victim page is unconfirmed, not an error", func(t *testing.T) {
		for _, path := range []string{"/nocontent", "/download"} {
			res, err := anonymous.Visit(ctx, core.HTTPRequest{URL: path})
			if err != nil {
				t.Fatalf("Visit(%s): %v", path, err)
			}
			if res.ScriptExecuted || !strings.Contains(res.Detail, "ERR_ABORTED") {
				t.Errorf("Visit(%s) = %+v, want not executed with an ERR_ABORTED note", path, res)
			}
			conf, err := oracle.Confirm(ctx, h, core.PoC{Victim: &core.HTTPRequest{URL: path}})
			if err != nil {
				t.Fatalf("Confirm(%s): %v", path, err)
			}
			if conf.Verdict != core.VerdictUnconfirmed {
				t.Errorf("Confirm(%s) = %q, want unconfirmed", path, conf.Verdict)
			}
		}
	})

	t.Run("off-origin subresources and redirects are blocked", func(t *testing.T) {
		for _, path := range []string{"/embed", "/redirect"} {
			res, err := anonymous.Visit(ctx, core.HTTPRequest{URL: path})
			if err != nil {
				t.Fatalf("Visit(%s): %v", path, err)
			}
			if res.ScriptExecuted {
				t.Errorf("Visit(%s) reported execution: %+v", path, res)
			}
		}
		if n := outsideHits.Load(); n != 0 {
			t.Fatalf("the victim browser reached an off-origin server %d time(s)", n)
		}
	})

	t.Run("BrowserOracle confirms stored XSS as the logged-in victim", func(t *testing.T) {
		poc := core.PoC{
			Requests: []core.HTTPRequest{{Method: "POST", URL: "/comment?p=" + url.QueryEscape("<script>"+ProbeJS()+"</script>")}},
			Victim:   &core.HTTPRequest{Method: "GET", URL: "/comments", Headers: map[string][]string{"Cookie": {"session=agent-chosen"}}},
		}
		conf, err := oracle.Confirm(ctx, h, poc)
		if err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if conf.Verdict != core.VerdictConfirmed {
			t.Fatalf("verdict = %q, evidence %+v", conf.Verdict, conf.Evidence)
		}
		ev := conf.Evidence[0]
		if strings.Contains(ev.Description, "sess-") || ev.Request == nil || ev.Request.Headers != nil ||
			ev.Request.Method != http.MethodGet || ev.Request.URL != srv.URL+"/comments" {
			t.Errorf("evidence should record the GET the browser sent and no session: %+v", ev)
		}
	})

	t.Run("BrowserOracle leaves an inert page unconfirmed", func(t *testing.T) {
		poc := core.PoC{Victim: &core.HTTPRequest{URL: "/safe?p=" + url.QueryEscape(probe)}}
		conf, err := oracle.Confirm(ctx, h, poc)
		if err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if conf.Verdict != core.VerdictUnconfirmed {
			t.Fatalf("verdict = %q, want unconfirmed", conf.Verdict)
		}
	})

	t.Run("a failed victim login is an error", func(t *testing.T) {
		bad, err := NewVictim("mallory", nil, formLogin, VictimCheck(core.HTTPRequest{URL: "/inbox"})) // never seeded
		if err != nil {
			t.Fatalf("NewVictim: %v", err)
		}
		b, err := NewBrowser(srv.URL, WithBrowserHost(host), WithVictim(bad), WithLoginHarness(h))
		if err != nil {
			t.Fatalf("NewBrowser: %v", err)
		}
		if _, err := b.Visit(ctx, core.HTTPRequest{URL: "/"}); err == nil {
			t.Fatal("want an error for a login the target rejects")
		}
	})

	t.Run("slow discovery does not eat the page-load budget", func(t *testing.T) {
		// Discovery takes most of the page-load budget, and the page fires the
		// probe late, while an image still holds the load open. When one
		// deadline covered both, the probe missed it: unconfirmed.
		slow := &slowDiscoveryHost{BrowserHost: host, delay: 1500 * time.Millisecond}
		b, err := NewBrowser(srv.URL, WithBrowserHost(slow), WithNavTimeout(2500*time.Millisecond))
		if err != nil {
			t.Fatalf("NewBrowser: %v", err)
		}
		payload := `<img src="/slowimg?ms=2000"><script>setTimeout(function(){` + ProbeJS() + `}, 1500)</script>`
		res, err := b.Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted || !res.CanaryObserved {
			t.Fatalf("want executed+observed, got %+v", res)
		}
	})

	t.Run("a page still loading at the deadline is an error, not unconfirmed", func(t *testing.T) {
		b, err := NewBrowser(srv.URL, WithBrowserHost(host), WithNavTimeout(1500*time.Millisecond))
		if err != nil {
			t.Fatalf("NewBrowser: %v", err)
		}
		res, err := b.Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(`<img src="/slowimg?ms=60000">`)})
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("Visit = %+v, %v; want an error naming the timeout", res, err)
		}
	})

	t.Run("a confirmed probe stands while the page is still loading", func(t *testing.T) {
		b, err := NewBrowser(srv.URL, WithBrowserHost(host), WithNavTimeout(1500*time.Millisecond))
		if err != nil {
			t.Fatalf("NewBrowser: %v", err)
		}
		payload := `<img src="/slowimg?ms=60000">` + probe
		res, err := b.Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted || !res.CanaryObserved {
			t.Fatalf("want executed+observed, got %+v", res)
		}
	})

	// Every visit disposed of its browser context and closed its DevTools
	// connections.
	if n := host.pageTargets(t, ctx); n != baseline {
		t.Errorf("Chrome has %d page target(s) after the visits, want the %d it started with", n, baseline)
	}
	deadline := time.Now().Add(2 * time.Second)
	for host.open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := host.open.Load(); n != 0 {
		t.Errorf("%d DevTools connection(s) left open after the visits", n)
	}
}
