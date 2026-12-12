//go:build integration

package oracle

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestBrowserDetectsRealXSS drives a real headless Chromium against pages that
// do and do not execute injected script. It needs a system Chromium/Chrome and
// is gated behind the `integration` build tag; it skips cleanly when no browser
// is available (nothing is installed system-wide by this test).
//
// The payloads use only the public ProbeJS()/ProbeBinding — exactly what an
// agent writes before any confirmation runs — never the browser's internals.
func TestBrowserDetectsRealXSS(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no system Chromium/Chrome found; skipping victim-browser integration test")
	}

	// outside stands in for anything off the target origin (cloud metadata, a
	// host service, the internet). The victim browser must never reach it.
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer outside.Close()

	const canary = "canary-7a3f"
	mux := http.NewServeMux()
	// /reflect echoes p into the page unescaped (a real reflected-XSS sink) and
	// sets a session cookie holding a canary.
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: canary})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", r.URL.Query().Get("p"))
	})
	// /safe echoes p HTML-escaped: the payload appears as page text, never runs.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", html.EscapeString(r.URL.Query().Get("p")))
	})
	// /embed pulls subresources from off the target origin.
	mux.HandleFunc("/embed", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><img src="%[1]s/img"><script src="%[1]s/s.js"></script><iframe src="%[1]s/frame"></iframe></body></html>`, outside.URL)
	})
	// /redirect bounces the victim off the target origin.
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/landing", http.StatusFound)
	})
	// /hdr reflects X-Forwarded-Host unescaped, a sink only a forged header
	// reaches, and records the Cookie it was sent.
	var gotCookie atomic.Value
	mux.HandleFunc("/hdr", func(w http.ResponseWriter, r *http.Request) {
		gotCookie.Store(r.Header.Get("Cookie"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", r.Header.Get("X-Forwarded-Host"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	newBrowser := func(t *testing.T) *Browser {
		t.Helper()
		b, err := NewBrowser(srv.URL, WithChromePath(chrome), WithCanaries([]string{canary}))
		if err != nil {
			t.Fatalf("NewBrowser: %v", err)
		}
		return b
	}

	t.Run("probe payload with alert is confirmed and canary observed", func(t *testing.T) {
		payload := "<script>alert(1);" + ProbeJS() + "</script>"
		res, err := newBrowser(t).Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted || !res.CanaryObserved {
			t.Fatalf("want executed+observed, got %+v", res)
		}
	})

	t.Run("event-handler payload is confirmed", func(t *testing.T) {
		payload := `<img src=x onerror="` + ProbeJS() + `">`
		res, err := newBrowser(t).Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted {
			t.Fatalf("want executed, got %+v", res)
		}
	})

	t.Run("reflected but inert payload is not confirmed", func(t *testing.T) {
		payload := "<script>" + ProbeJS() + "</script>"
		res, err := newBrowser(t).Visit(ctx, core.HTTPRequest{URL: "/safe?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if res.ScriptExecuted {
			t.Fatalf("escaped (inert) payload reported as executed: %+v", res)
		}
	})

	t.Run("off-origin subresources and redirects are blocked", func(t *testing.T) {
		for _, path := range []string{"/embed", "/redirect"} {
			res, err := newBrowser(t).Visit(ctx, core.HTTPRequest{URL: path})
			if err != nil {
				t.Fatalf("Visit(%s): %v", path, err)
			}
			if res.ScriptExecuted {
				t.Errorf("Visit(%s) reported execution: %+v", path, res)
			}
		}
		if n := outsideHits.Load(); n != 0 {
			t.Fatalf("victim browser reached an off-origin server %d time(s)", n)
		}
	})

	t.Run("only the Cookie victim header is sent", func(t *testing.T) {
		victim := core.HTTPRequest{URL: "/hdr", Headers: map[string][]string{
			"X-Forwarded-Host": {"<script>" + ProbeJS() + "</script>"},
			"Cookie":           {"session=victim"},
		}}
		res, err := newBrowser(t).Visit(ctx, victim)
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if res.ScriptExecuted {
			t.Fatalf("a forged victim header produced execution: %+v", res)
		}
		if !strings.Contains(res.Detail, "X-Forwarded-Host") {
			t.Errorf("Detail should record the dropped header: %q", res.Detail)
		}
		if c, _ := gotCookie.Load().(string); c != "session=victim" {
			t.Errorf("target received Cookie %q, want the victim session cookie", c)
		}
	})

	t.Run("BrowserOracle confirms a stored-XSS-style PoC end to end", func(t *testing.T) {
		h := &fakeHarness{baseURL: srv.URL}
		payload := "<script>" + ProbeJS() + "</script>"
		poc := core.PoC{Victim: &core.HTTPRequest{Method: "GET", URL: "/reflect?p=" + url.QueryEscape(payload)}}
		conf, err := NewBrowserOracle(WithChromePath(chrome)).Confirm(ctx, h, poc)
		if err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if conf.Verdict != core.VerdictConfirmed {
			t.Fatalf("verdict = %q, evidence %+v", conf.Verdict, conf.Evidence)
		}
	})
}
