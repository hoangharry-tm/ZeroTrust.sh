//go:build integration

package oracle

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestBrowserDetectsRealXSS drives a real headless Chromium against pages that
// do and do not execute injected script. It needs a system Chromium/Chrome and
// is gated behind the `integration` build tag; it skips cleanly when no browser
// is available (headless-shell is never installed system-wide by this test).
func TestBrowserDetectsRealXSS(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no system Chromium/Chrome found; skipping victim-browser integration test")
	}

	mux := http.NewServeMux()
	// /reflect echoes the p parameter into the page unescaped (a real reflected
	// XSS sink).
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", r.URL.Query().Get("p"))
	})
	// /safe echoes the p parameter HTML-escaped: the same payload appears in the
	// page text but never executes.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", html.EscapeString(r.URL.Query().Get("p")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	const canary = "canary-7a3f"

	t.Run("executed script is confirmed and canary observed", func(t *testing.T) {
		b, err := NewBrowser(srv.URL, WithChromePath(chrome), WithCanaries([]string{canary}))
		if err != nil {
			t.Fatalf("NewBrowser: %v", err)
		}
		payload := fmt.Sprintf("<script>window[%q](%q+document.domain)</script>", b.binding, canary+"|")
		res, err := b.Visit(ctx, core.HTTPRequest{URL: "/reflect?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if !res.ScriptExecuted {
			t.Fatalf("ScriptExecuted = false, want true (detail: %q)", res.Detail)
		}
		if !res.CanaryObserved {
			t.Errorf("CanaryObserved = false, want true (detail: %q)", res.Detail)
		}
	})

	t.Run("reflected but inert payload is not confirmed", func(t *testing.T) {
		b, err := NewBrowser(srv.URL, WithChromePath(chrome), WithCanaries([]string{canary}))
		if err != nil {
			t.Fatalf("NewBrowser: %v", err)
		}
		// Same payload, but the page escapes it: the nonce/binding name appears
		// in the page text yet nothing runs.
		payload := fmt.Sprintf("<script>window[%q](%q+document.domain)</script>", b.binding, canary+"|")
		res, err := b.Visit(ctx, core.HTTPRequest{URL: "/safe?p=" + url.QueryEscape(payload)})
		if err != nil {
			t.Fatalf("Visit: %v", err)
		}
		if res.ScriptExecuted {
			t.Fatalf("ScriptExecuted = true for an escaped (inert) payload; a same-nonce coincidence must not confirm (detail: %q)", res.Detail)
		}
	})
}
