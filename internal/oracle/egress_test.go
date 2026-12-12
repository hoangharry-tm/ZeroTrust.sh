package oracle

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
)

func TestEgressProxyAllowsOnlyTargetOrigin(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "target-ok")
	}))
	defer target.Close()
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		outsideHits.Add(1)
	}))
	defer outside.Close()

	origin, err := originOf(target.URL)
	if err != nil {
		t.Fatalf("originOf: %v", err)
	}
	var (
		mu      sync.Mutex
		blocked []string
	)
	p, err := startEgressProxy(t.Context(), origin, func(dest string) {
		mu.Lock()
		blocked = append(blocked, dest)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("startEgressProxy: %v", err)
	}
	defer p.close()

	proxyURL, err := url.Parse(p.url())
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	// http.ProxyURL proxies loopback too, as Chrome does with <-loopback>.
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	get := func(rawURL string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	if code, body := get(target.URL + "/page"); code != http.StatusOK || body != "target-ok" {
		t.Errorf("target request = %d %q, want 200 target-ok", code, body)
	}
	if code, _ := get(outside.URL + "/steal"); code != http.StatusForbidden {
		t.Errorf("off-origin request = %d, want 403", code)
	}
	// HTTPS goes through CONNECT, which is always refused.
	if code, _ := get("https://" + target.Listener.Addr().String() + "/"); code == http.StatusOK {
		t.Error("CONNECT tunnel was allowed")
	}
	if n := outsideHits.Load(); n != 0 {
		t.Fatalf("off-origin server was reached %d time(s)", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(blocked) < 2 {
		t.Errorf("blocked = %v, want the off-origin request and the CONNECT recorded", blocked)
	}
}

func TestEgressProxyStripsConnectionNamedHeaders(t *testing.T) {
	var gotSecret atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSecret.Store(r.Header.Get("X-Hop-Req"))
		w.Header().Set("Connection", "X-Hop-Resp")
		w.Header().Set("X-Hop-Resp", "leak")
		w.Header().Set("X-End-To-End", "kept")
	}))
	defer target.Close()
	origin, err := originOf(target.URL)
	if err != nil {
		t.Fatalf("originOf: %v", err)
	}
	p, err := startEgressProxy(t.Context(), origin, nil)
	if err != nil {
		t.Fatalf("startEgressProxy: %v", err)
	}
	defer p.close()
	proxyURL, err := url.Parse(p.url())
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target.URL+"/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Connection", "X-Hop-Req")
	req.Header.Set("X-Hop-Req", "secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)

	if v, _ := gotSecret.Load().(string); v != "" {
		t.Errorf("target received Connection-named request header X-Hop-Req=%q", v)
	}
	if v := resp.Header.Get("X-Hop-Resp"); v != "" {
		t.Errorf("client received Connection-named response header X-Hop-Resp=%q", v)
	}
	if resp.Header.Get("X-End-To-End") != "kept" {
		t.Error("an end-to-end response header was dropped")
	}
}
