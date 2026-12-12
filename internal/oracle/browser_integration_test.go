//go:build integration

package oracle

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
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
	// beacons counts same-origin "I ran" pings by channel, so an escape case
	// proves its script actually executed rather than passing vacuously.
	var beaconMu sync.Mutex
	beacons := map[string]int{}
	mux.HandleFunc("/beacon", func(w http.ResponseWriter, r *http.Request) {
		beaconMu.Lock()
		beacons[r.URL.Query().Get("c")]++
		beaconMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	beaconCount := func(c string) int {
		beaconMu.Lock()
		defer beaconMu.Unlock()
		return beacons[c]
	}
	page := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", body)
		}
	}
	// Escape attempts into browser contexts the page's own Fetch interception
	// does not cover: a popup, a target=_blank navigation, and a SharedWorker.
	// Each pings a beacon afterwards so the test knows the script ran.
	mux.HandleFunc("/popup", page(fmt.Sprintf(
		`<script>window.open(%[1]q);window.open("/child");fetch("/beacon?c=popup")</script>`, outside.URL+"/popup")))
	mux.HandleFunc("/child", page(fmt.Sprintf(
		`<script>fetch(%[1]q,{mode:"no-cors"}).finally(()=>fetch("/beacon?c=child"))</script>`, outside.URL+"/child")))
	mux.HandleFunc("/blank", page(fmt.Sprintf(
		`<a id="a" href=%[1]q target="_blank">x</a><script>document.getElementById("a").click();fetch("/beacon?c=blank")</script>`,
		outside.URL+"/blank")))
	mux.HandleFunc("/shared", page(`<script>new SharedWorker("/worker.js")</script>`))
	mux.HandleFunc("/worker.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprintf(w, `fetch(%q,{mode:"no-cors"}).catch(()=>{}).finally(()=>fetch("/beacon?c=sw"))`, outside.URL+"/sw")
	})
	// stun is a UDP listener standing in for a STUN server, or any UDP service
	// on the host. WebRTC must not reach it: the egress proxy carries no UDP.
	stun, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = stun.Close() }()
	var stunPackets atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := stun.ReadFrom(buf); err != nil {
				return
			}
			stunPackets.Add(1)
		}
	}()
	// /webrtc gathers ICE candidates against the local STUN listener and
	// reports how many it got (-1 if RTCPeerConnection is unavailable).
	var iceCandidates atomic.Value
	mux.HandleFunc("/ice", func(w http.ResponseWriter, r *http.Request) {
		iceCandidates.Store(r.URL.Query().Get("n"))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/webrtc", page(fmt.Sprintf(`<script>
let n=0;
try{
  const pc=new RTCPeerConnection({iceServers:[{urls:%q}]});
  pc.onicecandidate=e=>{if(e.candidate&&e.candidate.candidate)n++};
  pc.createDataChannel("x");
  pc.createOffer().then(o=>pc.setLocalDescription(o));
}catch(e){n=-1}
setTimeout(()=>fetch("/ice?n="+n),2000);
</script>`, "stun:"+stun.LocalAddr().String())))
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

	t.Run("popups, target=_blank and SharedWorkers cannot leave the target origin", func(t *testing.T) {
		for _, tc := range []struct{ path, beacon string }{
			{"/popup", "popup"},
			{"/blank", "blank"},
			{"/shared", "sw"},
		} {
			b := newBrowser(t)
			b.settleDelay = 2 * time.Second
			res, err := b.Visit(ctx, core.HTTPRequest{URL: tc.path})
			if err != nil {
				t.Fatalf("Visit(%s): %v", tc.path, err)
			}
			if res.ScriptExecuted {
				t.Errorf("Visit(%s) reported execution: %+v", tc.path, res)
			}
			if beaconCount(tc.beacon) == 0 {
				t.Errorf("Visit(%s): the escape script never ran (no %q beacon), so the case proves nothing", tc.path, tc.beacon)
			}
		}
		if n := outsideHits.Load(); n != 0 {
			t.Fatalf("victim browser reached an off-origin server %d time(s)", n)
		}
	})

	t.Run("WebRTC sends no UDP and gathers no ICE candidates", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp) // so the victim profile's removal can be checked
		b := newBrowser(t)
		b.settleDelay = 3 * time.Second
		if _, err := b.Visit(ctx, core.HTTPRequest{URL: "/webrtc"}); err != nil {
			t.Fatalf("Visit: %v", err)
		}
		n, _ := iceCandidates.Load().(string)
		if n == "" {
			t.Fatal("the WebRTC page never reported back, so the case proves nothing")
		}
		if n != "0" {
			t.Errorf("WebRTC gathered %s ICE candidate(s), want 0", n)
		}
		if p := stunPackets.Load(); p != 0 {
			t.Errorf("WebRTC sent %d UDP packet(s) to the local STUN listener, want 0", p)
		}
		if left, _ := filepath.Glob(filepath.Join(tmp, "zt-victim-*")); len(left) != 0 {
			t.Errorf("victim profile left behind after the visit: %v", left)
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
