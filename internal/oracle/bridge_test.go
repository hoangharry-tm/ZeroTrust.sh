package oracle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// echoHost is a core.BrowserHost whose DialBrowser connects to a local echo
// server, standing in for Chrome's DevTools endpoint. It counts the upstream
// connections that are still open.
type echoHost struct {
	addr    string
	open    atomic.Int64
	dials   atomic.Int64
	dialErr error
}

func newEchoHost(t *testing.T) *echoHost {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h := &echoHost{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.open.Add(1)
			wg.Go(func() {
				defer h.open.Add(-1)
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			})
		}
	})
	return h
}

func (h *echoHost) DialBrowser(ctx context.Context) (net.Conn, error) {
	h.dials.Add(1)
	if h.dialErr != nil {
		return nil, h.dialErr
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", h.addr)
}

const testWSPath = "/devtools/browser/0f1e-ab23"

// dialled records the connections a test made to a bridge, so its hooks can
// tell them from a stray loopback connection another test made to the port.
type dialled struct {
	mu    sync.Mutex
	addrs map[string]int // client address -> order dialled
}

// dial connects to addr and records the connection.
func (d *dialled) dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	var nd net.Dialer
	c, err := nd.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.addrs == nil {
		d.addrs = map[string]int{}
	}
	d.addrs[c.LocalAddr().String()] = len(d.addrs)
	return c
}

// order reports the order in which the test dialled the bridge's side of a
// connection, server. The reader can run before dial has recorded it, so it
// waits a moment; a connection still unknown then is not the test's.
func (d *dialled) order(server net.Conn) (int, bool) {
	deadline := time.Now().Add(200 * time.Millisecond)
	for {
		d.mu.Lock()
		i, ok := d.addrs[server.RemoteAddr().String()]
		d.mu.Unlock()
		if ok || time.Now().After(deadline) {
			return i, ok
		}
		time.Sleep(time.Millisecond)
	}
}

func upgradeHead(path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
}

// expectClosed fails the test unless the peer has closed c without sending a
// byte: a read must end in EOF or a reset within the deadline. A read that
// times out means c is still open.
func expectClosed(t *testing.T, c net.Conn, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if n == 0 && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
		return
	}
	t.Errorf("%s: want the connection closed by the bridge, read %d byte(s), err %v", what, n, err)
}

func TestDevtoolsBridgeSplicesOnlyTheUpgrade(t *testing.T) {
	host := newEchoHost(t)
	b, err := startDevtoolsBridge(t.Context(), host, testWSPath)
	if err != nil {
		t.Fatalf("startDevtoolsBridge: %v", err)
	}
	addr := b.ln.Addr().String()
	if b.url() != "ws://"+addr+testWSPath {
		t.Errorf("url() = %q", b.url())
	}
	var d net.Dialer
	dial := func() net.Conn {
		t.Helper()
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial bridge: %v", err)
		}
		return c
	}

	// Anything but the upgrade for the browser's own path is dropped without
	// reaching the browser, and does not use up the visit's one splice.
	for name, head := range map[string]string{
		"discovery":      "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"target list":    "GET /json/list HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"other browser":  upgradeHead("/devtools/browser/guessed"),
		"page socket":    upgradeHead("/devtools/page/0f1e-ab23"),
		"with a query":   upgradeHead(testWSPath + "?x=1"),
		"not an upgrade": "GET " + testWSPath + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"wrong method":   strings.Replace(upgradeHead(testWSPath), "GET", "POST", 1),
		"not HTTP":       "hello\r\n\r\n",
		"oversized head": "GET " + testWSPath + " HTTP/1.1\r\nX: " + strings.Repeat("a", maxBridgeHead) + "\r\n\r\n",
	} {
		c := dial()
		_, _ = c.Write([]byte(head))
		expectClosed(t, c, name)
		_ = c.Close()
	}
	if n := host.dials.Load(); n != 0 {
		t.Fatalf("the browser was dialled %d time(s) for rejected requests", n)
	}

	// A client that connects and says nothing does not hold the bridge up.
	silent := dial()
	defer func() { _ = silent.Close() }()

	c := dial()
	defer func() { _ = c.Close() }()
	head := upgradeHead(testWSPath)
	if _, err := c.Write([]byte(head + "hello\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(head)+len("hello\n"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != head+"hello\n" {
		t.Fatalf("echo through the bridge = %q, %v; want the head and body verbatim", got, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	if n := host.dials.Load(); n != 1 {
		t.Errorf("the browser was dialled %d time(s), want 1", n)
	}

	// The visit's connection is in, so the listener is closed: even a correct
	// upgrade from a second client is refused (or reset) and never reaches
	// the browser.
	if extra, err := d.DialContext(t.Context(), "tcp", addr); err == nil {
		_, _ = extra.Write([]byte(head))
		expectClosed(t, extra, "second upgrade")
		_ = extra.Close()
	}
	if n := host.dials.Load(); n != 1 {
		t.Errorf("the browser was dialled %d time(s) after the splice, want 1", n)
	}

	b.close()
	b.close() // idempotent

	expectClosed(t, c, "spliced connection after close")
	expectClosed(t, silent, "silent connection after close")
	deadline := time.Now().Add(2 * time.Second)
	for host.open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := host.open.Load(); n != 0 {
		t.Errorf("%d upstream browser connection(s) left open after close", n)
	}
	if c, err := d.DialContext(t.Context(), "tcp", addr); err == nil {
		_ = c.Close()
		t.Error("the bridge still accepts connections after close")
	}
}

// spliceEcho sends the upgrade for testWSPath and a line through the bridge
// at addr, and fails the test unless both come back from the echo host.
func spliceEcho(t *testing.T, addr string) net.Conn {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	want := upgradeHead(testWSPath) + "hello\n"
	if _, err := c.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(want))
	if n, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Fatalf("echo through the bridge = %q, %v; want the head and body verbatim", got[:n], err)
	}
	_ = c.SetReadDeadline(time.Time{})
	return c
}

func TestDevtoolsBridgeBoundsPendingConnections(t *testing.T) {
	host := newEchoHost(t)
	b, err := startDevtoolsBridge(t.Context(), host, testWSPath)
	if err != nil {
		t.Fatalf("startDevtoolsBridge: %v", err)
	}
	defer b.close()
	addr := b.ln.Addr().String()
	var d net.Dialer

	// Idle connections, three times the cap. Each one past the cap evicts the
	// oldest still waiting for its head, so only the newest maxPendingConns
	// stay open.
	flood := make([]net.Conn, 3*maxPendingConns)
	for i := range flood {
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial bridge: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		flood[i] = c
	}
	evicted := len(flood) - maxPendingConns
	for i, c := range flood[:evicted] {
		expectClosed(t, c, fmt.Sprintf("idle connection %d, past the cap", i))
	}
	// The last eviction needed the last connection, so all of them have been
	// accepted; the newest maxPendingConns are still waiting.
	for _, c := range flood[evicted:] {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	}
	for i, c := range flood[evicted:] {
		var ne net.Error
		if _, err := c.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("idle connection %d: read err %v, want a timeout (still waiting)", evicted+i, err)
		}
	}

	// chromedp's connection still gets through, evicting the oldest idle one.
	spliceEcho(t, addr)
	expectClosed(t, flood[evicted], "oldest waiting connection once the upgrade arrived")
	if n := host.dials.Load(); n != 1 {
		t.Errorf("the browser was dialled %d time(s), want 1", n)
	}
}

// TestDevtoolsBridgeSplicesDuringAFlood holds chromedp's connection right
// after its head has been read, floods the bridge past the cap, and requires
// the upgrade to be spliced anyway. The flood evicts the held connection along
// with the idle ones, but a head already read survives eviction.
func TestDevtoolsBridgeSplicesDuringAFlood(t *testing.T) {
	host := newEchoHost(t)
	b, err := listenDevtoolsBridge(t.Context(), host, testWSPath)
	if err != nil {
		t.Fatalf("listenDevtoolsBridge: %v", err)
	}
	defer b.close()
	headRead, release := make(chan struct{}), make(chan struct{})
	var conns dialled
	b.afterHead = func(c net.Conn) {
		if i, ok := conns.order(c); ok && i == 0 { // the upgrade
			close(headRead)
			<-release
		}
	}
	b.start()
	releaseHeld := sync.OnceFunc(func() { close(release) })
	defer releaseHeld()
	addr := b.ln.Addr().String()

	up := conns.dial(t, addr)
	want := upgradeHead(testWSPath) + "hello\n"
	if _, err := up.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case <-headRead:
	case <-time.After(5 * time.Second):
		t.Fatal("the bridge never read the upgrade's head")
	}

	// The held upgrade is still on the pending list, oldest. Three times the
	// cap of idle connections follow: the one that fills the list past the cap
	// evicts the upgrade, the rest evict idle connections in order, and the
	// newest maxPendingConns stay.
	flood := make([]net.Conn, 3*maxPendingConns)
	for i := range flood {
		flood[i] = conns.dial(t, addr)
	}
	evicted := len(flood) - maxPendingConns
	for i, c := range flood[:evicted] {
		expectClosed(t, c, fmt.Sprintf("idle connection %d, past the cap", i))
	}
	for _, c := range flood[evicted:] {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	}
	for i, c := range flood[evicted:] {
		var ne net.Error
		if _, err := c.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("idle connection %d: read err %v, want a timeout (still waiting)", evicted+i, err)
		}
	}

	// Every eviction has happened (the last needed the last connection), so
	// the upgrade has been evicted too. Let it go on: it is still spliced.
	releaseHeld()
	_ = up.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(want))
	if n, err := io.ReadFull(up, got); err != nil || string(got) != want {
		t.Fatalf("echo through the bridge = %q, %v; want the head and body verbatim", got[:n], err)
	}
	if n := host.dials.Load(); n != 1 {
		t.Errorf("the browser was dialled %d time(s), want 1", n)
	}
}

// TestDevtoolsBridgeWaitsForAnEvictedReader holds the oldest connection's
// reader before it reads, so its eviction cannot complete, and requires the
// bridge to start no more readers and accept no more connections until it
// does. Otherwise a flood could run ahead of evicted readers that have not
// run yet, each holding a goroutine and a descriptor.
func TestDevtoolsBridgeWaitsForAnEvictedReader(t *testing.T) {
	host := newEchoHost(t)
	b, err := listenDevtoolsBridge(t.Context(), host, testWSPath)
	if err != nil {
		t.Fatalf("listenDevtoolsBridge: %v", err)
	}
	defer b.close()
	release := make(chan struct{})
	var conns dialled
	var readers atomic.Int64
	b.beforeHead = func(c net.Conn) {
		i, ok := conns.order(c)
		if !ok {
			// A stray connection another test made to this port: close it, so
			// it leaves the pending list instead of shifting the evictions.
			_ = c.Close()
			return
		}
		readers.Add(1)
		if i == 0 {
			<-release
		}
	}
	b.start()
	releaseHeld := sync.OnceFunc(func() { close(release) })
	defer releaseHeld()
	addr := b.ln.Addr().String()
	dial := func() net.Conn { return conns.dial(t, addr) }
	// waitPending waits until only n connections, all the test's, are pending.
	waitPending := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			b.mu.Lock()
			got := len(b.pending)
			b.mu.Unlock()
			if got == n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d connection(s) pending, want %d", got, n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitReaders := func(n int64) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for readers.Load() != n && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := readers.Load(); got != n {
			t.Fatalf("%d reader(s) started, want %d", got, n)
		}
	}

	// The oldest connection's reader is held before it reads; the rest of the
	// list fills behind it.
	oldest := dial()
	waitReaders(1)
	// Each dial waits for the list to hold only the test's connections, so a
	// stray connection cannot fill it and evict out of turn.
	waitPending(1)
	next := dial()
	waitPending(2)
	for n := 3; n <= maxPendingConns; n++ {
		dial()
		waitPending(n)
	}
	waitReaders(maxPendingConns)

	// One more evicts the held connection, whose reader cannot finish, and a
	// second waits behind it. Neither gets a reader, and the next oldest is
	// not evicted.
	dial()
	dial()
	time.Sleep(200 * time.Millisecond)
	if got := readers.Load(); got != maxPendingConns {
		t.Errorf("%d reader(s) started while an evicted reader had not finished, want %d", got, maxPendingConns)
	}
	_ = next.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var ne net.Error
	if _, err := next.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("the next oldest connection: read err %v, want a timeout (still waiting)", err)
	}

	// Once the held reader gives up, the bridge catches up.
	releaseHeld()
	expectClosed(t, oldest, "the evicted connection")
	expectClosed(t, next, "the next oldest connection, evicted once accepting resumed")
	waitReaders(maxPendingConns + 2)
}

func TestDevtoolsBridgeRecordsDialError(t *testing.T) {
	host := &echoHost{dialErr: errors.New("container gone")}
	b, err := startDevtoolsBridge(t.Context(), host, testWSPath)
	if err != nil {
		t.Fatalf("startDevtoolsBridge: %v", err)
	}
	defer b.close()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", b.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte(upgradeHead(testWSPath)))
	expectClosed(t, c, "connection whose browser dial failed")
	if !errors.Is(b.err(), host.dialErr) {
		t.Errorf("err() = %v, want the dial error", b.err())
	}
}

func TestBrowserWSPath(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string // "" means an error is expected
	}{
		{"browser socket", 200, `{"Browser":"HeadlessChrome","webSocketDebuggerUrl":"ws://127.0.0.1/devtools/browser/0f1e-ab23"}`, "/devtools/browser/0f1e-ab23"},
		{"not 200", 500, `{"webSocketDebuggerUrl":"ws://127.0.0.1/devtools/browser/0f1e-ab23"}`, ""},
		{"not JSON", 200, `<html>`, ""},
		{"no URL", 200, `{}`, ""},
		{"page socket", 200, `{"webSocketDebuggerUrl":"ws://127.0.0.1/devtools/page/0f1e-ab23"}`, ""},
		{"query", 200, `{"webSocketDebuggerUrl":"ws://127.0.0.1/devtools/browser/0f1e-ab23?x=1"}`, ""},
		{"nested path", 200, `{"webSocketDebuggerUrl":"ws://127.0.0.1/devtools/browser/a/../../json"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath, gotHost string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotHost = r.URL.Path, r.Host
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			host := &echoHost{addr: srv.Listener.Addr().String()}
			got, err := browserWSPath(t.Context(), host)
			if gotPath != "/json/version" || gotHost != "127.0.0.1" {
				t.Errorf("asked %q with Host %q, want /json/version with Host 127.0.0.1", gotPath, gotHost)
			}
			if tc.want == "" {
				if err == nil {
					t.Errorf("browserWSPath = %q, want an error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("browserWSPath = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
