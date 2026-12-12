package oracle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// devtoolsBridge carries chromedp's DevTools WebSocket to the in-sandbox
// victim browser. chromedp's remote allocator dials a TCP address; the browser
// is reachable only through [core.BrowserHost.DialBrowser]. The bridge listens
// on an ephemeral host loopback port and splices one connection onto a fresh
// DialBrowser stream.
//
// A loopback port is open to every local user and process, not only this one,
// so the bridge does not splice whoever connects first. The oracle learns the
// browser's WebSocket path itself, over a BrowserHost stream that never
// touches the port ([browserWSPath]); the bridge serves no discovery and
// splices only a WebSocket upgrade request for exactly that path. The path
// carries Chrome's random browser ID, which another local process has no way
// to learn: it never crosses the port before chromedp's own request does.
// Anything else (a /json request, another path, a request that is not an
// upgrade, one that is slow to arrive) is closed without reaching the
// browser. After the one splice the listener closes. The residual exposure is
// a process that can already read this process's memory or capture loopback
// traffic, which needs the same user or root.
//
// It lives for one visit; close tears down the listener, every connection and
// every goroutine it started.
type devtoolsBridge struct {
	ln     net.Listener
	host   core.BrowserHost
	wsPath string
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
	spliced bool
	dialErr error
}

const (
	// bridgeHeadTimeout bounds how long a client may take to send its request
	// head before the bridge drops it.
	bridgeHeadTimeout = 10 * time.Second
	// maxBridgeHead caps the request head the bridge reads before deciding.
	maxBridgeHead = 16 << 10
	// maxVersionBody caps the /json/version answer browserWSPath reads.
	maxVersionBody = 64 << 10
)

// browserIDPath is the shape of the path of Chrome's browser WebSocket.
var browserIDPath = regexp.MustCompile(`^/devtools/browser/[A-Za-z0-9-]+$`)

// browserWSPath asks the victim browser, over a fresh BrowserHost stream, for
// the path of its browser-level DevTools WebSocket (/devtools/browser/<id>).
func browserWSPath(ctx context.Context, host core.BrowserHost) (string, error) {
	// A zero Transport consults no proxy settings; the dial goes only to the
	// browser.
	tr := &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return host.DialBrowser(ctx) },
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	// Chrome refuses a Host header that is not an IP address or localhost.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/json/version", nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("/json/version answered status %d", resp.StatusCode)
	}
	var v struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxVersionBody)).Decode(&v); err != nil {
		return "", fmt.Errorf("read /json/version: %w", err)
	}
	u, err := url.Parse(v.WebSocketDebuggerURL)
	if err != nil {
		return "", fmt.Errorf("unparseable webSocketDebuggerUrl: %w", err)
	}
	if u.RawQuery != "" || u.Fragment != "" || !browserIDPath.MatchString(u.EscapedPath()) {
		return "", fmt.Errorf("webSocketDebuggerUrl %q is not a browser WebSocket", truncateStr(v.WebSocketDebuggerURL, 100))
	}
	return u.EscapedPath(), nil
}

// startDevtoolsBridge binds the bridge on 127.0.0.1:0. It will splice one
// WebSocket upgrade request for wsPath.
func startDevtoolsBridge(ctx context.Context, host core.BrowserHost, wsPath string) (*devtoolsBridge, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	bctx, cancel := context.WithCancel(ctx)
	b := &devtoolsBridge{ln: ln, host: host, wsPath: wsPath, ctx: bctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
	b.wg.Add(1)
	go b.accept()
	return b, nil
}

// url is the WebSocket address chromedp's remote allocator dials.
func (b *devtoolsBridge) url() string { return "ws://" + b.ln.Addr().String() + b.wsPath }

// err returns the first DialBrowser failure, if any.
func (b *devtoolsBridge) err() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dialErr
}

func (b *devtoolsBridge) accept() {
	defer b.wg.Done()
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return // listener closed
		}
		if !b.track(c) {
			_ = c.Close()
			return
		}
		b.wg.Add(1)
		go b.serve(c)
	}
}

// serve reads a connection's request head and splices it onto a fresh
// browser stream only if it is the one WebSocket upgrade for wsPath.
func (b *devtoolsBridge) serve(client net.Conn) {
	defer b.wg.Done()
	defer b.untrack(client)
	head, ok := b.readUpgrade(client)
	if !ok || !b.claim() {
		return
	}
	_ = b.ln.Close() // the visit's connection is in; refuse the rest

	up, err := b.host.DialBrowser(b.ctx)
	if err != nil {
		b.mu.Lock()
		if b.dialErr == nil {
			b.dialErr = err
		}
		b.mu.Unlock()
		return
	}
	if !b.track(up) {
		_ = up.Close()
		return
	}
	defer b.untrack(up)
	if _, err := up.Write(head); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
	<-done
	// Closing both ends unblocks the other copy.
	_ = client.Close()
	_ = up.Close()
	<-done
}

// readUpgrade reads a request head (within bridgeHeadTimeout and
// maxBridgeHead) and reports whether it is a GET of exactly wsPath asking for
// a WebSocket upgrade. It returns every byte it read, to forward verbatim.
func (b *devtoolsBridge) readUpgrade(c net.Conn) ([]byte, bool) {
	_ = c.SetReadDeadline(time.Now().Add(bridgeHeadTimeout))
	var head bytes.Buffer
	req, err := http.ReadRequest(bufio.NewReader(io.TeeReader(io.LimitReader(c, maxBridgeHead), &head)))
	if err != nil {
		return nil, false
	}
	_ = c.SetReadDeadline(time.Time{})
	if req.Method != http.MethodGet || req.RequestURI != b.wsPath || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return nil, false
	}
	return head.Bytes(), true
}

// claim marks the bridge's one splice as taken; it reports false if another
// connection already took it.
func (b *devtoolsBridge) claim() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spliced || b.closed {
		return false
	}
	b.spliced = true
	return true
}

// track registers an open connection so close can force it shut. It reports
// false once the bridge is closed.
func (b *devtoolsBridge) track(c net.Conn) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	b.conns[c] = struct{}{}
	return true
}

// untrack closes and forgets a connection.
func (b *devtoolsBridge) untrack(c net.Conn) {
	_ = c.Close()
	b.mu.Lock()
	delete(b.conns, c)
	b.mu.Unlock()
}

// close stops accepting, closes every open connection and waits for every
// goroutine of the bridge to return. It is idempotent.
func (b *devtoolsBridge) close() {
	b.mu.Lock()
	b.closed = true
	open := make([]net.Conn, 0, len(b.conns))
	for c := range b.conns {
		open = append(open, c)
	}
	b.mu.Unlock()

	_ = b.ln.Close()
	b.cancel()
	for _, c := range open {
		_ = c.Close()
	}
	b.wg.Wait()
}
