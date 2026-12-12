package oracle

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// devtoolsBridge carries chromedp's DevTools traffic to the in-sandbox victim
// browser. chromedp's remote allocator speaks HTTP (discovery) and WebSocket
// to a TCP address; the browser is reachable only through
// [core.BrowserHost.DialBrowser]. The bridge listens on an ephemeral host
// loopback port and splices each accepted connection onto a fresh DialBrowser
// stream.
//
// It lives for one visit and close tears down the listener, every spliced
// connection and every goroutine it started. A loopback port is open to every
// local user and process, not only this one, so the bridge accepts exactly the
// connections a visit makes (visitConns) and then closes its listener: the
// port is reachable only while the visit is attaching. A local process that
// races in first takes a slot, and the visit then fails loudly instead of
// attaching to a connection it does not own.
type devtoolsBridge struct {
	ln     net.Listener
	host   core.BrowserHost
	limit  int
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
	dialErr error
}

// visitConns is how many connections chromedp's remote allocator opens for one
// visit: the HTTP request to /json/version, then the DevTools WebSocket.
const visitConns = 2

// startDevtoolsBridge binds the bridge on 127.0.0.1:0 and accepts at most
// limit connections before closing its listener.
func startDevtoolsBridge(ctx context.Context, host core.BrowserHost, limit int) (*devtoolsBridge, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	bctx, cancel := context.WithCancel(ctx)
	b := &devtoolsBridge{ln: ln, host: host, limit: limit, ctx: bctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
	b.wg.Add(1)
	go b.accept()
	return b, nil
}

// url is the bridge's address in the form chromedp's remote allocator takes.
func (b *devtoolsBridge) url() string { return "http://" + b.ln.Addr().String() }

// err returns the first DialBrowser failure, if any.
func (b *devtoolsBridge) err() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dialErr
}

// accept takes up to limit connections, then closes the listener.
func (b *devtoolsBridge) accept() {
	defer b.wg.Done()
	defer func() { _ = b.ln.Close() }()
	for range b.limit {
		c, err := b.ln.Accept()
		if err != nil {
			return // listener closed
		}
		if !b.track(c) {
			_ = c.Close()
			return
		}
		b.wg.Add(1)
		go b.splice(c)
	}
}

// splice copies bytes both ways between an accepted connection and a fresh
// browser stream until either side ends, then closes both.
func (b *devtoolsBridge) splice(client net.Conn) {
	defer b.wg.Done()
	defer b.untrack(client)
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

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
	<-done
	// Closing both ends unblocks the other copy.
	_ = client.Close()
	_ = up.Close()
	<-done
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
