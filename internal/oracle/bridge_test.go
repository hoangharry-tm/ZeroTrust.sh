package oracle

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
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

func TestDevtoolsBridgeSplicesAndCloses(t *testing.T) {
	host := newEchoHost(t)
	b, err := startDevtoolsBridge(t.Context(), host, visitConns)
	if err != nil {
		t.Fatalf("startDevtoolsBridge: %v", err)
	}
	var d net.Dialer
	addr := b.ln.Addr().String()
	conns := make([]net.Conn, 2)
	for i := range conns {
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial bridge: %v", err)
		}
		conns[i] = c
		if _, err := c.Write([]byte("ping\n")); err != nil {
			t.Fatalf("write: %v", err)
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || line != "ping\n" {
			t.Fatalf("echo through the bridge = %q, %v", line, err)
		}
	}
	if b.url() != "http://"+addr {
		t.Errorf("url() = %q", b.url())
	}
	// Both of the visit's connections are in, so the listener is closed: a
	// third local client is refused (or reset) and never reaches the browser.
	if extra, err := d.DialContext(t.Context(), "tcp", addr); err == nil {
		_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := extra.Read(make([]byte, 1)); err == nil {
			t.Error("a connection beyond the visit's own was accepted")
		}
		_ = extra.Close()
	}
	if n := host.dials.Load(); n != visitConns {
		t.Errorf("the browser was dialled %d time(s), want %d", n, visitConns)
	}

	b.close()
	b.close() // idempotent

	for i, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Errorf("client connection %d still open after close", i)
		}
		_ = c.Close()
	}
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

func TestDevtoolsBridgeRecordsDialError(t *testing.T) {
	host := &echoHost{dialErr: errors.New("container gone")}
	b, err := startDevtoolsBridge(t.Context(), host, visitConns)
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
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("a connection whose browser dial failed should be closed")
	}
	if !errors.Is(b.err(), host.dialErr) {
		t.Errorf("err() = %v, want the dial error", b.err())
	}
}
