package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/pkg/stdcopy"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// recordingStream is an execStream over a loopback TCP connection whose far
// end plays the Docker daemon relaying an exec'd process. TCP gives the test
// real half-close and deadline behaviour.
type recordingStream struct {
	*net.TCPConn
	mux   bool
	mu    sync.Mutex
	calls []string
}

func (r *recordingStream) log(call string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call)
}

func (r *recordingStream) Multiplexed() bool { return r.mux }
func (r *recordingStream) CloseWrite() error { r.log("closeWrite"); return r.TCPConn.CloseWrite() }
func (r *recordingStream) Close() error      { r.log("close"); return r.TCPConn.Close() }

func (r *recordingStream) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// fakeDaemon returns a stream whose far end runs daemon, then closes.
func fakeDaemon(t *testing.T, mux bool, daemon func(c *net.TCPConn)) *recordingStream {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		daemon(c.(*net.TCPConn))
	}()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &recordingStream{TCPConn: c.(*net.TCPConn), mux: mux}
}

func frame(w io.Writer, stream stdcopy.StdType, s string) {
	_, _ = stdcopy.NewStdWriter(w, stream).Write([]byte(s))
}

func TestExecConnDemultiplexes(t *testing.T) {
	st := fakeDaemon(t, true, func(c *net.TCPConn) {
		frame(c, stdcopy.Stderr, "warning: noisy\n")
		frame(c, stdcopy.Stdout, "hel")
		_, _ = c.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0}) // an empty stdout frame
		frame(c, stdcopy.Stdout, "lo")
	})
	c := newExecConn(st, "x")
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v; want only the stdout payload", got, err)
	}
	if c.stderr() != "warning: noisy\n" {
		t.Errorf("stderr = %q", c.stderr())
	}
}

func TestExecConnStdinAndHalfClose(t *testing.T) {
	got := make(chan string, 1)
	st := fakeDaemon(t, true, func(c *net.TCPConn) {
		b, _ := io.ReadAll(c) // until the client half-closes
		got <- string(b)
		frame(c, stdcopy.Stdout, strings.ToUpper(string(b)))
	})
	c := newExecConn(st, "x")
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != "ping" {
		t.Errorf("process stdin = %q", s)
	}
	if b, err := io.ReadAll(c); err != nil || string(b) != "PING" {
		t.Errorf("read after half-close = %q, %v", b, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if got := st.recorded(); !slices.Equal(got, []string{"closeWrite", "closeWrite", "close"}) {
		t.Errorf("stream calls = %v, want Close to half-close before closing", got)
	}
	if err := c.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Close = %v, want net.ErrClosed", err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Error("Write after Close must fail")
	}
}

// TestExecConnReadDeadlineKeepsPosition: a read deadline that fires inside a
// frame header or payload does not lose the bytes already read.
func TestExecConnReadDeadlineKeepsPosition(t *testing.T) {
	step := make(chan struct{})
	st := fakeDaemon(t, true, func(c *net.TCPConn) {
		var b bytes.Buffer
		frame(&b, stdcopy.Stdout, "abcdefgh")
		raw := b.Bytes()
		_, _ = c.Write(raw[:3]) // part of the header
		<-step
		_, _ = c.Write(raw[3:12]) // the rest of the header and "abcd"
		<-step
		_, _ = c.Write(raw[12:]) // "efgh"
	})
	c := newExecConn(st, "x")
	buf := make([]byte, 64)

	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	n, err := c.Read(buf)
	var ne net.Error
	if n != 0 || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read inside the header = %d, %v; want a timeout", n, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	step <- struct{}{}
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "abcd" {
		t.Fatalf("read after the header resumed = %q, %v", buf[:n], err)
	}

	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := c.Read(buf); n != 0 || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read inside the payload = %d, %v; want a timeout", n, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	step <- struct{}{}
	if b, err := io.ReadAll(c); err != nil || string(b) != "efgh" {
		t.Fatalf("rest = %q, %v", b, err)
	}
}

func TestExecConnWriteDeadline(t *testing.T) {
	st := fakeDaemon(t, true, func(c *net.TCPConn) { _, _ = io.Copy(io.Discard, c) })
	c := newExecConn(st, "x")
	_ = c.SetWriteDeadline(time.Now().Add(-time.Second))
	var ne net.Error
	if _, err := c.Write([]byte("x")); !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("write past the deadline = %v, want a timeout", err)
	}
	_ = c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte("x")); err != nil {
		t.Errorf("write after clearing the deadline = %v", err)
	}
}

func TestExecConnStreamErrors(t *testing.T) {
	cases := []struct {
		name   string
		mux    bool
		daemon func(c *net.TCPConn)
		check  func(t *testing.T, got []byte, err error)
	}{
		{"raw stream passes through", false, func(c *net.TCPConn) { _, _ = c.Write([]byte("\x01raw bytes")) },
			func(t *testing.T, got []byte, err error) {
				if err != nil || string(got) != "\x01raw bytes" {
					t.Errorf("got %q, %v", got, err)
				}
			}},
		{"daemon error frame", true, func(c *net.TCPConn) { frame(c, stdcopy.Systemerr, "exec failed: no such container") },
			func(t *testing.T, _ []byte, err error) {
				if err == nil || !strings.Contains(err.Error(), "exec failed: no such container") {
					t.Errorf("err = %v", err)
				}
			}},
		{"stream cut inside a header", true, func(c *net.TCPConn) { _, _ = c.Write([]byte{1, 0, 0}) },
			func(t *testing.T, _ []byte, err error) {
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Errorf("err = %v, want io.ErrUnexpectedEOF", err)
				}
			}},
		{"stream cut inside a payload", true, func(c *net.TCPConn) { _, _ = c.Write([]byte{1, 0, 0, 0, 0, 0, 0, 9, 'a'}) },
			func(t *testing.T, got []byte, err error) {
				if string(got) != "a" || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Errorf("got %q, %v; want the partial payload then io.ErrUnexpectedEOF", got, err)
				}
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := newExecConn(fakeDaemon(t, c.mux, c.daemon), "x")
			got, err := io.ReadAll(conn)
			c.check(t, got, err)
		})
	}
}

// pipeDaemon plays `ztproxy pipe -announce` connected to a tiny DevTools-like
// HTTP server: it announces readiness, then answers one request.
func pipeDaemon(c *net.TCPConn) {
	frame(c, stdcopy.Stdout, pipeReadyLine)
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		frame(c, stdcopy.Stderr, err.Error())
		return
	}
	body := `{"Browser":"HeadlessChrome/test","path":"` + req.URL.Path + `","host":"` + req.Host + `"}`
	frame(c, stdcopy.Stdout, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func getVersion(t *testing.T, c net.Conn) string {
	t.Helper()
	if _, err := io.WriteString(c, "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9222\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestDialBrowser(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if _, err := sb.DialBrowser(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("DialBrowser before Boot = %v", err)
	}
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	fe.attachFn = func(string, []string) (execStream, error) { return fakeDaemon(t, true, pipeDaemon), nil }

	c, err := sb.DialBrowser(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if want := []string{"attach oracle-id " + toolboxBin + " pipe -announce 127.0.0.1:9222"}; !slices.Equal(fe.callsMatching("attach"), want) {
		t.Errorf("attach calls = %v, want %v", fe.callsMatching("attach"), want)
	}
	if body := getVersion(t, c); !strings.Contains(body, `"path":"/json/version"`) || !strings.Contains(body, "HeadlessChrome") {
		t.Errorf("body = %s", body)
	}
	if c.RemoteAddr().Network() != "docker-exec" || c.RemoteAddr().String() != "zt-oracle/127.0.0.1:9222" {
		t.Errorf("remote addr = %s %s", c.RemoteAddr().Network(), c.RemoteAddr())
	}

	// A second connection is independent of the first.
	c2, err := sb.DialBrowser(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if body := getVersion(t, c2); !strings.Contains(body, "HeadlessChrome") {
		t.Errorf("second connection body = %s", body)
	}
	_ = c2.Close()
}

func TestDialBrowserRetriesUntilChromeListens(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	refused := func(c *net.TCPConn) {
		frame(c, stdcopy.Stderr, "ztproxy: dial tcp 127.0.0.1:9222: connect: connection refused\n")
	}
	var mu sync.Mutex
	attempts := 0
	fe.attachFn = func(string, []string) (execStream, error) {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		if attempts < 3 {
			return fakeDaemon(t, true, refused), nil
		}
		return fakeDaemon(t, true, pipeDaemon), nil
	}
	c, err := sb.DialBrowser(ctx)
	if err != nil {
		t.Fatalf("DialBrowser = %v", err)
	}
	_ = c.Close()
	if attempts != 3 {
		t.Errorf("attempts = %d, want 3", attempts)
	}

	// Chrome never comes up: the caller's deadline bounds the retries.
	fe.attachFn = func(string, []string) (execStream, error) { return fakeDaemon(t, true, refused), nil }
	dctx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := sb.DialBrowser(dctx); !errors.Is(err, errBrowserNotListening) || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("DialBrowser = %v, want errBrowserNotListening with the pipe's stderr", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("retries ran %s past a 600ms deadline", d)
	}

	// Any other pipe failure is reported at once, not retried.
	attempts = 0
	fe.attachFn = func(string, []string) (execStream, error) {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		return fakeDaemon(t, true, func(c *net.TCPConn) { frame(c, stdcopy.Stderr, "exec: ztproxy: not found\n") }), nil
	}
	if _, err := sb.DialBrowser(ctx); err == nil || !strings.Contains(err.Error(), "not found") || attempts != 1 {
		t.Errorf("DialBrowser = %v after %d attempts, want one attempt reporting stderr", err, attempts)
	}

	// The engine itself failing is returned as is.
	fe.attachFn = func(string, []string) (execStream, error) { return nil, errors.New("daemon gone") }
	if _, err := sb.DialBrowser(ctx); err == nil || !strings.Contains(err.Error(), "daemon gone") {
		t.Errorf("DialBrowser = %v", err)
	}
}

func TestDialBrowserHonoursCancellation(t *testing.T) {
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	defer close(release)
	fe.attachFn = func(string, []string) (execStream, error) {
		return fakeDaemon(t, true, func(*net.TCPConn) { <-release }), nil // never announces
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := sb.DialBrowser(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("DialBrowser = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("cancellation took %s", d)
	}

	// One attempt's wait for the ready line ends at the overall dial
	// deadline, not pipeReadyWait after the attempt started.
	sb.mu.RLock()
	start = time.Now()
	_, err := sb.dialBrowserOnce(context.Background(), start.Add(100*time.Millisecond))
	sb.mu.RUnlock()
	if err == nil {
		t.Fatal("dial without a ready line succeeded")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("an attempt ran %s past a 100ms dial deadline", d)
	}
}

func oobRecordLine(seq int, uri string) string {
	return fmt.Sprintf(`{"seq":%d,"time":"2026-01-01T00:00:00Z","protocol":"http","method":"GET","uri":%q,"host":"zt-oob:8081","src_ip":"172.31.0.2"}`+"\n", seq, uri)
}

func rotationLine(n int) string {
	return fmt.Sprintf(`{"rotation":%d,"time":"2026-01-01T00:00:00Z"}`+"\n", n)
}

func TestOOBSink(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	var logBuf bytes.Buffer
	sb.cfg.Logger = slog.New(slog.NewTextHandler(&logBuf, nil))
	if sb.OOBCallbackBase() != "" {
		t.Error("OOBCallbackBase before Boot should be empty")
	}
	if _, err := sb.OOBRecords(ctx); !errors.Is(err, ErrNotRunning) {
		t.Errorf("OOBRecords before Boot = %v", err)
	}
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sb.OOBCallbackBase(); got != "http://zt-oob:8081" {
		t.Errorf("OOBCallbackBase = %q", got)
	}

	fe.files["oob-id:"+oobLogPath] = []byte{}
	if recs, err := sb.OOBRecords(ctx); err != nil || len(recs) != 0 || recs == nil {
		t.Errorf("empty sink = %#v, %v; want an empty, non-nil list", recs, err)
	}

	fe.files["oob-id:"+oobLogPath] = []byte(oobRecordLine(1, "/cb/a") + oobRecordLine(2, "/cb/b") + `{"seq":3,"ti`)
	recs, err := sb.OOBRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []core.OOBRecord{
		{Seq: 1, Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Protocol: "http", Method: "GET", URI: "/cb/a", Host: "zt-oob:8081", SrcIP: "172.31.0.2"},
		{Seq: 2, Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Protocol: "http", Method: "GET", URI: "/cb/b", Host: "zt-oob:8081", SrcIP: "172.31.0.2"},
	}
	if !slices.Equal(recs, want) {
		t.Errorf("records = %+v\nwant %+v (the trailing partial line is left for the next read)", recs, want)
	}

	// Records run on across a rotation line, which is not a record.
	fe.files["oob-id:"+oobLogPath] = []byte(oobRecordLine(1, "/a") + rotationLine(1) + oobRecordLine(2, "/b"))
	if recs, err := sb.OOBRecords(ctx); err != nil || len(recs) != 2 || recs[1].Seq != 2 || recs[1].URI != "/b" {
		t.Errorf("records across a rotation = %+v, %v", recs, err)
	}

	for name, raw := range map[string]string{
		"gap":               oobRecordLine(1, "/a") + oobRecordLine(3, "/c"),
		"not from 1":        oobRecordLine(2, "/b"),
		"corrupt line":      oobRecordLine(1, "/a") + "not json\n",
		"repeated seq":      oobRecordLine(1, "/a") + oobRecordLine(1, "/a"),
		"wrong id type":     `{"seq":"1"}` + "\n",
		"gap at a rotation": oobRecordLine(1, "/a") + rotationLine(1) + oobRecordLine(3, "/c"),
		"seq restarts":      oobRecordLine(1, "/a") + rotationLine(1) + oobRecordLine(1, "/c"),
		"rotation skipped":  oobRecordLine(1, "/a") + rotationLine(2),
		"rotation repeated": rotationLine(1) + rotationLine(1),
		"rotation with seq": `{"rotation":1,"seq":1}` + "\n",
		"overlong line":     oobRecordLine(1, "/"+strings.Repeat("a", oobMaxLine)),
	} {
		fe.files["oob-id:"+oobLogPath] = []byte(raw)
		if _, err := sb.OOBRecords(ctx); err == nil {
			t.Errorf("%s: want an error, not a silently shorter list", name)
		}
	}

	// At the cap the records are returned and the gap is logged; a cap
	// reached in an earlier epoch is not the current epoch's problem.
	var full strings.Builder
	for i := 1; i <= oobMaxRecords; i++ {
		full.WriteString(oobRecordLine(i, "/x"))
	}
	fe.files["oob-id:"+oobLogPath] = []byte(full.String() + rotationLine(1))
	if recs, err := sb.OOBRecords(ctx); err != nil || len(recs) != oobMaxRecords {
		t.Fatalf("rotated sink = %d records, %v", len(recs), err)
	}
	if strings.Contains(logBuf.String(), "record cap") {
		t.Errorf("warned about an earlier epoch's cap: %s", logBuf.String())
	}
	fe.files["oob-id:"+oobLogPath] = []byte(full.String())
	if recs, err := sb.OOBRecords(ctx); err != nil || len(recs) != oobMaxRecords {
		t.Fatalf("full sink = %d records, %v", len(recs), err)
	}
	if !strings.Contains(logBuf.String(), "record cap") {
		t.Errorf("no warning logged at the record cap: %s", logBuf.String())
	}

	// A sink that died has lost every callback since: an error, not an
	// incomplete list.
	oob := slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "oob-id" })
	fe.cs[oob].State = &container.State{Status: "exited", ExitCode: 2}
	if _, err := sb.OOBRecords(ctx); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Errorf("OOBRecords with the sink exited = %v", err)
	}
	fe.cs[oob].State = &container.State{Running: true, Status: "running"}

	if err := sb.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	if sb.OOBCallbackBase() != "" {
		t.Error("OOBCallbackBase after Teardown should be empty")
	}
}

func TestOracleHarness(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	h := sb.OracleHarness()
	if _, err := h.Send(ctx, core.HTTPRequest{URL: "/"}); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Send before Boot = %v", err)
	}
	if err := h.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	if h.BaseURL() != "http://zt-target:8080" || h.BaseURL() != sb.BaseURL() {
		t.Errorf("BaseURL = %q", h.BaseURL())
	}

	// Send runs the helper in zt-oracle, never in the attacker.
	resp, err := h.Send(ctx, core.HTTPRequest{Method: "POST", URL: "/login"})
	if err != nil || string(resp.Body) != "echo POST http://zt-target:8080/login" {
		t.Fatalf("Send = %q, %v", resp.Body, err)
	}
	if ex := fe.lastExec(); ex.id != "oracle-id" || !slices.Equal(ex.spec.Cmd, []string{toolboxBin, "send"}) {
		t.Errorf("Send exec = %s %v, want the helper in zt-oracle", ex.id, ex.spec.Cmd)
	}
	if _, err := h.Send(ctx, core.HTTPRequest{URL: "http://169.254.169.254/"}); err == nil {
		t.Error("the oracle's Send must stay on the target too")
	}

	before := len(fe.execs)
	if _, err := h.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrOracleExec) {
		t.Errorf("Exec = %v, want ErrOracleExec", err)
	}
	if len(fe.execs) != before {
		t.Error("a refused Exec must not reach any container")
	}

	if _, err := h.ExecService(ctx, "db", core.ExecRequest{Argv: []string{"psql"}}); err != nil || fe.lastExec().id != "db-id" {
		t.Errorf("ExecService = %v on %s", err, fe.lastExec().id)
	}
	fe.files["proxy-id:"+proxyLogPath] = []byte(`{"id":"px-a-000001","time":"2026-01-01T00:00:00Z","src":"172.32.0.3:4242","request":{"method":"GET","url":"/"}}` + "\n")
	if entries, err := h.ProxyLog(ctx); err != nil || len(entries) != 1 {
		t.Errorf("ProxyLog = %v, %v", entries, err)
	}
	if err := h.Reset(ctx); err != nil || len(fe.callsMatching("rm --stop --force --volumes -- db web")) != 1 {
		t.Errorf("Reset = %v, calls %v", err, fe.calls)
	}
	if err := h.Teardown(ctx); err != nil || sb.BaseURL() != "" {
		t.Errorf("Teardown = %v", err)
	}
}

func TestStopAttacker(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.StopAttacker(ctx); !errors.Is(err, ErrNotRunning) {
		t.Errorf("StopAttacker before Boot = %v", err)
	}
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	attacker := slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "attacker-id" })
	stopWorks := func(args []string) error {
		if slices.Contains(args, "stop") {
			fe.cs[attacker].State.Running = false
		}
		return nil
	}

	// The stop fails: the agent is locked out anyway, and a retry stops it.
	fe.composeFn = func(args []string) error {
		if slices.Contains(args, "stop") {
			return errors.New("daemon hiccup")
		}
		return nil
	}
	if err := sb.StopAttacker(ctx); err == nil {
		t.Fatal("want the stop error")
	}
	if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrAttackerStopped) {
		t.Errorf("Exec after a failed stop = %v, want ErrAttackerStopped", err)
	}
	// So is the oracle: zt-oracle is still the attack stage's.
	oracleDown(t, sb, fe)
	// The daemon still reports it running: not stopped, whatever compose said.
	fe.composeFn = nil
	if err := sb.StopAttacker(ctx); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("StopAttacker with the container still running = %v", err)
	}
	// The attacker stops, then rotating the OOB sink fails: a retry rotates
	// without stopping the attacker again.
	fe.composeFn = stopWorks
	rotate := []string{proxyBin, "oob-rotate", "-control", oobControlPath, "-to", "1"}
	rotations := 0
	fe.execFn = func(id string, s execSpec) (execOutput, error) {
		if !slices.Equal(s.Cmd, rotate) {
			return fe.isolated(id, s)
		}
		if id != "oob-id" {
			t.Errorf("oob-rotate ran in %s", id)
		}
		rotations++
		if rotations == 1 {
			return execOutput{ExitCode: 1, Stderr: []byte("ztproxy: oob-rotate: dial unix: connection refused\n")}, nil
		}
		return execOutput{Stdout: []byte("ok rotation 1 seq 0\n")}, nil
	}
	if err := sb.StopAttacker(ctx); err == nil || !strings.Contains(err.Error(), "rotate the OOB sink (exit 1): ztproxy: oob-rotate") || errors.Is(err, ErrOOBSinkDown) {
		t.Fatalf("StopAttacker with the rotation failing = %v", err)
	}
	oracleDown(t, sb, fe)
	if err := sb.StopAttacker(ctx); err != nil {
		t.Fatalf("StopAttacker = %v", err)
	}
	file := sb.composeFile
	if got := fe.callsMatching("compose -f " + file + " stop --timeout 5 -- zt-attacker"); len(got) != 3 {
		t.Errorf("stop calls = %v, want none after the attacker was confirmed stopped", got)
	}
	if rotations != 2 {
		t.Errorf("rotations = %d, want 2 (one failed, one retried)", rotations)
	}
	// The browser was replaced on each call that got past the attacker
	// stop, after that stop.
	if got := fe.generation(); got != 2 {
		t.Errorf("browser generation = %d, want 2", got)
	}

	// The agent's API is closed; the oracle's keeps working.
	if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrAttackerStopped) {
		t.Errorf("Exec = %v", err)
	}
	if _, err := sb.Send(ctx, core.HTTPRequest{URL: "/"}); !errors.Is(err, ErrAttackerStopped) {
		t.Errorf("Send = %v", err)
	}
	if _, err := sb.OracleHarness().Send(ctx, core.HTTPRequest{URL: "/"}); err != nil {
		t.Errorf("oracle Send after StopAttacker = %v", err)
	}
	fe.files["oob-id:"+oobLogPath] = []byte(oobRecordLine(1, "/cb"))
	if recs, err := sb.OOBRecords(ctx); err != nil || len(recs) != 1 {
		t.Errorf("OOBRecords after StopAttacker = %v, %v", recs, err)
	}

	// Idempotent, and Reset leaves the attacker alone.
	n, execs := len(fe.calls), len(fe.execs)
	if err := sb.StopAttacker(ctx); err != nil || len(fe.calls) != n || len(fe.execs) != execs {
		t.Errorf("StopAttacker after success = %v, calls %v, %d execs", err, fe.calls[n:], len(fe.execs)-execs)
	}
	if err := sb.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	for _, call := range fe.calls[n:] {
		if strings.Contains(call, svcAttacker) {
			t.Errorf("Reset touched the stopped attacker: %s", call)
		}
	}
	if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrAttackerStopped) {
		t.Errorf("Exec after Reset = %v", err)
	}

	// Teardown still removes everything, and a fresh Boot has an attacker.
	if err := sb.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	fresh := newFakeEngine()
	sb.newEngine = func(context.Context, string, string, *slog.Logger) (engine, error) { return fresh, nil }
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); err != nil {
		t.Errorf("Exec after a fresh Boot = %v", err)
	}
}

// TestStopAttackerSinkDown: a dead OOB sink costs out-of-band confirmation
// and nothing else. StopAttacker still stops the attacker and replaces the
// browser, then reports ErrOOBSinkDown, and keeps reporting it without doing
// anything again. A daemon that cannot say whether the sink runs is a plain,
// retryable failure.
func TestStopAttackerSinkDown(t *testing.T) {
	ctx := context.Background()
	rotate := []string{proxyBin, "oob-rotate", "-control", oobControlPath, "-to", "1"}
	boot := func(t *testing.T) (sb *Sandbox, fe *fakeEngine, attacker, oob int) {
		t.Helper()
		fe = newFakeEngine()
		sb, _ = newTestSandbox(t, fe)
		if err := sb.Boot(ctx); err != nil {
			t.Fatal(err)
		}
		attacker = slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "attacker-id" })
		oob = slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "oob-id" })
		fe.composeFn = func(args []string) error {
			if slices.Contains(args, "stop") {
				fe.cs[attacker].State.Running = false
			}
			return nil
		}
		return sb, fe, attacker, oob
	}
	// ended checks what a sink-down StopAttacker must still have done.
	ended := func(t *testing.T, sb *Sandbox, fe *fakeEngine, attacker int) {
		t.Helper()
		if fe.cs[attacker].State.Running {
			t.Error("the attacker still runs")
		}
		if got := fe.generation(); got != 1 {
			t.Errorf("browser generation = %d, want 1", got)
		}
		if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrAttackerStopped) {
			t.Errorf("Exec = %v, want ErrAttackerStopped", err)
		}
		if _, err := sb.OracleHarness().Send(ctx, core.HTTPRequest{URL: "/"}); err != nil {
			t.Errorf("oracle Send = %v", err)
		}
	}

	t.Run("dead before the call", func(t *testing.T) {
		sb, fe, attacker, oob := boot(t)
		fe.cs[oob].State = &container.State{Status: "exited", ExitCode: 2}
		fe.cs[oob].NetworkSettings.Networks[netName(netTarget)].IPAddress = "" // released, as by the daemon
		err := sb.StopAttacker(ctx)
		if !errors.Is(err, ErrOOBSinkDown) || !strings.Contains(err.Error(), "exited (exit 2)") {
			t.Fatalf("StopAttacker with the sink exited = %v, want ErrOOBSinkDown", err)
		}
		ended(t, sb, fe, attacker)
		if n := countExecs(fe, "oob-id", rotate); n != 0 {
			t.Errorf("%d rotations attempted on a dead sink", n)
		}
		if _, err := sb.OOBRecords(ctx); !errors.Is(err, ErrOOBSinkDown) {
			t.Errorf("OOBRecords = %v, want ErrOOBSinkDown", err)
		}
		n, execs := len(fe.calls), len(fe.execs)
		if err := sb.StopAttacker(ctx); !errors.Is(err, ErrOOBSinkDown) || len(fe.calls) != n || len(fe.execs) != execs {
			t.Errorf("second StopAttacker = %v, calls %v, %d execs; want the same error and nothing done", err, fe.calls[n:], len(fe.execs)-execs)
		}
	})

	t.Run("dies during the rotation", func(t *testing.T) {
		sb, fe, attacker, oob := boot(t)
		fe.execFn = func(id string, s execSpec) (execOutput, error) {
			if slices.Equal(s.Cmd, rotate) {
				fe.cs[oob].State = &container.State{Status: "exited", ExitCode: 137}
				return execOutput{}, errors.New("Error response from daemon: container is not running")
			}
			return fe.isolated(id, s)
		}
		if err := sb.StopAttacker(ctx); !errors.Is(err, ErrOOBSinkDown) {
			t.Fatalf("StopAttacker with the sink dying = %v, want ErrOOBSinkDown", err)
		}
		ended(t, sb, fe, attacker)
	})

	t.Run("the daemon cannot tell", func(t *testing.T) {
		sb, fe, attacker, _ := boot(t)
		fe.inspectErr = map[string]error{"oob-id": errors.New("daemon hiccup")}
		err := sb.StopAttacker(ctx)
		if err == nil || errors.Is(err, ErrOOBSinkDown) {
			t.Fatalf("StopAttacker with the sink's state unknown = %v, want a plain error", err)
		}
		oracleDown(t, sb, fe)
		fe.inspectErr = nil
		if err := sb.StopAttacker(ctx); err != nil {
			t.Fatalf("retried StopAttacker = %v", err)
		}
		if n := countExecs(fe, "oob-id", rotate); n != 1 {
			t.Errorf("rotations = %d, want 1", n)
		}
		if fe.cs[attacker].State.Running {
			t.Error("the attacker still runs")
		}
	})
}

// oracleDown checks that the oracle path refuses without reaching any
// container: the oracle harness's Send and DialBrowser return
// ErrOracleNotReady.
func oracleDown(t *testing.T, sb *Sandbox, fe *fakeEngine) {
	t.Helper()
	n := len(fe.events)
	if _, err := sb.OracleHarness().Send(context.Background(), core.HTTPRequest{URL: "/"}); !errors.Is(err, ErrOracleNotReady) {
		t.Errorf("oracle Send = %v, want ErrOracleNotReady", err)
	}
	if c, err := sb.DialBrowser(context.Background()); !errors.Is(err, ErrOracleNotReady) {
		t.Errorf("DialBrowser = %v, want ErrOracleNotReady", err)
		if c != nil {
			_ = c.Close()
		}
	}
	if ev := fe.events[n:]; len(ev) != 0 {
		t.Errorf("the refused oracle path reached the engine: %v", ev)
	}
}

// oracleUp checks that the oracle path works and runs in zt-oracle's
// current container.
func oracleUp(t *testing.T, sb *Sandbox, fe *fakeEngine) {
	t.Helper()
	cur := fe.currentOracle()
	if _, err := sb.OracleHarness().Send(context.Background(), core.HTTPRequest{URL: "/"}); err != nil {
		t.Errorf("oracle Send = %v", err)
	} else if ex := fe.lastExec(); ex.id != cur {
		t.Errorf("oracle Send ran in %s, want the current oracle %s", ex.id, cur)
	}
	c, err := sb.DialBrowser(context.Background())
	if err != nil {
		t.Errorf("DialBrowser = %v", err)
		return
	}
	_ = c.Close()
	if ev := fe.events[len(fe.events)-1]; !strings.HasPrefix(ev, "attach "+cur+" ") {
		t.Errorf("DialBrowser attached with %q, want the current oracle %s", ev, cur)
	}
}

func countExecs(fe *fakeEngine, id string, cmd []string) int {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	n := 0
	for _, e := range fe.execs {
		if e.id == id && slices.Equal(e.spec.Cmd, cmd) {
			n++
		}
	}
	return n
}

// TestReplaceOracle: every browser reset replaces zt-oracle and runs the
// new container through the boot-time steps, in order, and any step that
// fails fails the reset; a retry starts over.
func TestReplaceOracle(t *testing.T) {
	defer func(d time.Duration) { browserReadyWait = d }(browserReadyWait)
	browserReadyWait = 300 * time.Millisecond
	ctx := context.Background()
	boot := func(t *testing.T) (*Sandbox, *fakeEngine) {
		t.Helper()
		fe := newFakeEngine()
		sb, _ := newTestSandbox(t, fe)
		if err := sb.Boot(ctx); err != nil {
			t.Fatal(err)
		}
		if got := fe.callsMatching("-- " + svcOracle); len(got) != 0 {
			t.Errorf("Boot replaced the oracle it just started: %v", got)
		}
		return sb, fe
	}
	// replaced checks that the sandbox now uses the fake's current oracle,
	// a new one.
	replaced := func(t *testing.T, sb *Sandbox, fe *fakeEngine, old string) {
		t.Helper()
		if cur := fe.currentOracle(); cur == old || sb.oracleID != cur {
			t.Errorf("oracle = %s (sandbox uses %s), want a new container replacing %s", cur, sb.oracleID, old)
		}
		oracleUp(t, sb, fe)
	}

	t.Run("order", func(t *testing.T) {
		sb, fe := boot(t)
		for i := 1; i <= 2; i++ {
			old := sb.oracleID
			n := len(fe.events)
			if err := sb.Reset(ctx); err != nil {
				t.Fatalf("Reset %d: %v", i, err)
			}
			replaced(t, sb, fe, old)
			if fe.generation() != i {
				t.Errorf("browser generation after Reset %d = %d", i, fe.generation())
			}
			cur := fe.currentOracle()
			ev := fe.events[n:]
			at := func(desc string, match func(string) bool) int {
				t.Helper()
				for j, e := range ev {
					if match(e) {
						return j
					}
				}
				t.Fatalf("Reset %d: no %s in\n%s", i, desc, strings.Join(ev, "\n"))
				return -1
			}
			has := func(sub ...string) func(string) bool {
				return func(e string) bool {
					for _, s := range sub {
						if !strings.Contains(e, s) {
							return false
						}
					}
					return true
				}
			}
			oracleProbe := func(e string) bool {
				return strings.HasPrefix(e, "exec "+cur+" ") && strings.Contains(e, " probe ") && strings.Contains(e, "1.1.1.1:443")
			}
			steps := []int{
				at("target readiness probe", has("exec proxy-id", "probe", "web:3000")),
				at("removal", has("rm --stop --force -- "+svcOracle)),
				at("creation", has("up --no-start --no-build -- "+svcOracle)),
				at("start", has("up --detach --no-build --no-recreate -- "+svcOracle)),
				at("oracle egress row", oracleProbe),
				at("wait for DevTools", has("exec "+cur+" ", "probe", "-timeout "+probeTimeout.String()+" "+devtoolsAddr)),
				at("loopback check", has("exec proxy-id", "probe", "zt-oracle:9222 "+testOracleIP+":9222")),
				at("version read", has("attach "+cur+" ")),
			}
			if !slices.IsSorted(steps) {
				t.Errorf("Reset %d steps out of order (%v):\n%s", i, steps, strings.Join(ev, "\n"))
			}
			// The attacker runs, so both sides of attacker <-> oracle are
			// probed, as is the OOB sink's route to the new oracle.
			at("attacker probe of the oracle", has("exec attacker-id", "probe", "zt-oracle:9222 "+testOracleIP+":9222"))
			at("OOB probe of the oracle", has("exec oob-id", "probe", testOracleIP+":9222"))
			if j := at("oracle egress row", oracleProbe); !strings.Contains(ev[j], testAttackerIP+":80") {
				t.Errorf("oracle row skips the running attacker: %s", ev[j])
			}
		}
	})

	t.Run("new address", func(t *testing.T) {
		sb, fe := boot(t)
		fe.nextOracleIP = "172.32.0.9"
		probeAnswer("proxy-id", "172.32.0.9:9222", answered)(fe) // nothing listens there
		n := len(fe.events)
		if err := sb.Reset(ctx); err != nil {
			t.Fatal(err)
		}
		if sb.harnessIPs[svcOracle] != "172.32.0.9" {
			t.Errorf("oracle address = %s, want the new 172.32.0.9", sb.harnessIPs[svcOracle])
		}
		for _, who := range []string{"exec oob-id", "exec attacker-id", "exec proxy-id"} {
			found := false
			for _, e := range fe.events[n:] {
				found = found || strings.HasPrefix(e, who) && strings.Contains(e, "172.32.0.9:9222")
			}
			if !found {
				t.Errorf("no %s probe of the new address", who)
			}
		}
	})

	t.Run("attacker stopped", func(t *testing.T) {
		sb, fe := boot(t)
		attacker := slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "attacker-id" })
		fe.composeFn = func(args []string) error {
			if slices.Contains(args, "stop") {
				// A stopped container has no address.
				fe.cs[attacker].State.Running = false
				fe.cs[attacker].NetworkSettings.Networks[netName(netAttack)].IPAddress = ""
			}
			return nil
		}
		for _, step := range []func() error{func() error { return sb.StopAttacker(ctx) }, func() error { return sb.Reset(ctx) }} {
			old, n := sb.oracleID, len(fe.events)
			if err := step(); err != nil {
				t.Fatal(err)
			}
			replaced(t, sb, fe, old)
			for _, e := range fe.events[n:] {
				if strings.HasPrefix(e, "exec attacker-id") || strings.Contains(e, testAttackerIP) {
					t.Errorf("probe involving the stopped attacker: %s", e)
				}
			}
		}
	})

	t.Run("OOB sink down", func(t *testing.T) {
		sb, fe := boot(t)
		oob := slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "oob-id" })
		fe.cs[oob].State = &container.State{Status: "exited"}
		fe.cs[oob].NetworkSettings.Networks[netName(netTarget)].IPAddress = ""
		old, n := sb.oracleID, len(fe.events)
		if err := sb.Reset(ctx); err != nil {
			t.Fatalf("Reset with the sink down = %v", err)
		}
		replaced(t, sb, fe, old)
		for _, e := range fe.events[n:] {
			if strings.HasPrefix(e, "exec oob-id") {
				t.Errorf("probe from the dead sink: %s", e)
			}
		}
	})

	// Nothing is read from the old container, which may be compromised:
	// the reset neither attaches to it nor runs anything in it.
	t.Run("the old container is not touched", func(t *testing.T) {
		sb, fe := boot(t)
		old, n := sb.oracleID, len(fe.events)
		if err := sb.Reset(ctx); err != nil {
			t.Fatalf("Reset = %v", err)
		}
		for _, e := range fe.events[n:] {
			if strings.HasPrefix(e, "attach "+old+" ") || strings.HasPrefix(e, "exec "+old+" ") {
				t.Errorf("Reset reached into the old container: %s", e)
			}
		}
		replaced(t, sb, fe, old)
	})

	failOn := func(sub string, err error) func(fe *fakeEngine) {
		return func(fe *fakeEngine) {
			fe.composeFn = func(args []string) error {
				if strings.Contains(strings.Join(args, " "), sub) {
					return err
				}
				return nil
			}
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(fe *fakeEngine)
		want  string
	}{
		{"removal fails", failOn("rm --stop --force -- "+svcOracle, errors.New("daemon hiccup")), "remove zt-oracle: daemon hiccup"},
		{"creation fails", failOn("up --no-start --no-build -- "+svcOracle, errors.New("no space left")), "recreate zt-oracle: no space left"},
		{"the new container breaks the policy", func(fe *fakeEngine) {
			fe.oracleMut = func(c *container.InspectResponse) { c.HostConfig.Privileged = true }
		}, "recreate zt-oracle: sandbox: container run-test-zt-oracle-1 (service zt-oracle) violates the sandbox policy: privileged"},
		{"start fails", failOn("up --detach --no-build --no-recreate -- "+svcOracle, errors.New("exit 1")), "start the new zt-oracle: exit 1"},
		{"the new container is missing", func(fe *fakeEngine) {
			fe.composeFn = func(args []string) error {
				if strings.Contains(strings.Join(args, " "), "--detach --no-build --no-recreate -- "+svcOracle) {
					fe.cs = slices.DeleteFunc(fe.cs, func(c container.InspectResponse) bool { return c.Config.Labels[labelService] == svcOracle })
				}
				return nil
			}
		}, "harness container zt-oracle not found"},
		{"the old container stays", func(fe *fakeEngine) {
			fe.oracleMut = func(c *container.InspectResponse) { c.ID = "oracle-id" }
		}, "zt-oracle was not replaced: container oracle-id is still there"},
		{"the new oracle reaches the internet", probeAnswer("oracle-id-1", "1.1.1.1:443", answered), "zt-oracle can reach 1.1.1.1:443"},
		{"the new oracle reaches the attacker", probeAnswer("oracle-id-1", testAttackerIP+":80", answered), "zt-oracle can reach " + testAttackerIP + ":80"},
		{"the new oracle routes to the attack network", probeAnswer("oracle-id-1", testProxyAttackIP+":8080", connected), "zt-oracle can reach " + testProxyAttackIP + ":8080"},
		{"the new oracle routes to the target network", probeAnswer("oracle-id-1", testProxyTargetIP+":8080", connected), "zt-oracle can reach " + testProxyTargetIP + ":8080"},
		{"the new oracle cannot reach the target", probeAnswer("oracle-id-1", "zt-target:8080", silent), "inconclusive: zt-oracle cannot reach the expected zt-target:8080"},
		{"the attacker reaches the new oracle", probeAnswer("attacker-id", testOracleIP+":9222", answered), "zt-attacker can reach " + testOracleIP + ":9222"},
		{"the OOB sink reaches the new oracle", probeAnswer("oob-id", testOracleIP+":9222", answered), "zt-oob can reach " + testOracleIP + ":9222"},
		{"the new browser never listens", probeAnswer("oracle-id-1", devtoolsAddr, silent), "never opened its DevTools port"},
		{"the new DevTools is open to the network", probeAnswer("proxy-id", testOracleIP+":9222", connected), "accepts connections"},
		{"the new browser answers garbage", func(fe *fakeEngine) {
			fe.attachFn = devtoolsAnswer(func(w io.Writer) { _, _ = io.WriteString(w, "SSH-2.0-OpenSSH_9.6\r\n") })
		}, "does not answer /json/version (last: sandbox: read the browser's version: malformed HTTP"},
		// The error names what the browser answered, not the later attempt
		// that the deadline cut short.
		{"the new browser has no identity, then hangs", func(fe *fakeEngine) {
			noIdentity := devtoolsAnswer(func(w io.Writer) {
				_, _ = io.WriteString(w, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
			})
			attached := 0
			fe.attachFn = func(id string, cmd []string) (execStream, error) {
				if attached++; attached == 1 {
					return noIdentity(id, cmd)
				}
				client, _ := net.Pipe() // never announces readiness
				return pipeStream{client}, nil
			}
		}, "does not answer /json/version (last: sandbox: the browser's version has no webSocketDebuggerUrl)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb, fe := boot(t)
			tc.setup(fe)
			if err := sb.Reset(ctx); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Reset = %v, want it to mention %q", err, tc.want)
			}
			// The failed container is not used, and nothing of the failed
			// replacement is left: only a failed removal of the old
			// container leaves that one in place.
			oracleDown(t, sb, fe)
			left := ""
			if tc.name == "removal fails" {
				left = "oracle-id"
			}
			if cur := fe.currentOracle(); cur != left {
				t.Errorf("after the failure zt-oracle is %q, want %q", cur, left)
			}
			// Once the fault is gone, a retry replaces the oracle.
			fe.composeFn, fe.oracleMut, fe.execFn, fe.attachFn = nil, nil, fe.isolated, fe.browser
			old := fe.currentOracle()
			if err := sb.Reset(ctx); err != nil {
				t.Fatalf("Reset after the fault = %v", err)
			}
			replaced(t, sb, fe, old)
		})
	}

	// The failed container is removed even when the caller's context has
	// ended, so it cannot fail every later Reset.
	t.Run("cleanup after the context ends", func(t *testing.T) {
		sb, fe := boot(t)
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		fe.oracleMut = func(c *container.InspectResponse) { c.HostConfig.Privileged = true }
		fe.composeFn = func(args []string) error {
			if strings.Contains(strings.Join(args, " "), "up --no-start --no-build -- "+svcOracle) {
				cancel() // the caller gives up while the new container is checked
			}
			return nil
		}
		if err := sb.Reset(cctx); err == nil || !strings.Contains(err.Error(), "violates the sandbox policy") {
			t.Fatalf("Reset = %v, want the policy failure", err)
		}
		if cur := fe.currentOracle(); cur != "" {
			t.Fatalf("the violating zt-oracle %s was left behind", cur)
		}
		fe.composeFn, fe.oracleMut = nil, nil
		if err := sb.Reset(ctx); err != nil {
			t.Fatalf("Reset after the fault = %v", err)
		}
		replaced(t, sb, fe, "")
	})

	// Once StopAttacker has succeeded, calling it again does nothing: after
	// a failed Reset it returns nil and leaves the oracle path closed until
	// a Reset succeeds.
	t.Run("StopAttacker after a failed Reset", func(t *testing.T) {
		sb, fe := boot(t)
		attacker := slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "attacker-id" })
		fault := false
		fe.composeFn = func(args []string) error {
			if slices.Contains(args, "stop") {
				fe.cs[attacker].State.Running = false
			}
			if fault && strings.Contains(strings.Join(args, " "), "rm --stop --force --volumes") {
				return errors.New("daemon hiccup")
			}
			return nil
		}
		if err := sb.StopAttacker(ctx); err != nil {
			t.Fatal(err)
		}
		fault = true
		if err := sb.Reset(ctx); err == nil {
			t.Fatal("want the Reset fault")
		}
		if err := sb.StopAttacker(ctx); err != nil {
			t.Errorf("StopAttacker = %v, want nil (it has nothing left to do)", err)
		}
		oracleDown(t, sb, fe)
		fault = false
		if err := sb.Reset(ctx); err != nil {
			t.Fatal(err)
		}
		oracleUp(t, sb, fe)
	})

	// A call that fails before it reaches the replacement leaves the
	// previous phase's zt-oracle in place, and the oracle path closed.
	t.Run("failure before the replacement", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			call func(sb *Sandbox) error
			sub  string
		}{
			{"Reset: the target removal fails", func(sb *Sandbox) error { return sb.Reset(ctx) }, "rm --stop --force --volumes -- db web"},
			{"Reset: the target restart fails", func(sb *Sandbox) error { return sb.Reset(ctx) }, "up --detach --no-build --no-recreate -- db web"},
			{"StopAttacker: the attacker stop fails", func(sb *Sandbox) error { return sb.StopAttacker(ctx) }, "stop --timeout 5 -- " + svcAttacker},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sb, fe := boot(t)
				attacker := slices.IndexFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "attacker-id" })
				fault := true
				fe.composeFn = func(args []string) error {
					if fault && strings.Contains(strings.Join(args, " "), tc.sub) {
						return errors.New("daemon hiccup")
					}
					if slices.Contains(args, "stop") {
						fe.cs[attacker].State.Running = false
					}
					return nil
				}
				// A connection to the old browser, held from before the call
				// (the fake browser answers nothing until asked), and one the
				// caller has already closed.
				held, err := sb.DialBrowser(ctx)
				if err != nil {
					t.Fatal(err)
				}
				done, err := sb.DialBrowser(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_ = done.Close()
				if n := len(sb.browserConns); n != 1 {
					t.Errorf("%d connections tracked, want only the open one", n)
				}
				if err := tc.call(sb); err == nil || !strings.Contains(err.Error(), "daemon hiccup") {
					t.Fatalf("call = %v, want the fault", err)
				}
				if cur := fe.currentOracle(); cur != "oracle-id" {
					t.Fatalf("oracle = %s, want the untouched oracle-id", cur)
				}
				// The old browser is still there, but the held connection
				// no longer reaches it.
				_ = held.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := held.Write([]byte("GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9222\r\n\r\n")); err == nil {
					if _, err := held.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
						t.Errorf("held connection still works after the failed call (read err %v)", err)
					}
				}
				if n := len(sb.browserConns); n != 0 {
					t.Errorf("%d connections still tracked after the call", n)
				}
				oracleDown(t, sb, fe)
				fault = false
				if err := tc.call(sb); err != nil {
					t.Fatalf("retry = %v", err)
				}
				replaced(t, sb, fe, "oracle-id")
			})
		}
	})
}

// devtoolsAnswer plays `ztproxy pipe -announce` connected to something on
// the DevTools port that reads one request and answers with reply.
func devtoolsAnswer(reply func(w io.Writer)) func(string, []string) (execStream, error) {
	return func(string, []string) (execStream, error) {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			if _, err := io.WriteString(server, pipeReadyLine); err != nil {
				return
			}
			if _, err := http.ReadRequest(bufio.NewReader(server)); err != nil {
				return
			}
			reply(server)
		}()
		return pipeStream{client}, nil
	}
}

// TestBrowserIdentityBoundsTheAnswer: a compromised zt-oracle that answers
// /json/version with an endless header gets maxVersionAnswer bytes read,
// not as many as it can send before the deadline.
func TestBrowserIdentityBoundsTheAnswer(t *testing.T) {
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	var sent atomic.Int64
	fe.attachFn = devtoolsAnswer(func(w io.Writer) {
		n, _ := io.WriteString(w, "HTTP/1.1 200 OK\r\nX-Flood: ")
		sent.Add(int64(n))
		chunk := strings.Repeat("a", 4<<10)
		for {
			n, err := io.WriteString(w, chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sb.mu.Lock()
	_, err := sb.browserIdentity(ctx)
	sb.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "read the browser's version") {
		t.Fatalf("browserIdentity = %v, want a read error", err)
	}
	if ctx.Err() != nil {
		t.Error("browserIdentity ran until the deadline instead of stopping at the cap")
	}
	// net.Pipe hands over only what the reader takes.
	if got := sent.Load(); got > maxVersionAnswer+int64(len(pipeReadyLine)) {
		t.Errorf("read %d bytes of the answer, want at most %d", got, maxVersionAnswer)
	}
}

func TestEntry(t *testing.T) {
	ctx := context.Background()
	sb, _ := newTestSandbox(t, newFakeEngine())
	if svc, port := sb.Entry(); svc != "" || port != 0 {
		t.Errorf("Entry before Boot = %q %d", svc, port)
	}
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	if svc, port := sb.Entry(); svc != "web" || port != 3000 {
		t.Errorf("Entry = %q %d, want the detected web:3000", svc, port)
	}
	if err := sb.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	if svc, port := sb.Entry(); svc != "web" || port != 3000 {
		t.Errorf("Entry after Teardown = %q %d, want it kept for the run record", svc, port)
	}
}

func TestEgressPlan(t *testing.T) {
	gateways := []string{"172.30.0.1", "172.31.0.1", "172.32.0.1"}
	ips := map[string]string{
		svcAttacker: testAttackerIP, svcOOB: testOOBIP, svcOracle: testOracleIP,
		proxyOn(netAttack): testProxyAttackIP, proxyOn(netTarget): testProxyTargetIP,
	}
	plan := egressPlan(gateways, ips)
	negative := egressTargets(gateways)
	want := map[string]struct {
		bin          string
		extra, reach []string
	}{
		svcAttacker: {toolboxBin, []string{"zt-oob:8081", "172.31.0.4:8081", "zt-oracle:9222", "172.32.0.3:9222", "zt-target:8080"}, []string{"zt-target:8080"}},
		svcProxy:    {proxyBin, []string{"zt-oob:8081"}, []string{"zt-oob:8081"}},
		svcOOB:      {proxyBin, []string{"172.30.0.3:80", "172.32.0.3:9222"}, nil},
		svcOracle:   {toolboxBin, []string{"zt-oob:8081", "172.31.0.4:8081", "172.30.0.3:80", "172.30.0.2:8080", "172.31.0.2:8080", "zt-target:8080"}, []string{"zt-target:8080"}},
	}
	if len(plan) != len(want) {
		t.Fatalf("plan covers %d containers, want %d", len(plan), len(want))
	}
	for _, c := range plan {
		w, ok := want[c.svc]
		if !ok {
			t.Errorf("unexpected container %s in the plan", c.svc)
			continue
		}
		if c.bin != w.bin {
			t.Errorf("%s probes with %s, want %s", c.svc, c.bin, w.bin)
		}
		if got := c.targets; !slices.Equal(got, append(slices.Clone(negative), w.extra...)) {
			t.Errorf("%s targets =\n%v\nwant the internet/host set plus %v", c.svc, got, w.extra)
		}
		if !slices.Equal(c.mustConnect, w.reach) {
			t.Errorf("%s must connect to %v, want %v", c.svc, c.mustConnect, w.reach)
		}
		for _, gw := range gateways {
			if !slices.Contains(c.targets, gw+":22") {
				t.Errorf("%s does not probe gateway %s", c.svc, gw)
			}
		}
	}
}

// TestOracleEgressPlan: a replaced zt-oracle is checked again in full, on
// its new address, and against the attacker and the OOB sink only while
// they run.
func TestOracleEgressPlan(t *testing.T) {
	gateways := []string{"172.30.0.1", "172.31.0.1", "172.32.0.1"}
	negative := egressTargets(gateways)
	const newOracleIP = "172.32.0.9"
	ips := map[string]string{
		svcAttacker: testAttackerIP, svcOOB: testOOBIP, svcOracle: newOracleIP,
		proxyOn(netAttack): testProxyAttackIP, proxyOn(netTarget): testProxyTargetIP,
	}
	type row struct {
		bin            string
		targets, reach []string
	}
	oracleRow := func(attacker bool) row {
		extra := []string{"zt-oob:8081", "172.31.0.4:8081"}
		if attacker {
			extra = append(extra, "172.30.0.3:80")
		}
		// The proxy runs in every case, so these probes stay.
		extra = append(extra, "172.30.0.2:8080", "172.31.0.2:8080")
		return row{toolboxBin, append(append(slices.Clone(negative), extra...), "zt-target:8080"), []string{"zt-target:8080"}}
	}
	oobRow := row{proxyBin, []string{newOracleIP + ":9222"}, nil}
	attackerRow := row{toolboxBin, []string{"zt-oracle:9222", newOracleIP + ":9222"}, nil}
	for _, tc := range []struct {
		name    string
		running map[string]bool
		want    map[string]row
	}{
		{"all running", map[string]bool{svcAttacker: true, svcOOB: true, svcProxy: true, svcOracle: true},
			map[string]row{svcOracle: oracleRow(true), svcOOB: oobRow, svcAttacker: attackerRow}},
		{"attacker stopped", map[string]bool{svcOOB: true, svcProxy: true, svcOracle: true},
			map[string]row{svcOracle: oracleRow(false), svcOOB: oobRow}},
		{"OOB sink down", map[string]bool{svcAttacker: true, svcProxy: true, svcOracle: true},
			map[string]row{svcOracle: oracleRow(true), svcAttacker: attackerRow}},
		{"both stopped", map[string]bool{svcProxy: true, svcOracle: true},
			map[string]row{svcOracle: oracleRow(false)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := oracleEgressPlan(gateways, ips, tc.running)
			if len(plan) != len(tc.want) {
				t.Fatalf("plan = %+v, want rows for %v", plan, slices.Collect(maps.Keys(tc.want)))
			}
			for _, c := range plan {
				w, ok := tc.want[c.svc]
				if !ok {
					t.Errorf("unexpected row for %s: %+v", c.svc, c)
					continue
				}
				if c.bin != w.bin || !slices.Equal(c.targets, w.targets) || !slices.Equal(c.mustConnect, w.reach) {
					t.Errorf("%s row = %s %v (must connect %v)\nwant %s %v (must connect %v)", c.svc, c.bin, c.targets, c.mustConnect, w.bin, w.targets, w.reach)
				}
			}
		})
	}
	// The full plan is left as it was.
	before := egressPlan(gateways, ips)
	_ = oracleEgressPlan(gateways, ips, nil)
	if after := egressPlan(gateways, ips); !reflect.DeepEqual(before, after) {
		t.Error("oracleEgressPlan changed egressPlan's result")
	}
}
