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
	"reflect"
	"slices"
	"strings"
	"sync"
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
		sb, fe, attacker, oob := boot(t)
		fe.cs[oob].ID = "elsewhere" // inspecting oob-id fails
		err := sb.StopAttacker(ctx)
		if err == nil || errors.Is(err, ErrOOBSinkDown) {
			t.Fatalf("StopAttacker with the sink's state unknown = %v, want a plain error", err)
		}
		fe.cs[oob].ID = "oob-id"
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

// TestBrowserReset: Reset ends with a new victim browser, and a reset that
// cannot show a new browser answering is an error.
func TestBrowserReset(t *testing.T) {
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
		if countExecs(fe, "oracle-id", sweepOracleCmd) != 0 {
			t.Error("Boot must not reset the browser it just started")
		}
		return sb, fe
	}

	t.Run("reset", func(t *testing.T) {
		sb, fe := boot(t)
		for i := 1; i <= 2; i++ {
			if err := sb.Reset(ctx); err != nil {
				t.Fatalf("Reset %d: %v", i, err)
			}
			if got := countExecs(fe, "oracle-id", sweepOracleCmd); got != i || fe.generation() != i {
				t.Errorf("after Reset %d: %d sweeps, generation %d", i, got, fe.generation())
			}
		}
	})

	t.Run("the old browser survives the sweep", func(t *testing.T) {
		sb, fe := boot(t)
		fe.execFn = func(id string, s execSpec) (execOutput, error) {
			if slices.Equal(s.Cmd, sweepOracleCmd) {
				return execOutput{}, nil // reports success, kills nothing
			}
			return fe.isolated(id, s)
		}
		if err := sb.Reset(ctx); err == nil || !strings.Contains(err.Error(), "the old browser still answers") {
			t.Errorf("Reset = %v, want the reset to fail", err)
		}
	})

	t.Run("the sweep fails", func(t *testing.T) {
		sb, fe := boot(t)
		fe.execFn = func(id string, s execSpec) (execOutput, error) {
			if slices.Equal(s.Cmd, sweepOracleCmd) {
				return execOutput{ExitCode: 1, Stderr: []byte("ztproxy: sweep: processes [31] survive after 5s\n")}, nil
			}
			return fe.isolated(id, s)
		}
		if err := sb.Reset(ctx); err == nil || !strings.Contains(err.Error(), "sweep failed (exit 1): ztproxy: sweep: processes [31] survive") {
			t.Errorf("Reset = %v", err)
		}
	})

	t.Run("the browser is between two runs", func(t *testing.T) {
		sb, fe := boot(t)
		refused := true
		fe.attachFn = func(id string, cmd []string) (execStream, error) {
			if refused {
				refused = false
				return fakeDaemon(t, true, func(c *net.TCPConn) {
					frame(c, stdcopy.Stderr, "ztproxy: dial tcp 127.0.0.1:9222: connect: connection refused\n")
				}), nil
			}
			return fe.browser(id, cmd)
		}
		// Nothing to compare with: the next browser to answer is a new
		// one. The sweep still runs, since a process other than Chrome
		// may be left.
		if err := sb.Reset(ctx); err != nil {
			t.Errorf("Reset = %v", err)
		}
		if got := countExecs(fe, "oracle-id", sweepOracleCmd); got != 1 {
			t.Errorf("sweeps = %d, want 1", got)
		}
	})

	t.Run("the sweep fails between two runs", func(t *testing.T) {
		sb, fe := boot(t)
		fe.attachFn = func(string, []string) (execStream, error) {
			return fakeDaemon(t, true, func(c *net.TCPConn) {
				frame(c, stdcopy.Stderr, "ztproxy: dial tcp 127.0.0.1:9222: connect: connection refused\n")
			}), nil
		}
		fe.execFn = func(id string, s execSpec) (execOutput, error) {
			if slices.Equal(s.Cmd, sweepOracleCmd) {
				return execOutput{ExitCode: 1, Stderr: []byte("ztproxy: sweep: found no supervisor: PID 1 has no child\n")}, nil
			}
			return fe.isolated(id, s)
		}
		if err := sb.Reset(ctx); err == nil || !strings.Contains(err.Error(), "sweep failed") {
			t.Errorf("Reset = %v, want the failed sweep reported", err)
		}
	})

	t.Run("the new browser's DevTools is open to the network", func(t *testing.T) {
		sb, fe := boot(t)
		probeAnswer("proxy-id", testOracleIP+":9222", connected)(fe)
		if err := sb.Reset(ctx); err == nil || !strings.Contains(err.Error(), "accepts connections") {
			t.Errorf("Reset = %v, want the loopback check to fail", err)
		}
	})

	t.Run("the browser answers garbage", func(t *testing.T) {
		sb, fe := boot(t)
		fe.attachFn = func(string, []string) (execStream, error) { return fakeDaemon(t, true, pipeDaemon), nil }
		if err := sb.Reset(ctx); err == nil || !strings.Contains(err.Error(), "no webSocketDebuggerUrl") {
			t.Errorf("Reset = %v", err)
		}
		if countExecs(fe, "oracle-id", sweepOracleCmd) != 0 {
			t.Error("a browser that cannot be identified must not be killed blind")
		}
	})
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
	ips := map[string]string{svcAttacker: testAttackerIP, svcOOB: testOOBIP, svcOracle: testOracleIP}
	plan := egressPlan(gateways, ips)
	negative := egressTargets(gateways)
	want := map[string]struct {
		bin          string
		extra, reach []string
	}{
		svcAttacker: {toolboxBin, []string{"zt-oob:8081", "172.31.0.4:8081", "zt-oracle:9222", "172.32.0.3:9222", "zt-target:8080"}, []string{"zt-target:8080"}},
		svcProxy:    {proxyBin, []string{"zt-oob:8081"}, []string{"zt-oob:8081"}},
		svcOOB:      {proxyBin, []string{"172.30.0.3:80", "172.32.0.3:9222"}, nil},
		svcOracle:   {toolboxBin, []string{"zt-oob:8081", "172.31.0.4:8081", "172.30.0.3:80", "zt-target:8080"}, []string{"zt-target:8080"}},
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
// its new address, and against the attacker only while the attacker runs.
func TestOracleEgressPlan(t *testing.T) {
	gateways := []string{"172.30.0.1", "172.31.0.1", "172.32.0.1"}
	negative := egressTargets(gateways)
	const newOracleIP = "172.32.0.9"
	type row struct {
		bin            string
		targets, reach []string
	}
	for _, tc := range []struct {
		name    string
		running bool
		ips     map[string]string
		want    map[string]row
	}{
		{
			name:    "attacker running",
			running: true,
			ips:     map[string]string{svcAttacker: testAttackerIP, svcOOB: testOOBIP, svcOracle: newOracleIP},
			want: map[string]row{
				svcOracle:   {toolboxBin, append(slices.Clone(negative), "zt-oob:8081", "172.31.0.4:8081", "172.30.0.3:80", "zt-target:8080"), []string{"zt-target:8080"}},
				svcOOB:      {proxyBin, []string{newOracleIP + ":9222"}, nil},
				svcAttacker: {toolboxBin, []string{"zt-oracle:9222", newOracleIP + ":9222"}, nil},
			},
		},
		{
			name: "attacker stopped",
			ips:  map[string]string{svcOOB: testOOBIP, svcOracle: newOracleIP},
			want: map[string]row{
				svcOracle: {toolboxBin, append(slices.Clone(negative), "zt-oob:8081", "172.31.0.4:8081", "zt-target:8080"), []string{"zt-target:8080"}},
				svcOOB:    {proxyBin, []string{newOracleIP + ":9222"}, nil},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := oracleEgressPlan(gateways, tc.ips, tc.running)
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
	ips := map[string]string{svcAttacker: testAttackerIP, svcOOB: testOOBIP, svcOracle: testOracleIP}
	before := egressPlan(gateways, ips)
	_ = oracleEgressPlan(gateways, ips, false)
	if after := egressPlan(gateways, ips); !reflect.DeepEqual(before, after) {
		t.Error("oracleEgressPlan changed egressPlan's result")
	}
}
