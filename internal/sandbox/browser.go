package sandbox

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// pipeReadyLine is what `ztproxy pipe -announce` writes once its TCP
// connection is up (pipeReady in ztproxy/pipe.go; a test pins the two).
const pipeReadyLine = "ztpipe-ready\n"

const (
	// browserDialWait bounds how long DialBrowser keeps retrying while
	// Chrome is not listening yet (just booted, or restarting after a crash).
	browserDialWait = 15 * time.Second
	// pipeReadyWait bounds the wait for one pipe's ready line (and is
	// clipped to the caller's own deadline).
	pipeReadyWait = 10 * time.Second
	// stderrKeep is how much of a pipe's stderr is kept for error messages.
	stderrKeep = 4 << 10
	// maxVersionAnswer caps what browserIdentity reads of the browser's
	// answer to /json/version.
	maxVersionAnswer = 64 << 10
	// oracleCleanupTimeout bounds the removal of a replacement zt-oracle
	// that failed, which runs even when the caller's context has ended.
	oracleCleanupTimeout = 30 * time.Second
)

// errBrowserNotListening marks a dial that failed because nothing listens on
// the DevTools port yet; DialBrowser retries those.
var errBrowserNotListening = errors.New("sandbox: the victim browser is not listening")

// DialBrowser opens a fresh connection to the victim browser's DevTools
// endpoint, which listens only on the loopback of the zt-oracle container. It
// runs `ztproxy pipe` there through docker exec (stdin attached, no TTY) and
// returns the exec stream as a net.Conn: Write goes to the pipe's stdin and so
// to Chrome, Read returns what Chrome sent, Close half-closes stdin and then
// closes the stream. Read and write deadlines apply to the stream.
//
// Each call is an independent exec and TCP connection. While Chrome is not
// listening yet (or is being restarted by its supervisor), DialBrowser
// retries for a bounded time. Chrome's DevTools HTTP endpoint accepts only a
// Host header that is an IP address or "localhost", for example
// "127.0.0.1:9222".
//
// From the start of a StopAttacker or Reset call until a call that replaces
// zt-oracle succeeds, DialBrowser returns ErrOracleNotReady. Connections it
// returned earlier are closed when such a call starts, whether or not it
// gets as far as the replacement, and by Teardown.
func (s *Sandbox) DialBrowser(ctx context.Context) (net.Conn, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return nil, ErrNotRunning
	}
	if !s.oracleReady {
		return nil, ErrOracleNotReady
	}
	deadline := clipDeadline(ctx, browserDialWait)
	for {
		c, err := s.dialBrowserOnce(ctx, deadline)
		if err == nil {
			s.trackBrowserConn(c)
			return c, nil
		}
		if !errors.Is(err, errBrowserNotListening) || time.Now().Add(250*time.Millisecond).After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("sandbox: dial browser: %w", context.Cause(ctx))
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// clipDeadline is now+d, or ctx's deadline if that comes first.
func clipDeadline(ctx context.Context, d time.Duration) time.Time {
	deadline := time.Now().Add(d)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		return dl
	}
	return deadline
}

// dialBrowserOnce makes one attempt; the wait for the pipe's ready line ends
// at pipeReadyWait or at deadline, whichever comes first. Callers hold mu.
func (s *Sandbox) dialBrowserOnce(ctx context.Context, deadline time.Time) (*execConn, error) {
	st, err := s.eng.attach(ctx, s.oracleID, []string{toolboxBin, "pipe", "-announce", devtoolsAddr})
	if err != nil {
		return nil, err
	}
	c := newExecConn(st, execAddr(svcOracle+"/"+devtoolsAddr))
	if ready := time.Now().Add(pipeReadyWait); ready.Before(deadline) {
		deadline = ready
	}
	if err := c.awaitReady(ctx, deadline); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// replaceOracle replaces the victim browser by replacing its container. It
// removes zt-oracle, and with it every process inside (the kernel tears down
// the container's PID namespace as a whole, whatever those processes did to
// hide or to protect themselves) and its writable layer, then brings up a
// new one through the steps Boot uses: create, runtime policy check, start,
// lookup (the new container may have a new address), the egress checks that
// involve zt-oracle (oracleEgressPlan), the wait for DevTools and the
// loopback check. Last, the browser must answer DevTools' /json/version.
// Nothing is read from the old container first: a new container cannot hold
// the old browser, and the old one may be compromised. Any failure is
// returned, and a retry starts over. A failure after the old container
// is gone also removes the new one, whatever state it reached: one that
// broke the policy would fail every later check of the project, and one
// that failed a later check must not be left running. That removal runs
// even if ctx has ended. Callers hold mu exclusively, so no DialBrowser or
// oracle Send runs meanwhile, and they keep the oracle path closed until
// the whole call has succeeded (see oracleReady); connections DialBrowser
// returned earlier break with the old container.
func (s *Sandbox) replaceOracle(ctx context.Context) (err error) {
	old := s.oracleID
	rm := s.composeArgs([]string{"rm", "--stop", "--force"}, []string{svcOracle})
	if err := s.eng.compose(ctx, rm...); err != nil {
		return fmt.Errorf("sandbox: remove %s: %w", svcOracle, err)
	}
	defer func() {
		if err == nil {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), oracleCleanupTimeout)
		defer cancel()
		if rerr := s.eng.compose(cleanup, rm...); rerr != nil {
			err = errors.Join(err, fmt.Errorf("sandbox: remove the failed %s: %w", svcOracle, rerr))
		}
	}()
	if err := s.createAndVerify(ctx, svcOracle); err != nil {
		return fmt.Errorf("sandbox: recreate %s: %w", svcOracle, err)
	}
	if err := s.start(ctx, svcOracle); err != nil {
		return fmt.Errorf("sandbox: start the new %s: %w", svcOracle, err)
	}
	running, err := s.findOracle(ctx)
	if err != nil {
		return err
	}
	if s.oracleID == old {
		return fmt.Errorf("sandbox: %s was not replaced: container %s is still there", svcOracle, old)
	}
	gateways, err := s.gateways(ctx)
	if err != nil {
		return err
	}
	if err := s.runEgress(ctx, oracleEgressPlan(gateways, s.harnessIPs, running)); err != nil {
		return err
	}
	if err := s.waitBrowser(ctx); err != nil {
		return err
	}
	if err := s.checkDevtoolsLoopback(ctx); err != nil {
		return err
	}
	return s.awaitBrowserVersion(ctx)
}

// awaitBrowserVersion waits until the browser answers /json/version with its
// identity (see browserIdentity).
func (s *Sandbox) awaitBrowserVersion(ctx context.Context) error {
	wctx, cancel := context.WithTimeout(ctx, browserReadyWait)
	defer cancel()
	var last error
	for {
		_, err := s.browserIdentity(wctx)
		if err == nil {
			return nil
		}
		// An attempt the deadline cut short says less about the browser
		// than an earlier one that finished.
		if last == nil || !cutShort(wctx, err) {
			last = err
		}
		select {
		case <-wctx.Done():
			return fmt.Errorf("sandbox: the victim browser in the new %s does not answer /json/version (last: %w)", svcOracle, last)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// cutShort reports whether err ended an attempt because time ran out
// rather than because of anything the browser did: ctx has ended, or err is
// a timeout. Connection deadlines are set to ctx's deadline, so a read can
// time out a moment before ctx reports that it has ended.
func cutShort(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// browserIdentity returns the webSocketDebuggerUrl the browser reports on
// /json/version. Its path ends in an ID Chrome generates when it starts, so a
// different value means a different browser. The answer comes from a
// container a page may have compromised, so at most maxVersionAnswer bytes
// of it are read, headers included. Callers hold mu.
func (s *Sandbox) browserIdentity(ctx context.Context) (string, error) {
	deadline := clipDeadline(ctx, pipeReadyWait)
	c, err := s.dialBrowserOnce(ctx, deadline)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(deadline)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+devtoolsAddr+"/json/version", nil)
	if err != nil {
		return "", err
	}
	req.Close = true
	if err := req.Write(c); err != nil {
		return "", fmt.Errorf("sandbox: ask the browser for its version: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, maxVersionAnswer)), req)
	if err != nil {
		return "", fmt.Errorf("sandbox: read the browser's version: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sandbox: the browser answered /json/version with %s", resp.Status)
	}
	var v struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return "", fmt.Errorf("sandbox: decode the browser's version: %w", err)
	}
	if v.WebSocketDebuggerURL == "" {
		return "", errors.New("sandbox: the browser's version has no webSocketDebuggerUrl")
	}
	return v.WebSocketDebuggerURL, nil
}

// execAddr names the far end of an exec stream for LocalAddr/RemoteAddr.
type execAddr string

func (a execAddr) Network() string { return "docker-exec" }
func (a execAddr) String() string  { return string(a) }

// execConn presents an execStream as a net.Conn carrying the process's
// stdin and stdout. stderr is kept (up to stderrKeep bytes) for diagnostics,
// never mixed into the data.
type execConn struct {
	st   execStream
	addr execAddr

	readMu sync.Mutex // serialises Reads: the demultiplexer is a state machine
	demux  *demuxReader

	closeOnce sync.Once
	onClose   func() // if set, runs once, on the first Close
}

var _ net.Conn = (*execConn)(nil)

func newExecConn(st execStream, addr execAddr) *execConn {
	c := &execConn{st: st, addr: addr}
	if st.Multiplexed() {
		c.demux = &demuxReader{r: st, stderr: &cappedBuffer{max: stderrKeep}}
	}
	return c
}

// awaitReady reads the pipe's ready line until deadline. If the pipe failed
// to connect it exits and the stream ends first; its stderr then explains
// why.
func (c *execConn) awaitReady(ctx context.Context, deadline time.Time) error {
	_ = c.SetReadDeadline(deadline)
	// A cancelled ctx without a deadline still interrupts the read. If the
	// callback has started, wait for it, so it cannot set its past deadline
	// after the reset below.
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.SetReadDeadline(time.Unix(1, 0))
		close(fired)
	})
	buf := make([]byte, len(pipeReadyLine))
	_, err := io.ReadFull(c, buf)
	if !stop() {
		<-fired
	}
	_ = c.SetReadDeadline(time.Time{})
	if err == nil && string(buf) == pipeReadyLine {
		return nil
	}
	stderr := strings.TrimSpace(c.stderr())
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("sandbox: dial browser: %w", context.Cause(ctx))
	case strings.Contains(stderr, "connection refused"):
		return fmt.Errorf("%w (%s)", errBrowserNotListening, stderr)
	case err == nil:
		return fmt.Errorf("sandbox: browser pipe sent %q instead of its ready line", buf)
	default:
		return fmt.Errorf("sandbox: browser pipe did not connect: %w (stderr: %q)", err, stderr)
	}
}

func (c *execConn) stderr() string {
	if c.demux == nil {
		return ""
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return string(c.demux.stderr.Bytes())
}

func (c *execConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.demux == nil {
		return c.st.Read(p)
	}
	return c.demux.Read(p)
}

func (c *execConn) Write(p []byte) (int, error) { return c.st.Write(p) }

// CloseWrite ends the process's stdin (the pipe half-closes its TCP
// connection in turn) while the read side stays open, like
// (*net.TCPConn).CloseWrite.
func (c *execConn) CloseWrite() error { return c.st.CloseWrite() }

// Close half-closes the process's stdin, so the pipe sees a clean EOF and
// passes it on to Chrome, then closes the stream. A second Close reports
// net.ErrClosed.
func (c *execConn) Close() error {
	err := net.ErrClosed
	c.closeOnce.Do(func() {
		_ = c.st.CloseWrite()
		err = c.st.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// trackBrowserConn records a connection DialBrowser hands out, until it is
// closed, so that revokeBrowserConns can close it. Callers hold mu (shared
// is enough).
func (s *Sandbox) trackBrowserConn(c *execConn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.browserConns == nil {
		s.browserConns = map[*execConn]struct{}{}
	}
	s.browserConns[c] = struct{}{}
	c.onClose = func() {
		s.connMu.Lock()
		defer s.connMu.Unlock()
		delete(s.browserConns, c)
	}
}

// revokeBrowserConns closes every connection DialBrowser handed out that is
// still open, so none keeps driving a browser the caller is about to
// replace. Callers hold mu exclusively, so no new one appears meanwhile.
func (s *Sandbox) revokeBrowserConns() {
	s.connMu.Lock()
	conns := make([]*execConn, 0, len(s.browserConns))
	for c := range s.browserConns {
		conns = append(conns, c)
	}
	s.connMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (c *execConn) LocalAddr() net.Addr                { return execAddr("host") }
func (c *execConn) RemoteAddr() net.Addr               { return c.addr }
func (c *execConn) SetDeadline(t time.Time) error      { return c.st.SetDeadline(t) }
func (c *execConn) SetReadDeadline(t time.Time) error  { return c.st.SetReadDeadline(t) }
func (c *execConn) SetWriteDeadline(t time.Time) error { return c.st.SetWriteDeadline(t) }

// Stream types of Docker's multiplexed exec output (see pkg/stdcopy).
const (
	streamStdout    = 1
	streamSystemErr = 3
)

// demuxReader returns the stdout payload of a stdcopy-framed stream and
// diverts everything else. Unlike stdcopy.StdCopy it reads incrementally and
// keeps its position across errors, so a read deadline that fires in the
// middle of a frame header or payload does not corrupt the stream: the next
// Read carries on where the last one stopped.
type demuxReader struct {
	r      io.Reader
	hdr    [8]byte
	hdrN   int    // header bytes read so far
	stream byte   // stream of the current frame
	left   int    // payload bytes of the current frame not yet read
	sysErr []byte // payload of a daemon error frame
	stderr *cappedBuffer
}

func (d *demuxReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var scratch [512]byte
	for {
		if d.left == 0 && d.hdrN < len(d.hdr) {
			n, err := d.r.Read(d.hdr[d.hdrN:])
			d.hdrN += n
			if d.hdrN < len(d.hdr) {
				if err == nil {
					continue
				}
				if errors.Is(err, io.EOF) && d.hdrN > 0 {
					err = io.ErrUnexpectedEOF
				}
				return 0, err
			}
			d.stream = d.hdr[0]
			d.left = int(binary.BigEndian.Uint32(d.hdr[4:]))
			if d.left == 0 {
				d.hdrN = 0 // an empty frame; read the next header
			}
			continue
		}
		var (
			n   int
			err error
		)
		if d.stream == streamStdout {
			n, err = d.r.Read(p[:min(len(p), d.left)])
		} else {
			n, err = d.r.Read(scratch[:min(len(scratch), d.left)])
			if d.stream == streamSystemErr {
				d.sysErr = append(d.sysErr, scratch[:n]...)
			} else {
				_, _ = d.stderr.Write(scratch[:n])
			}
		}
		d.left -= n
		if d.left == 0 {
			d.hdrN = 0
			if d.stream == streamSystemErr {
				return 0, fmt.Errorf("sandbox: exec stream error from the daemon: %s", d.sysErr)
			}
		}
		if d.stream == streamStdout && n > 0 {
			return n, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF // EOF inside a frame
			}
			return 0, err
		}
	}
}
