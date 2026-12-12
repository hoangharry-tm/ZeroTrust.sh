package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Defaults for the out-of-band sink's bounds. Whatever reaches the sink (a
// target service) decides how many requests arrive and what they contain, so
// the sink bounds what it writes and what it holds in memory:
//
//   - every recorded string field is cut so that its JSON encoding is at most
//     maxField bytes, so a record line is at most oobMaxLine(maxField) bytes;
//   - an epoch holds at most maxRecords records; later requests are answered
//     but not recorded;
//   - the host starts a new epoch over the control socket (oob-rotate), at
//     most maxRotations times, so the file never holds more than
//     (maxRotations+1)*maxRecords records;
//   - at most maxConns connections are served at once, each with a bounded
//     header size and read time and no keep-alive; further connections wait
//     in the kernel's listen backlog.
const (
	defaultOOBMaxRecords   = 4096
	defaultOOBMaxField     = 1024
	defaultOOBMaxRotations = 1
	defaultOOBMaxConns     = 64
	defaultOOBControl      = "/var/log/ztproxy/oob.sock"
	// oobLineOverhead bounds a record line without its four variable string
	// fields (method, uri, host, src_ip): the keys, a 20-digit seq, an RFC
	// 3339 timestamp, "http" and the newline.
	oobLineOverhead = 256
)

// oobMaxLine is the longest record line a sink with this field bound writes.
func oobMaxLine(maxField int) int { return 4*maxField + oobLineOverhead }

// oobRecord mirrors core.OOBRecord (pinned by a test).
type oobRecord struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Protocol string    `json:"protocol"`
	Method   string    `json:"method,omitempty"`
	URI      string    `json:"uri,omitempty"`
	Host     string    `json:"host,omitempty"`
	SrcIP    string    `json:"src_ip,omitempty"`
}

// oobRotation is the line a rotation writes between two epochs. It has no
// seq (seq numbers records only, and runs on across epochs), and its
// "rotation" key never appears in a record, which is how readers tell the
// two apart.
type oobRotation struct {
	Rotation uint64    `json:"rotation"`
	Time     time.Time `json:"time"`
}

// oobLimits are a sink's bounds (see the defaults above).
type oobLimits struct {
	records   uint64
	field     int
	rotations uint64
}

// oobState is where a sink resumes: zero for a new log, recovered from the
// file when the container was restarted.
type oobState struct {
	seq   uint64 // the highest seq in the log
	epoch uint64 // rotations in the log
	count uint64 // record lines since the last rotation
}

// runOOB serves the out-of-band sink: a plain HTTP server that records every
// request it receives as one JSON line and answers 200 "ok". It runs alone on
// the target network, so whatever reaches it was sent by a target service.
// The host reads the log through the Docker archive API and starts a new
// epoch through the control socket, which only processes inside this
// container can reach.
func runOOB(args []string) error {
	fs := flag.NewFlagSet("oob", flag.ContinueOnError)
	listen := fs.String("listen", ":8081", "address to listen on")
	logPath := fs.String("log", "/var/log/ztproxy/oob.jsonl", "JSONL file to append records to")
	control := fs.String("control", defaultOOBControl, "Unix socket oob-rotate reaches the sink on")
	maxRecords := fs.Uint64("max-records", defaultOOBMaxRecords, "records kept per epoch; later requests are answered but not recorded")
	maxField := fs.Int("max-field", defaultOOBMaxField, "max JSON-encoded bytes kept of each recorded string field")
	maxRotations := fs.Uint64("max-rotations", defaultOOBMaxRotations, "rotations allowed over the log's lifetime")
	maxConns := fs.Int("max-conns", defaultOOBMaxConns, "connections served at once")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *maxRecords == 0 || *maxField <= 0 || *maxConns <= 0 {
		return errors.New("-max-records, -max-field and -max-conns must be positive")
	}
	f, err := os.OpenFile(*logPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := recoverOOBLog(f)
	if err != nil {
		return fmt.Errorf("recover log: %w", err)
	}
	sink := newOOBSink(f, st, oobLimits{records: *maxRecords, field: *maxField, rotations: *maxRotations})

	// PID 1 ignores SIGTERM unless a handler is installed (see runServe).
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var lc net.ListenConfig
	// A socket file left by an earlier run of the sink would make Listen fail.
	if err := os.Remove(*control); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale control socket: %w", err)
	}
	cln, err := lc.Listen(ctx, "unix", *control)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	defer func() { _ = cln.Close() }()
	go sink.serveControl(cln)
	ln, err := lc.Listen(ctx, "tcp", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           sink,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	// A callback is one request; a kept-alive idle connection would only hold
	// one of the maxConns slots.
	srv.SetKeepAlivesEnabled(false)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(newLimitListener(ln, *maxConns)) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// recoverOOBLog resumes from a log an earlier run of the sink left behind
// (its container was restarted): seq continues after the highest one in the
// file, so it never goes back to 1, and the epoch and its record count carry
// over, so a restart does not reset the cap. A trailing line without a
// newline is a write that was cut short; it is removed so the next record
// starts on a line of its own. Corrupt lines are left for the host to report
// and count against the cap.
func recoverOOBLog(f *os.File) (oobState, error) {
	var st oobState
	r := bufio.NewReader(f)
	var off, keep int64
	for {
		line, err := r.ReadBytes('\n')
		off += int64(len(line))
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return st, err
		}
		keep = off
		var l struct {
			Seq      uint64 `json:"seq"`
			Rotation uint64 `json:"rotation"`
		}
		switch err := json.Unmarshal(line, &l); {
		case err == nil && l.Rotation > 0:
			st.epoch, st.count = l.Rotation, 0
		default:
			st.seq = max(st.seq, l.Seq)
			st.count++
		}
	}
	if keep < off {
		if err := f.Truncate(keep); err != nil {
			return st, err
		}
	}
	return st, nil
}

// oobSink records requests without judging them; the host-side oracle decides
// which records carry a token it issued. The request body is never read or
// recorded.
type oobSink struct {
	mu      sync.Mutex
	w       io.Writer
	st      oobState
	lim     oobLimits
	maxLine int
	full    bool // the current epoch's cap was reported
	now     func() time.Time
}

func newOOBSink(w io.Writer, st oobState, lim oobLimits) *oobSink {
	return &oobSink{w: w, st: st, lim: lim, maxLine: oobMaxLine(lim.field), now: time.Now}
}

func (s *oobSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok")
}

// record appends one line under the lock, so lines never interleave and seq
// runs 1, 2, 3... in file order. Like the proxy log, seq is taken before the
// write: a failed write leaves a gap the host treats as lost evidence. Once
// the epoch holds maxRecords records, nothing more is written until the next
// rotation.
func (s *oobSink) record(r *http.Request) {
	src, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		src = r.RemoteAddr
	}
	// r.Host is the Host header, except for an absolute-form request target,
	// where net/http takes the URI's host instead (RFC 9112 section 3.2.2).
	// The URI keeps the full target either way.
	rec := oobRecord{
		Protocol: "http",
		Method:   fitJSON(r.Method, s.lim.field),
		URI:      fitJSON(r.RequestURI, s.lim.field),
		Host:     fitJSON(r.Host, s.lim.field),
		SrcIP:    fitJSON(src, s.lim.field),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.count >= s.lim.records {
		if !s.full {
			s.full = true
			fmt.Fprintf(os.Stderr, "ztproxy: oob: record cap of %d reached in epoch %d; later requests are answered but not recorded\n", s.lim.records, s.st.epoch)
		}
		return
	}
	s.st.seq++
	s.st.count++
	rec.Seq = s.st.seq
	rec.Time = s.now().UTC()
	b, err := json.Marshal(rec)
	if err == nil && len(b)+1 > s.maxLine {
		err = fmt.Errorf("record line of %d bytes exceeds the %d-byte bound", len(b)+1, s.maxLine)
	}
	if err == nil {
		_, err = s.w.Write(append(b, '\n'))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ztproxy: oob: write record:", err)
	}
}

// rotate starts epoch to: the record cap starts over, seq keeps counting, and
// a rotation line marks the boundary in the file. Asking for the epoch the
// log is already at succeeds without writing anything, so a host that lost
// the reply can retry.
func (s *oobSink) rotate(to uint64) (seq uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case to > 0 && to == s.st.epoch:
		return s.st.seq, nil
	case to != s.st.epoch+1:
		return 0, fmt.Errorf("rotation %d requested, the log is at rotation %d", to, s.st.epoch)
	case to > s.lim.rotations:
		return 0, fmt.Errorf("rotation %d is past the limit of %d", to, s.lim.rotations)
	}
	b, err := json.Marshal(oobRotation{Rotation: to, Time: s.now().UTC()})
	if err == nil {
		_, err = s.w.Write(append(b, '\n'))
	}
	if err != nil {
		return 0, fmt.Errorf("write rotation line: %w", err)
	}
	s.st.epoch, s.st.count, s.full = to, 0, false
	return s.st.seq, nil
}

// serveControl answers rotation requests ("rotate <n>\n") on the control
// socket, one connection at a time.
func (s *oobSink) serveControl(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.handleControl(c)
	}
}

func (s *oobSink) handleControl(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 64)).ReadString('\n')
	if err != nil {
		_, _ = fmt.Fprintf(c, "error: read request: %v\n", err)
		return
	}
	var to uint64
	if _, err := fmt.Sscanf(line, "rotate %d\n", &to); err != nil {
		_, _ = fmt.Fprintf(c, "error: unknown request %q\n", strings.TrimSpace(line))
		return
	}
	seq, err := s.rotate(to)
	if err != nil {
		_, _ = fmt.Fprintf(c, "error: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(c, "ok rotation %d seq %d\n", to, seq)
}

// runOOBRotate asks the sink running in this container to start a new epoch.
// The host runs it through docker exec (StopAttacker).
func runOOBRotate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("oob-rotate", flag.ContinueOnError)
	control := fs.String("control", defaultOOBControl, "the sink's control socket")
	to := fs.Uint64("to", 1, "the epoch to start (1 for the first rotation)")
	timeout := fs.Duration("timeout", 5*time.Second, "dial and reply timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: ztproxy oob-rotate [-control path] [-to n]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", *control)
	if err != nil {
		return fmt.Errorf("oob-rotate: %w", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(*timeout))
	if _, err := fmt.Fprintf(c, "rotate %d\n", *to); err != nil {
		return fmt.Errorf("oob-rotate: %w", err)
	}
	reply, err := bufio.NewReader(io.LimitReader(c, 512)).ReadString('\n')
	if err != nil {
		return fmt.Errorf("oob-rotate: read reply: %w", err)
	}
	if !strings.HasPrefix(reply, "ok ") {
		return fmt.Errorf("oob-rotate: the sink refused: %s", strings.TrimSpace(reply))
	}
	_, err = io.WriteString(stdout, reply)
	return err
}

// fitJSON returns the longest prefix of s, cut at a rune boundary, whose JSON
// string encoding (as encoding/json writes it, quotes excluded) is at most
// maxBytes long. encoding/json escapes each rune on its own, so the encoded
// length only grows with the prefix, and a binary search over rune
// boundaries finds the cut.
func fitJSON(s string, maxBytes int) string {
	// No input byte encodes to more than 6 bytes (\u00XX, or � for a
	// byte that is not valid UTF-8).
	if 6*len(s) <= maxBytes || jsonLen(s) <= maxBytes {
		return s
	}
	cuts := make([]int, 0, len(s)+1)
	for i := range s {
		cuts = append(cuts, i)
	}
	cuts = append(cuts, len(s))
	lo, hi := 0, len(cuts)-1 // s[:cuts[lo]] fits, s[:cuts[hi]] does not
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if jsonLen(s[:cuts[mid]]) <= maxBytes {
			lo = mid
		} else {
			hi = mid
		}
	}
	return s[:cuts[lo]]
}

// jsonLen is the length of s's JSON string encoding without the quotes.
func jsonLen(s string) int {
	b, _ := json.Marshal(s) // a string always encodes
	return len(b) - 2
}

// limitListener serves at most n connections at once: Accept waits for a
// free slot before taking the next connection off the backlog, and closing
// a connection frees its slot.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newLimitListener(ln net.Listener, n int) *limitListener {
	return &limitListener{Listener: ln, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: sync.OnceFunc(func() { <-l.sem })}, nil
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
