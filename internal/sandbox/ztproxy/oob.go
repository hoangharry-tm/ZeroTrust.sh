package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// Defaults for the out-of-band sink's bounds. A target decides how many
// requests reach the sink and what they contain, so both the number of
// records and the size of each field are capped: the log can never grow past
// roughly maxRecords * (3*maxField + overhead) bytes.
const (
	defaultOOBMaxRecords = 4096
	defaultOOBMaxField   = 2048
)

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

// runOOB serves the out-of-band sink: a plain HTTP server that records every
// request it receives as one JSON line and answers 200 "ok". It runs alone on
// the target network, so whatever reaches it was sent by a target service.
func runOOB(args []string) error {
	fs := flag.NewFlagSet("oob", flag.ContinueOnError)
	listen := fs.String("listen", ":8081", "address to listen on")
	logPath := fs.String("log", "/var/log/ztproxy/oob.jsonl", "JSONL file to append records to")
	maxRecords := fs.Uint64("max-records", defaultOOBMaxRecords, "stop recording (but keep answering) after this many records")
	maxField := fs.Int("max-field", defaultOOBMaxField, "max bytes kept of each recorded string field")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *maxRecords == 0 || *maxField <= 0 {
		return fmt.Errorf("-max-records and -max-field must be positive")
	}
	f, err := os.OpenFile(*logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer func() { _ = f.Close() }()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           newOOBSink(f, *maxRecords, *maxField),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	// PID 1 ignores SIGTERM unless a handler is installed (see runServe).
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// oobSink records requests without judging them; the host-side oracle decides
// which records carry a token it issued. The request body is never read or
// recorded.
type oobSink struct {
	mu         sync.Mutex
	w          io.Writer
	seq        uint64
	maxRecords uint64
	maxField   int
	full       bool
	now        func() time.Time
}

func newOOBSink(w io.Writer, maxRecords uint64, maxField int) *oobSink {
	return &oobSink{w: w, maxRecords: maxRecords, maxField: maxField, now: time.Now}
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
// maxRecords lines exist, nothing more is written.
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
		Method:   truncate(r.Method, s.maxField),
		URI:      truncate(r.RequestURI, s.maxField),
		Host:     truncate(r.Host, s.maxField),
		SrcIP:    truncate(src, s.maxField),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seq >= s.maxRecords {
		if !s.full {
			s.full = true
			fmt.Fprintf(os.Stderr, "ztproxy: oob: record cap of %d reached; later requests are answered but not recorded\n", s.maxRecords)
		}
		return
	}
	s.seq++
	rec.Seq = s.seq
	rec.Time = s.now().UTC()
	b, err := json.Marshal(rec)
	if err == nil {
		_, err = s.w.Write(append(b, '\n'))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ztproxy: oob: write record:", err)
	}
}

// truncate keeps at most max bytes of s without splitting a UTF-8 sequence.
func truncate(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
