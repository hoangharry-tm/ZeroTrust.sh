package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// defaultBodyCap bounds how much of each request and response body is copied
// into the log. Forwarding is never truncated; only the logged copy is.
const defaultBodyCap = 4 << 20

// logEntry mirrors core.ProxyLogEntry (pinned by a test).
type logEntry struct {
	ID       string        `json:"id"`
	Time     time.Time     `json:"time"`
	Src      string        `json:"src"`
	Dst      string        `json:"dst"`
	Request  httpRequest   `json:"request"`
	Response *httpResponse `json:"response,omitempty"`
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", ":8080", "address to listen on (attack network side)")
	upstream := fs.String("upstream", "", "target entrypoint, e.g. http://web:3000 (target network side)")
	logPath := fs.String("log", "/var/log/ztproxy/proxy.jsonl", "JSONL file to append exchanges to")
	bodyCap := fs.Int("body-cap", defaultBodyCap, "max bytes of each body copied into the log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	up, err := url.Parse(*upstream)
	if err != nil || (up.Scheme != "http" && up.Scheme != "https") || up.Host == "" {
		return fmt.Errorf("-upstream must be an absolute http(s) URL, got %q", *upstream)
	}
	f, err := os.OpenFile(*logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer func() { _ = f.Close() }()

	p, err := newProxy(up, f, *bodyCap)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	// The proxy runs as PID 1, which ignores SIGTERM unless a handler is
	// installed; without this `docker compose down` waits for its kill timeout.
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

// proxy forwards every request to a single upstream and logs each exchange. It
// routes on nothing the client controls: an absolute-form request line or a
// forged Host header still goes to the configured upstream, so the proxy can
// never be used as an open relay out of the sandbox.
type proxy struct {
	upstream *url.URL
	rp       *httputil.ReverseProxy
	log      *entryLog
	bodyCap  int
}

type exchangeKey struct{}

// exchange collects what ModifyResponse sees so ServeHTTP can log it after the
// response body has been fully copied to the client.
type exchange struct {
	status int
	header http.Header
	body   *capture
}

func newProxy(upstream *url.URL, logw io.Writer, bodyCap int) (*proxy, error) {
	prefix := make([]byte, 4)
	if _, err := rand.Read(prefix); err != nil {
		return nil, fmt.Errorf("generate id prefix: %w", err)
	}
	p := &proxy{
		upstream: upstream,
		log:      &entryLog{w: logw, prefix: "px-" + hex.EncodeToString(prefix)},
		bodyCap:  bodyCap,
	}
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			// Forward the request as the attacker shaped it: keep the Host
			// header and any client-supplied X-Forwarded-* (Rewrite strips
			// them by default, which would silently break header-spoofing
			// payloads).
			pr.Out.Host = pr.In.Host
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v, ok := pr.In.Header[h]; ok {
					pr.Out.Header[h] = v
				}
			}
		},
		Transport: &http.Transport{
			Proxy:                  nil, // never honour proxy env vars
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			DisableKeepAlives:      true, // target containers are recreated on Reset
			DisableCompression:     true, // pass bodies through byte-for-byte
			ResponseHeaderTimeout:  2 * time.Minute,
			MaxResponseHeaderBytes: 1 << 20,
		},
		ModifyResponse: func(resp *http.Response) error {
			ex, _ := resp.Request.Context().Value(exchangeKey{}).(*exchange)
			if ex == nil {
				return nil
			}
			ex.status = resp.StatusCode
			ex.header = resp.Header.Clone()
			resp.Body = &teeBody{rc: resp.Body, c: ex.body}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			// The target never answered: the log entry gets no Response, and
			// the client sees a 502 that is clearly the proxy's, not the app's.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(w, "ztproxy: target unreachable: %v\n", err)
		},
	}
	return p, nil
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now().UTC()
	reqBody := &capture{limit: p.bodyCap}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &teeBody{rc: r.Body, c: reqBody}
	}
	ex := &exchange{body: &capture{limit: p.bodyCap}}
	logged := httpRequest{
		Method:  r.Method,
		URL:     loggedURL(r),
		Headers: requestHeaders(r),
	}

	p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), exchangeKey{}, ex)))

	logged.Body = reqBody.bytes()
	entry := logEntry{
		Time:    start,
		Src:     r.RemoteAddr,
		Dst:     p.upstream.Host,
		Request: logged,
	}
	if ex.status != 0 {
		entry.Response = &httpResponse{Status: ex.status, Headers: ex.header, Body: ex.body.bytes()}
	}
	if err := p.log.write(entry); err != nil {
		// Losing evidence must not be silent: the operator sees it in the
		// container log, and the host side treats the gap it leaves in the
		// ID sequence as a failure.
		fmt.Fprintln(os.Stderr, "ztproxy: write log:", err)
	}
}

// loggedURL is the URL as the client addressed it: the raw request-target for
// absolute-form requests, otherwise scheme://Host + raw request-target.
func loggedURL(r *http.Request) string {
	if strings.HasPrefix(r.RequestURI, "http://") || strings.HasPrefix(r.RequestURI, "https://") {
		return r.RequestURI
	}
	return "http://" + r.Host + r.RequestURI
}

// requestHeaders clones the inbound headers and restores Host, which net/http
// moves out of the header map.
func requestHeaders(r *http.Request) map[string][]string {
	h := r.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	if r.Host != "" {
		h["Host"] = []string{r.Host}
	}
	return h
}

// entryLog appends JSON lines. Each entry is written with a single Write call
// under a mutex so concurrent requests never interleave, and a reader taking a
// snapshot mid-write sees at most one incomplete trailing line.
//
// IDs are <prefix>-<seq>, with a random prefix per proxy process and seq
// assigned under the same lock as the write. Within a prefix, IDs therefore
// appear in the file as 1, 2, 3... with no gaps, and the host side treats a
// gap as an entry the proxy failed to write.
type entryLog struct {
	mu     sync.Mutex
	w      io.Writer
	prefix string
	seq    uint64
}

func (l *entryLog) write(e logEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.ID = fmt.Sprintf("%s-%06d", l.prefix, l.seq)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = l.w.Write(append(b, '\n'))
	return err
}

// capture keeps the first limit bytes written to it and discards the rest.
type capture struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.limit - len(c.buf); room > 0 {
		c.buf = append(c.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (c *capture) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buf) == 0 {
		return nil
	}
	return append([]byte(nil), c.buf...)
}

// teeBody copies everything read through it into a capture.
type teeBody struct {
	rc io.ReadCloser
	c  *capture
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		_, _ = t.c.Write(p[:n])
	}
	return n, err
}

func (t *teeBody) Close() error { return t.rc.Close() }
