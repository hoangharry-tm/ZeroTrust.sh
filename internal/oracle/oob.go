package oracle

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Listener is an out-of-band callback listener. It mints unique per-attack
// tokens and records the HTTP (and, when enabled, DNS) callbacks a target makes
// to them. This is how blind vulnerabilities — blind SSRF, blind command or SQL
// injection — are confirmed: the only way a token reaches the listener is if the
// target itself contacted it.
//
// Reachability is the trust boundary. The listener must be bound where only the
// target network can reach it (the sandbox slice owns that topology); then every
// callback is target-origin by construction. For defence in depth a caller may
// also pass [WithTargetOrigin] to drop callbacks whose source address is not the
// target, so a request forged from the attacker container is never reported as a
// hit. A token the listener never issued is always ignored.
//
// Listener implements [core.OOBListener] and is safe for concurrent use.
type Listener struct {
	httpAddr  string
	dnsAddr   string
	httpBase  string
	dnsDomain string
	targetOK  func(srcIP string) bool

	httpSrv *http.Server
	httpLn  net.Listener
	dnsConn *net.UDPConn

	mu     sync.Mutex
	tokens map[string]struct{}
	hits   map[string][]core.OOBHit
	closed bool
}

var (
	_ core.OOBListener = (*Listener)(nil)
	_ core.Oracle      = (*OOBOracle)(nil)
)

// Option configures a [Listener].
type Option func(*Listener)

// WithHTTPAddr sets the TCP address the HTTP listener binds to. Default
// "127.0.0.1:0" (an ephemeral loopback port, convenient for tests); production
// wiring binds the target-facing address.
func WithHTTPAddr(addr string) Option { return func(l *Listener) { l.httpAddr = addr } }

// WithAdvertisedHTTPBase sets the base URL embedded in issued tokens (e.g.
// "http://oob.internal:1080"). If unset it is derived from the bound address.
func WithAdvertisedHTTPBase(base string) Option {
	return func(l *Listener) { l.httpBase = strings.TrimRight(base, "/") }
}

// WithDNSAddr enables the UDP DNS listener on the given address (e.g.
// "127.0.0.1:0"). DNS is disabled when unset.
func WithDNSAddr(addr string) Option { return func(l *Listener) { l.dnsAddr = addr } }

// WithDNSDomain sets the zone under which DNS tokens are advertised as
// "<token>.<domain>". Required to advertise DNS callbacks in issued tokens.
func WithDNSDomain(domain string) Option {
	return func(l *Listener) { l.dnsDomain = strings.Trim(strings.ToLower(domain), ".") }
}

// WithTargetOrigin restricts recorded hits to callbacks whose source IP matches
// the predicate. Without it the listener trusts the binding invariant (only the
// target network can reach it); with it, a forged callback from any other source
// is dropped.
func WithTargetOrigin(pred func(srcIP string) bool) Option {
	return func(l *Listener) { l.targetOK = pred }
}

// NewListener builds an unstarted out-of-band listener. Call Start to bind.
func NewListener(opts ...Option) *Listener {
	l := &Listener{
		httpAddr: "127.0.0.1:0",
		tokens:   map[string]struct{}{},
		hits:     map[string][]core.OOBHit{},
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Start binds the HTTP (and optional DNS) listeners and begins serving. The
// advertised HTTP base is derived from the bound address when not set
// explicitly.
func (l *Listener) Start(ctx context.Context) error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return fmt.Errorf("oracle: listener is closed")
	}
	l.mu.Unlock()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", l.httpAddr)
	if err != nil {
		return fmt.Errorf("oracle: bind OOB http listener: %w", err)
	}
	l.httpLn = ln
	if l.httpBase == "" {
		l.httpBase = "http://" + ln.Addr().String()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", l.handleHTTP)
	l.httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = l.httpSrv.Serve(ln) }()

	if l.dnsAddr != "" {
		udpAddr, err := net.ResolveUDPAddr("udp", l.dnsAddr)
		if err != nil {
			_ = l.Close(context.Background())
			return fmt.Errorf("oracle: resolve OOB dns addr: %w", err)
		}
		conn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			_ = l.Close(context.Background())
			return fmt.Errorf("oracle: bind OOB dns listener: %w", err)
		}
		l.dnsConn = conn
		go l.serveDNS()
	}
	return nil
}

// Close stops the listeners. It is idempotent.
func (l *Listener) Close(ctx context.Context) error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	conn := l.dnsConn
	srv := l.httpSrv
	l.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	if srv != nil {
		return srv.Shutdown(ctx)
	}
	return nil
}

// HTTPBase returns the advertised HTTP callback base URL (valid after Start).
func (l *Listener) HTTPBase() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.httpBase
}

// DNSAddr returns the bound UDP address of the DNS listener, or "" if DNS is
// disabled (valid after Start).
func (l *Listener) DNSAddr() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dnsConn == nil {
		return ""
	}
	return l.dnsConn.LocalAddr().String()
}

// NewToken issues a unique callback token and returns it as a canary whose Where
// is the callback URL (and DNS name, if a zone is configured) the agent should
// make the target reach. It is safe for concurrent use.
func (l *Listener) NewToken(_ context.Context) (core.Canary, error) {
	token, err := randomToken()
	if err != nil {
		return core.Canary{}, err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return core.Canary{}, fmt.Errorf("oracle: listener is closed")
	}
	l.tokens[token] = struct{}{}
	base, domain := l.httpBase, l.dnsDomain
	l.mu.Unlock()

	where := base + "/" + token
	if domain != "" {
		where += " or DNS name " + token + "." + domain
	}
	return core.Canary{Kind: core.OracleOOB, Token: token, Where: where}, nil
}

// Hits returns the callbacks recorded for a token, in arrival order. Only
// callbacks that passed the target-origin check (when configured) are returned.
func (l *Listener) Hits(_ context.Context, token string) ([]core.OOBHit, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	hits := l.hits[strings.ToLower(token)]
	out := make([]core.OOBHit, len(hits))
	copy(out, hits)
	return out, nil
}

// isRegistered reports whether the listener issued this token.
func (l *Listener) isRegistered(token string) bool {
	if token == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.tokens[strings.ToLower(token)]
	return ok
}

// record stores a callback for a token the listener issued, after the
// target-origin check. token must already be lower-cased and registered.
func (l *Listener) record(token string, hit core.OOBHit, srcIP string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.tokens[token]; !ok {
		return
	}
	if l.targetOK != nil && !l.targetOK(srcIP) {
		return
	}
	l.hits[token] = append(l.hits[token], hit)
}

// handleHTTP records a callback if the request path or Host carries a token the
// listener issued, then returns a bland 200 that reflects nothing useful.
func (l *Listener) handleHTTP(w http.ResponseWriter, r *http.Request) {
	srcIP := hostOnly(r.RemoteAddr)
	for _, cand := range httpCandidates(r) {
		token := strings.ToLower(cand)
		if l.isRegistered(token) {
			l.record(token, core.OOBHit{
				Token:    token,
				Time:     time.Now().UTC(),
				Protocol: "http",
				Detail:   fmt.Sprintf("%s %s from %s", r.Method, r.URL.RequestURI(), srcIP),
			}, srcIP)
			break
		}
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// httpCandidates lists the strings in a request that might be a token: each path
// segment, then each label of the Host header.
func httpCandidates(r *http.Request) []string {
	var cands []string
	for _, seg := range strings.Split(r.URL.Path, "/") {
		if seg != "" {
			cands = append(cands, seg)
		}
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, label := range strings.Split(host, ".") {
		if label != "" {
			cands = append(cands, label)
		}
	}
	return cands
}

// hostOnly strips the port from a "host:port" address, returning the host.
func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// OOBOracle confirms blind vulnerabilities through a [Listener]. It never
// contacts the listener itself: it reports a confirmation only when the target
// called back on a token this listener actually issued, after the PoC was fired.
// Token values in poc.Expect are validated against the listener's own registry,
// so an arbitrary string the agent placed in Expect cannot stand in for a real
// callback.
type OOBOracle struct {
	listener *Listener
	wait     time.Duration
	poll     time.Duration
}

// OOBOption configures an [OOBOracle].
type OOBOption func(*OOBOracle)

// WithWait sets how long Confirm waits for a callback after firing the PoC.
func WithWait(d time.Duration) OOBOption { return func(o *OOBOracle) { o.wait = d } }

// WithPollInterval sets how often Confirm checks for a callback while waiting.
func WithPollInterval(d time.Duration) OOBOption { return func(o *OOBOracle) { o.poll = d } }

// NewOOBOracle builds an out-of-band oracle backed by the given listener.
func NewOOBOracle(l *Listener, opts ...OOBOption) *OOBOracle {
	o := &OOBOracle{listener: l, wait: 10 * time.Second, poll: 250 * time.Millisecond}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// Kind identifies this as the out-of-band oracle.
func (o *OOBOracle) Kind() core.OracleKind { return core.OracleOOB }

// Seed plants nothing: out-of-band tokens are minted on demand through the
// listener's NewToken (bound to the agent's oob_token tool), not seeded ahead of
// the attack.
func (o *OOBOracle) Seed(_ context.Context, _ core.Harness) ([]core.Canary, error) {
	return nil, nil
}

// Confirm fires the PoC, then waits for the target to call back on one of the
// listener-issued tokens named in poc.Expect. A callback that arrived after the
// PoC was fired is the confirmation; the wait timing out is an unconfirmed
// verdict, not an error.
func (o *OOBOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	var tokens []string
	for _, e := range poc.Expect {
		if o.listener.isRegistered(e) {
			tokens = append(tokens, strings.ToLower(e))
		}
	}
	if len(tokens) == 0 {
		return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
	}

	start := time.Now().UTC()
	if _, err := fireRequests(ctx, h, poc.Requests); err != nil {
		return core.Confirmation{}, err
	}

	deadline := time.Now().Add(o.wait)
	ticker := time.NewTicker(o.poll)
	defer ticker.Stop()
	for {
		evidence, err := o.collect(ctx, tokens, start)
		if err != nil {
			return core.Confirmation{}, err
		}
		if len(evidence) > 0 {
			return core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: evidence}, nil
		}
		if time.Now().After(deadline) {
			return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
		}
		select {
		case <-ctx.Done():
			return core.Confirmation{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// collect gathers evidence for every callback to the given tokens that arrived
// at or after start.
func (o *OOBOracle) collect(ctx context.Context, tokens []string, start time.Time) ([]core.Evidence, error) {
	var evidence []core.Evidence
	for _, token := range tokens {
		hits, err := o.listener.Hits(ctx, token)
		if err != nil {
			return nil, err
		}
		for _, hit := range hits {
			if hit.Time.Before(start) {
				continue
			}
			evidence = append(evidence, core.Evidence{
				Kind:        core.OracleOOB,
				Description: fmt.Sprintf("target called back out-of-band over %s on token %s: %s", hit.Protocol, token, hit.Detail),
			})
		}
	}
	return evidence, nil
}
