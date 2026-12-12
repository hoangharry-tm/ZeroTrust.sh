package oracle

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Listener is an out-of-band callback listener. It mints unique per-attack
// tokens and records the HTTP (and, when enabled, DNS) callbacks a target makes
// to them. This is how blind vulnerabilities — blind SSRF, blind command or SQL
// injection — are confirmed: the only way a token reaches the listener is if
// something contacted it, and the listener must be placed so that something can
// only be the target.
//
// That placement is the trust boundary, and the listener refuses to start
// without a statement about it: either [WithTargetOrigin], a predicate that
// accepts only the target's source addresses (a callback forged from the
// attacker container is then dropped), or [WithTrustedTopology], an explicit
// assertion by the wiring that only the target network can reach the bound
// address. A token the listener never issued is always ignored.
//
// Listener implements [core.OOBListener] and is safe for concurrent use.
type Listener struct {
	httpAddr  string
	dnsAddr   string
	httpBase  string
	dnsDomain string
	targetOK  func(srcIP string) bool
	trusted   bool

	httpSrv *http.Server
	dnsConn *net.UDPConn

	mu     sync.Mutex
	tokens map[string]struct{}
	hits   map[string][]hitRecord
	seq    uint64
	closed bool
}

// hitRecord is a recorded callback plus its arrival sequence number, which
// orders hits without relying on wall-clock time.
type hitRecord struct {
	hit core.OOBHit
	seq uint64
}

var (
	_ core.OOBListener = (*Listener)(nil)
	_ core.Oracle      = (*OOBOracle)(nil)
	_ selfResetting    = (*OOBOracle)(nil)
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

// WithTargetOrigin records only callbacks whose source IP satisfies the
// predicate, so a callback forged from anywhere but the target is dropped.
func WithTargetOrigin(pred func(srcIP string) bool) Option {
	return func(l *Listener) { l.targetOK = pred }
}

// WithTrustedTopology asserts that the listener is bound where only the target
// network can reach it, so every callback is target-origin by construction. Use
// it only when the sandbox wiring actually guarantees that.
func WithTrustedTopology() Option { return func(l *Listener) { l.trusted = true } }

// NewListener builds an unstarted out-of-band listener. Call Start to bind.
func NewListener(opts ...Option) *Listener {
	l := &Listener{
		httpAddr: "127.0.0.1:0",
		tokens:   map[string]struct{}{},
		hits:     map[string][]hitRecord{},
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Start binds the HTTP (and optional DNS) listeners and begins serving. It fails
// unless the listener was given WithTargetOrigin or WithTrustedTopology, because
// without one of them a callback says nothing about who made it.
func (l *Listener) Start(ctx context.Context) error {
	if l.targetOK == nil && !l.trusted {
		return fmt.Errorf("oracle: OOB listener needs WithTargetOrigin or WithTrustedTopology to attribute callbacks to the target")
	}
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
	mux := http.NewServeMux()
	mux.HandleFunc("/", l.handleHTTP)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	l.mu.Lock()
	if l.httpBase == "" {
		l.httpBase = "http://" + ln.Addr().String()
	}
	l.httpSrv = srv
	l.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()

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
		l.mu.Lock()
		l.dnsConn = conn
		l.mu.Unlock()
		go l.serveDNS(conn)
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
	conn, srv := l.dnsConn, l.httpSrv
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
	recs := l.hits[strings.ToLower(token)]
	out := make([]core.OOBHit, len(recs))
	for i, r := range recs {
		out[i] = r.hit
	}
	return out, nil
}

// mark returns the current hit sequence number; hitsSince(token, mark) then
// returns only callbacks recorded after this point.
func (l *Listener) mark() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

// hitsSince returns the callbacks for token recorded after the given mark.
func (l *Listener) hitsSince(token string, mark uint64) []core.OOBHit {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []core.OOBHit
	for _, r := range l.hits[strings.ToLower(token)] {
		if r.seq > mark {
			out = append(out, r.hit)
		}
	}
	return out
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
// target-origin check. token must already be lower-cased.
func (l *Listener) record(token string, hit core.OOBHit, srcIP string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.tokens[token]; !ok {
		return
	}
	if l.targetOK != nil && !l.targetOK(srcIP) {
		return
	}
	l.seq++
	l.hits[token] = append(l.hits[token], hitRecord{hit: hit, seq: l.seq})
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
// contacts the listener itself and never trusts the agent's token: Confirm
// resets the target, mints a fresh token the agent has never seen, substitutes
// it for the listener-issued token the PoC embeds, fires the rewritten PoC, and
// confirms only on a callback to that fresh token. Only the PoC can have caused
// that callback — nothing sent before Confirm knew the value.
type OOBOracle struct {
	listener *Listener
	wait     time.Duration
	poll     time.Duration
	reseed   func(ctx context.Context, h core.Harness) error
}

// OOBOption configures an [OOBOracle].
type OOBOption func(*OOBOracle)

// WithWait sets how long Confirm waits for a callback after firing the PoC.
func WithWait(d time.Duration) OOBOption { return func(o *OOBOracle) { o.wait = d } }

// WithPollInterval sets how often Confirm checks for a callback while waiting.
func WithPollInterval(d time.Duration) OOBOption { return func(o *OOBOracle) { o.poll = d } }

// WithOOBReseed sets a hook run after Confirm's Reset to re-plant server-side
// state the PoC depends on (typically canaries), since the Reset discards it.
func WithOOBReseed(reseed func(ctx context.Context, h core.Harness) error) OOBOption {
	return func(o *OOBOracle) { o.reseed = reseed }
}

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

// resetsTarget reports that Confirm resets the target itself.
func (o *OOBOracle) resetsTarget() bool { return true }

// Seed plants nothing: out-of-band tokens are minted on demand through the
// listener's NewToken (bound to the agent's oob_token tool), not seeded ahead of
// the attack.
func (o *OOBOracle) Seed(_ context.Context, _ core.Harness) ([]core.Canary, error) {
	return nil, nil
}

// Confirm resets the target (running any WithOOBReseed hook), mints a fresh
// token, substitutes it for every listener-issued token from poc.Expect that the
// PoC requests embed, fires the rewritten PoC, and waits for the target to call
// back on the fresh token. A PoC that embeds no listener-issued token, or a wait
// that times out, is unconfirmed; a reset or transport failure is an error.
func (o *OOBOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	var old []string
	for _, e := range poc.Expect {
		if !o.listener.isRegistered(e) {
			continue // not a token this listener issued; the agent's word is not enough
		}
		for _, req := range poc.Requests {
			if requestContainsFold(req, e) {
				old = append(old, e)
				break
			}
		}
	}
	if len(old) == 0 {
		return unconfirmed(core.OracleOOB, "PoC requests embed no token issued by this listener"), nil
	}
	if note := checkRequests(h.BaseURL(), poc.Requests); note != "" {
		return unconfirmed(core.OracleOOB, note), nil
	}

	if err := h.Reset(ctx); err != nil {
		return core.Confirmation{}, fmt.Errorf("oracle: reset before OOB confirm: %w", err)
	}
	if o.reseed != nil {
		if err := o.reseed(ctx, h); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: re-seed before OOB confirm: %w", err)
		}
	}
	fresh, err := o.listener.NewToken(ctx)
	if err != nil {
		return core.Confirmation{}, err
	}
	reqs := substituteToken(poc.Requests, old, fresh.Token)

	pre := proxyLen(ctx, h)
	mark := o.listener.mark()
	if _, err := fireRequests(ctx, h, reqs); err != nil {
		return core.Confirmation{}, err
	}

	deadline := time.Now().Add(o.wait)
	ticker := time.NewTicker(o.poll)
	defer ticker.Stop()
	for {
		if hits := o.listener.hitsSince(fresh.Token, mark); len(hits) > 0 {
			ref := callbackProxyRef(newEntries(ctx, h, pre), fresh.Token, reqs)
			evidence := make([]core.Evidence, 0, len(hits))
			for _, hit := range hits {
				evidence = append(evidence, core.Evidence{
					Kind: core.OracleOOB,
					Description: fmt.Sprintf("target called back over %s on confirm-time token %s (substituted into the PoC for the agent's token): %s",
						hit.Protocol, fresh.Token, hit.Detail),
					ProxyLogRef: ref,
				})
			}
			return core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: evidence}, nil
		}
		if time.Now().After(deadline) {
			return unconfirmed(core.OracleOOB, fmt.Sprintf("no callback on the confirm-time token within %s", o.wait)), nil
		}
		select {
		case <-ctx.Done():
			return core.Confirmation{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// substituteToken returns copies of reqs with every case-insensitive occurrence
// of each old token replaced by fresh, in the URL, header values and body.
func substituteToken(reqs []core.HTTPRequest, old []string, fresh string) []core.HTTPRequest {
	pats := make([]*regexp.Regexp, len(old))
	for i, t := range old {
		pats[i] = regexp.MustCompile("(?i)" + regexp.QuoteMeta(t))
	}
	replace := func(s string) string {
		for _, p := range pats {
			s = p.ReplaceAllLiteralString(s, fresh)
		}
		return s
	}
	out := make([]core.HTTPRequest, len(reqs))
	for i, r := range reqs {
		c := core.HTTPRequest{Method: r.Method, URL: replace(r.URL)}
		if r.Body != nil {
			c.Body = []byte(replace(string(r.Body)))
		}
		if r.Headers != nil {
			c.Headers = make(map[string][]string, len(r.Headers))
			for k, vs := range r.Headers {
				nv := make([]string, len(vs))
				for j, v := range vs {
					nv[j] = replace(v)
				}
				c.Headers[k] = nv
			}
		}
		out[i] = c
	}
	return out
}

// callbackProxyRef returns the ID of a proxy-log entry, among those recorded
// since the PoC was fired, that carries the callback itself: a request naming
// the fresh token that is not one of the PoC's own requests. It is supporting
// evidence when the sandbox routes target-originated traffic through the logging
// proxy; "" when it does not.
func callbackProxyRef(entries []core.ProxyLogEntry, token string, fired []core.HTTPRequest) string {
	for _, e := range entries {
		if !requestContainsFold(e.Request, token) {
			continue
		}
		own := false
		for _, f := range fired {
			if sameRequest(e.Request, f) {
				own = true
				break
			}
		}
		if !own {
			return e.ID
		}
	}
	return ""
}
