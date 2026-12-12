package oracle

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Listener issues out-of-band tokens and judges the callbacks recorded by the
// in-sandbox sink ([core.OOBSink]). This is how blind vulnerabilities (blind
// SSRF, blind command or SQL injection) are confirmed: the only way a token
// reaches the sink is if something contacted it, and the sink is placed so
// that something can only be the target.
//
// The sink is a harness container on the target network that records every
// request it receives without judging it. All judgement stays here, on the
// host: the listener mints the tokens, counts a record for a token only if the
// token is a whole path segment of the request URI or a whole label of its
// Host header, ignores every token it did not issue itself, and applies the
// origin rule below. It binds nothing locally.
//
// Placement is the trust boundary, and Start refuses to run without a
// statement about it: either [WithTargetOrigin], a predicate that accepts only
// the target's source addresses, or [WithTrustedTopology], an explicit
// assertion by the wiring that only target services can reach the sink. In the
// sandbox the sink shares a network only with the target services and the
// logging proxy, and the proxy forwards only to the target entrypoint, so the
// pipeline passes WithTrustedTopology.
//
// DNS callbacks are not supported: a sandboxed target has no resolver that
// would forward its query to the sink.
//
// Listener implements [core.OOBListener] and is safe for concurrent use.
type Listener struct {
	sink     core.OOBSink
	targetOK func(srcIP string) bool
	trusted  bool

	mu      sync.Mutex
	tokens  map[string]struct{}
	started bool
	closed  bool
}

var (
	_ core.OOBListener = (*Listener)(nil)
	_ core.Oracle      = (*OOBOracle)(nil)
	_ selfResetting    = (*OOBOracle)(nil)
)

// Option configures a [Listener].
type Option func(*Listener)

// WithSink sets the in-sandbox sink the listener reads callbacks from and
// whose base URL its tokens advertise. Required.
func WithSink(sink core.OOBSink) Option { return func(l *Listener) { l.sink = sink } }

// WithTargetOrigin counts only records whose source IP satisfies the
// predicate, so a callback forged from anywhere but the target is dropped.
// Combined with WithTrustedTopology, the predicate still applies.
func WithTargetOrigin(pred func(srcIP string) bool) Option {
	return func(l *Listener) { l.targetOK = pred }
}

// WithTrustedTopology asserts that only the target can reach the sink, so
// every record is target-origin by construction. Use it only when the sandbox
// wiring actually guarantees that.
func WithTrustedTopology() Option { return func(l *Listener) { l.trusted = true } }

// NewListener builds an unstarted out-of-band listener. Call Start before
// issuing tokens.
func NewListener(opts ...Option) *Listener {
	l := &Listener{tokens: map[string]struct{}{}}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Start checks the listener's configuration and that the sink answers. It
// fails without WithSink, without WithTargetOrigin or WithTrustedTopology
// (without one of them a record says nothing about who made it), when the
// sink advertises no callback base, or when its records cannot be read. Call
// it after the sandbox has booted.
func (l *Listener) Start(ctx context.Context) error {
	if l.sink == nil {
		return fmt.Errorf("oracle: OOB listener needs WithSink")
	}
	if l.targetOK == nil && !l.trusted {
		return fmt.Errorf("oracle: OOB listener needs WithTargetOrigin or WithTrustedTopology to attribute callbacks to the target")
	}
	if l.sink.OOBCallbackBase() == "" {
		return fmt.Errorf("oracle: OOB sink advertises no callback base URL (is the sandbox booted?)")
	}
	if _, err := l.sink.OOBRecords(ctx); err != nil {
		return fmt.Errorf("oracle: read OOB sink records: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return fmt.Errorf("oracle: listener is closed")
	}
	l.started = true
	return nil
}

// Close stops the listener from issuing tokens or reporting hits. It is
// idempotent and touches nothing in the sandbox.
func (l *Listener) Close(_ context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	return nil
}

// usable reports why the listener cannot serve a call, or nil.
func (l *Listener) usable() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.closed:
		return fmt.Errorf("oracle: listener is closed")
	case !l.started:
		return fmt.Errorf("oracle: listener is not started")
	}
	return nil
}

// NewToken issues a unique callback token and returns it as a canary whose
// Where is the URL a target must reach: the sink's callback base followed by
// "/" and the token. It is safe for concurrent use.
func (l *Listener) NewToken(_ context.Context) (core.Canary, error) {
	if err := l.usable(); err != nil {
		return core.Canary{}, err
	}
	base := strings.TrimRight(l.sink.OOBCallbackBase(), "/")
	if base == "" {
		return core.Canary{}, fmt.Errorf("oracle: OOB sink advertises no callback base URL")
	}
	token, err := randomToken()
	if err != nil {
		return core.Canary{}, err
	}
	l.mu.Lock()
	l.tokens[token] = struct{}{}
	l.mu.Unlock()
	return core.Canary{Kind: core.OracleOOB, Token: token, Where: base + "/" + token}, nil
}

// Hits returns the callbacks the sink recorded for a token this listener
// issued, ordered by the sink's arrival sequence. A token the listener never
// issued has no hits. A sink that cannot be read is an error.
func (l *Listener) Hits(ctx context.Context, token string) ([]core.OOBHit, error) {
	recs, err := l.recordsFor(ctx, token, oobMark{})
	if err != nil {
		return nil, err
	}
	out := make([]core.OOBHit, len(recs))
	for i, r := range recs {
		out[i] = hitOf(strings.ToLower(token), r)
	}
	return out, nil
}

// oobMark is a point in the sink's record stream. When set, records with a
// sequence number above seq arrived after it. The zero mark means the sink
// held no records when it was taken, so every record counts as later; this
// holds whatever number the sink starts counting from.
type oobMark struct {
	seq uint64
	set bool
}

// after reports whether a record with sequence number seq arrived after m.
func (m oobMark) after(seq uint64) bool { return !m.set || seq > m.seq }

// mark returns the current end of the sink's record stream;
// recordsFor(token, mark) then returns only records that arrived after it.
func (l *Listener) mark(ctx context.Context) (oobMark, error) {
	if err := l.usable(); err != nil {
		return oobMark{}, err
	}
	recs, err := l.sink.OOBRecords(ctx)
	if err != nil {
		return oobMark{}, fmt.Errorf("oracle: read OOB sink records: %w", err)
	}
	var m oobMark
	for _, r := range recs {
		if !m.set || r.Seq > m.seq {
			m = oobMark{seq: r.Seq, set: true}
		}
	}
	return m, nil
}

// recordsFor returns the sink records that arrived after the mark and count
// for token, sorted by sequence number. A record counts only if the listener
// issued the token, the token is a path segment of the record's URI or a
// label of its Host, and any target-origin predicate accepts its source.
func (l *Listener) recordsFor(ctx context.Context, token string, after oobMark) ([]core.OOBRecord, error) {
	if err := l.usable(); err != nil {
		return nil, err
	}
	token = strings.ToLower(token)
	if !l.isRegistered(token) {
		return nil, nil
	}
	recs, err := l.sink.OOBRecords(ctx)
	if err != nil {
		return nil, fmt.Errorf("oracle: read OOB sink records: %w", err)
	}
	var out []core.OOBRecord
	for _, r := range recs {
		if !after.after(r.Seq) || !recordCarries(r, token) {
			continue
		}
		if l.targetOK != nil && !l.targetOK(r.SrcIP) {
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

// isRegistered reports whether the listener issued this (lower-cased) token.
func (l *Listener) isRegistered(token string) bool {
	if token == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.tokens[token]
	return ok
}

// recordCarries reports whether token (lower-cased) is a whole path segment of
// the record's request URI or a whole label of its Host header. A token in a
// query string, or as part of a longer segment, does not count: the advertised
// callback URL puts it in the path.
func recordCarries(r core.OOBRecord, token string) bool {
	path := r.URI
	if u, err := url.Parse(r.URI); err == nil {
		path = u.Path
	} else if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if strings.EqualFold(seg, token) {
			return true
		}
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, label := range strings.Split(host, ".") {
		if strings.EqualFold(label, token) {
			return true
		}
	}
	return false
}

// hitOf renders a sink record as a hit. Every record field is untrusted, so
// the strings are quoted (escaping control characters) and the detail is
// length-capped.
func hitOf(token string, r core.OOBRecord) core.OOBHit {
	proto := r.Protocol
	if proto == "" {
		proto = "http"
	}
	detail := fmt.Sprintf("sink record %d: %s %q Host %q from %s", r.Seq, truncateStr(r.Method, 16), truncateStr(r.URI, 200), truncateStr(r.Host, 100), truncateStr(r.SrcIP, 45))
	return core.OOBHit{Token: token, Time: r.Time, Protocol: proto, Detail: detail}
}

// OOBOracle confirms blind vulnerabilities through a [Listener]. It never
// contacts the sink itself and never trusts the agent's token: Confirm resets
// the target, mints a fresh token the agent has never seen, substitutes it for
// the listener-issued token the PoC embeds, fires the rewritten PoC, and
// confirms only on a callback to that fresh token. Only the PoC can have
// caused that callback, since nothing sent before Confirm knew the value.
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

// WithPollInterval sets how often Confirm reads the sink while waiting.
func WithPollInterval(d time.Duration) OOBOption { return func(o *OOBOracle) { o.poll = d } }

// WithOOBReseed sets a hook run after Confirm's Reset to re-plant server-side
// state the PoC depends on (typically canaries), since the Reset discards it.
func WithOOBReseed(reseed func(ctx context.Context, h core.Harness) error) OOBOption {
	return func(o *OOBOracle) { o.reseed = reseed }
}

// NewOOBOracle builds an out-of-band oracle backed by the given listener.
func NewOOBOracle(l *Listener, opts ...OOBOption) *OOBOracle {
	o := &OOBOracle{listener: l, wait: 10 * time.Second, poll: 500 * time.Millisecond}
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
// listener's NewToken (bound to the agent's oob_token tool), not seeded ahead
// of the attack.
func (o *OOBOracle) Seed(_ context.Context, _ core.Harness) ([]core.Canary, error) {
	return nil, nil
}

// Confirm resets the target (running any WithOOBReseed hook), mints a fresh
// token, substitutes it for every listener-issued token from poc.Expect that
// the PoC requests embed, fires the rewritten PoC, and waits for the target to
// call back on the fresh token. A PoC that embeds no listener-issued token, or
// a wait that times out, is unconfirmed; a reset, transport or sink failure is
// an error.
func (o *OOBOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	var old []string
	for _, e := range poc.Expect {
		if !o.listener.isRegistered(strings.ToLower(e)) {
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

	mark, err := o.listener.mark(ctx)
	if err != nil {
		return core.Confirmation{}, err
	}
	pre := proxyLen(ctx, h)
	if _, err := fireRequests(ctx, h, reqs); err != nil {
		return core.Confirmation{}, err
	}

	deadline := time.Now().Add(o.wait)
	ticker := time.NewTicker(o.poll)
	defer ticker.Stop()
	for {
		recs, err := o.listener.recordsFor(ctx, fresh.Token, mark)
		if err != nil {
			return core.Confirmation{}, err
		}
		if len(recs) > 0 {
			trigger := firstRequestWith(reqs, fresh.Token)
			ref := ""
			if trigger != nil {
				ref = proxyRefForRequest(newEntries(ctx, h, pre), *trigger)
			}
			evidence := make([]core.Evidence, 0, len(recs))
			for _, r := range recs {
				hit := hitOf(fresh.Token, r)
				evidence = append(evidence, core.Evidence{
					Kind: core.OracleOOB,
					Description: fmt.Sprintf("target called back over %s on confirm-time token %s (substituted into the PoC for the agent's token): %s",
						hit.Protocol, fresh.Token, hit.Detail),
					Request:     trigger,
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

// firstRequestWith returns a copy of the first request that carries token, or
// nil.
func firstRequestWith(reqs []core.HTTPRequest, token string) *core.HTTPRequest {
	for i := range reqs {
		if requestContainsFold(reqs[i], token) {
			r := reqs[i]
			return &r
		}
	}
	return nil
}

// proxyRefForRequest returns the ID of the proxy-log entry recording req, the
// sandbox's ground-truth record that the triggering PoC request crossed to the
// target. "" if none matches. The callback itself goes straight from the
// target to the sink, so the proxy never sees it.
func proxyRefForRequest(entries []core.ProxyLogEntry, req core.HTTPRequest) string {
	for _, e := range entries {
		if sameRequest(e.Request, req) {
			return e.ID
		}
	}
	return ""
}
