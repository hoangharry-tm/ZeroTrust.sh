package oracle

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// targetIP and attackerIP stand in for a target service and the attacker
// container on the sandbox networks.
const (
	targetIP   = "172.20.0.5"
	attackerIP = "172.21.0.9"
)

// fakeSink is a hermetic core.OOBSink: it hands out a fixed callback base and
// the records the test appended.
type fakeSink struct {
	base string

	mu      sync.Mutex
	records []core.OOBRecord
	seq     uint64
	err     error
	reads   int
}

var _ core.OOBSink = (*fakeSink)(nil)

func newFakeSink() *fakeSink { return &fakeSink{base: "http://zt-oob:8080"} }

func (s *fakeSink) OOBCallbackBase() string { return s.base }

func (s *fakeSink) OOBRecords(context.Context) ([]core.OOBRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.err != nil {
		return nil, s.err
	}
	return append([]core.OOBRecord(nil), s.records...), nil
}

// add records a request with the next sequence number and returns it.
func (s *fakeSink) add(r core.OOBRecord) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	r.Seq = s.seq
	if r.Protocol == "" {
		r.Protocol = "http"
	}
	if r.Method == "" {
		r.Method = "GET"
	}
	r.Time = time.Now().UTC()
	s.records = append(s.records, r)
	return r.Seq
}

// addRaw appends a record exactly as given (Seq included).
func (s *fakeSink) addRaw(r core.OOBRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, r)
}

// callback records a GET of rawURL from srcIP, as the sink would see it.
func (s *fakeSink) callback(t *testing.T, rawURL, srcIP string) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse callback URL: %v", err)
	}
	s.add(core.OOBRecord{URI: u.RequestURI(), Host: u.Host, SrcIP: srcIP})
}

func (s *fakeSink) setErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

// startListener starts a listener on sink and schedules its shutdown.
func startListener(t *testing.T, sink core.OOBSink, opts ...Option) *Listener {
	t.Helper()
	l := NewListener(append([]Option{WithSink(sink)}, opts...)...)
	if err := l.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = l.Close(context.Background()) })
	return l
}

func newToken(t *testing.T, l *Listener) core.Canary {
	t.Helper()
	c, err := l.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	return c
}

func hits(t *testing.T, l *Listener, token string) []core.OOBHit {
	t.Helper()
	h, err := l.Hits(t.Context(), token)
	if err != nil {
		t.Fatalf("Hits: %v", err)
	}
	return h
}

// ssrfTarget is a fake Harness whose /fetch route performs a server-side GET of
// its u parameter (a blind SSRF): the request lands in the sink as coming from
// the target.
func ssrfTarget(t *testing.T, sink *fakeSink) *fakeHarness {
	t.Helper()
	h := &fakeHarness{baseURL: "http://zt-target:5000"}
	h.send = func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		u, err := url.Parse(req.URL)
		if err != nil || u.Path != "/fetch" {
			return core.HTTPResponse{Status: 404}, nil
		}
		sink.callback(t, u.Query().Get("u"), targetIP)
		return core.HTTPResponse{Status: 200}, nil
	}
	return h
}

func TestListenerStartRequirements(t *testing.T) {
	cases := map[string]struct {
		opts []Option
		sink func() *fakeSink
	}{
		"no sink":            {opts: []Option{WithTrustedTopology()}},
		"no trust statement": {sink: newFakeSink},
		"no callback base": {opts: []Option{WithTrustedTopology()}, sink: func() *fakeSink {
			s := newFakeSink()
			s.base = ""
			return s
		}},
		"unreadable sink": {opts: []Option{WithTrustedTopology()}, sink: func() *fakeSink {
			s := newFakeSink()
			s.err = errors.New("exec failed")
			return s
		}},
	}
	for name, c := range cases {
		opts := c.opts
		if c.sink != nil {
			opts = append(opts, WithSink(c.sink()))
		}
		if err := NewListener(opts...).Start(t.Context()); err == nil {
			t.Errorf("%s: Start succeeded, want an error", name)
		}
	}
	for name, opt := range map[string]Option{
		"trusted topology": WithTrustedTopology(),
		"target origin":    WithTargetOrigin(func(string) bool { return true }),
	} {
		if err := NewListener(WithSink(newFakeSink()), opt).Start(t.Context()); err != nil {
			t.Errorf("%s: Start: %v", name, err)
		}
	}
}

func TestListenerRefusesWhenNotStartedOrClosed(t *testing.T) {
	l := NewListener(WithSink(newFakeSink()), WithTrustedTopology())
	if _, err := l.NewToken(t.Context()); err == nil {
		t.Error("NewToken before Start should fail")
	}
	if _, err := l.Hits(t.Context(), "x"); err == nil {
		t.Error("Hits before Start should fail")
	}
	if err := l.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := l.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := l.Close(t.Context()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := l.NewToken(t.Context()); err == nil {
		t.Error("NewToken after Close should fail")
	}
	if err := l.Start(t.Context()); err == nil {
		t.Error("Start after Close should fail")
	}
}

func TestListenerNewTokenAdvertisesSinkURL(t *testing.T) {
	sink := newFakeSink()
	sink.base = "http://zt-oob:8080/"
	l := startListener(t, sink, WithTrustedTopology())
	c := newToken(t, l)
	if c.Kind != core.OracleOOB || c.Where != "http://zt-oob:8080/"+c.Token {
		t.Fatalf("token %+v should advertise the sink URL plus the token", c)
	}
	if len(c.Token) != 32 || strings.ToLower(c.Token) != c.Token {
		t.Errorf("token %q should be 32 lower-case hex characters", c.Token)
	}
	if c2 := newToken(t, l); c2.Token == c.Token {
		t.Error("two tokens should differ")
	}
}

func TestListenerAttributesRecordsToIssuedTokens(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	other := startListener(t, sink, WithTrustedTopology())
	tok := newToken(t, l).Token
	foreign := newToken(t, other).Token
	const unissued = "deadbeefdeadbeefdeadbeefdeadbeef"

	counted := []core.OOBRecord{
		{URI: "/" + tok, Host: "zt-oob:8080"},
		{URI: "/a/" + strings.ToUpper(tok) + "/b?x=1", Host: "zt-oob"},
		{URI: "http://zt-oob:8080/" + tok, Host: "zt-oob:8080"}, // absolute-form
		{URI: "/", Host: "leak." + tok + ".zt-oob:8080"},        // Host label
	}
	ignored := []core.OOBRecord{
		{URI: "/" + foreign, Host: "zt-oob"},         // issued by another listener
		{URI: "/" + unissued, Host: "zt-oob"},        // never issued
		{URI: "/x?t=" + tok, Host: "zt-oob"},         // query, not a path segment
		{URI: "/pre" + tok, Host: "zt-oob"},          // part of a longer segment
		{URI: "/", Host: "zt-oob", Method: tok},      // other fields do not count
		{URI: "/", Host: "x" + tok + ".zt-oob:8080"}, // part of a longer label
	}
	for _, r := range counted {
		sink.add(r)
	}
	for _, r := range ignored {
		sink.add(r)
	}
	if got := hits(t, l, tok); len(got) != len(counted) {
		t.Fatalf("got %d hits, want %d: %+v", len(got), len(counted), got)
	}
	if got := hits(t, l, strings.ToUpper(tok)); len(got) != len(counted) {
		t.Errorf("token lookup should be case-insensitive, got %d hits", len(got))
	}
	if got := hits(t, l, foreign); len(got) != 0 {
		t.Errorf("a token another listener issued was reported: %+v", got)
	}
	if got := hits(t, l, unissued); len(got) != 0 {
		t.Errorf("a token never issued was reported: %+v", got)
	}
	h := hits(t, l, tok)[0]
	if h.Token != tok || h.Protocol != "http" || !strings.Contains(h.Detail, "/"+tok) || !strings.Contains(h.Detail, "sink record") {
		t.Errorf("hit %+v should carry the token, protocol and the record's request line", h)
	}
}

func TestListenerHitDetailIsQuotedAndCapped(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	tok := newToken(t, l).Token
	sink.add(core.OOBRecord{URI: "/" + tok + "/\r\nInjected: 1/" + strings.Repeat("A", 5000), Host: "zt-oob"})
	h := hits(t, l, tok)
	if len(h) != 1 {
		t.Fatalf("got %d hits, want 1", len(h))
	}
	if strings.ContainsAny(h[0].Detail, "\r\n") || len(h[0].Detail) > 600 {
		t.Errorf("detail should escape control characters and be capped: %q", h[0].Detail)
	}
}

func TestListenerTargetOriginFiltersSource(t *testing.T) {
	sink := newFakeSink()
	isTarget := func(ip string) bool { return ip == targetIP }
	l := startListener(t, sink, WithTargetOrigin(isTarget))
	tok := newToken(t, l).Token
	sink.callback(t, sink.base+"/"+tok, attackerIP) // forged from the attacker side
	if got := hits(t, l, tok); len(got) != 0 {
		t.Fatalf("a non-target callback was reported: %+v", got)
	}
	sink.callback(t, sink.base+"/"+tok, targetIP)
	if got := hits(t, l, tok); len(got) != 1 {
		t.Fatalf("got %d hits, want the target-origin callback only", len(got))
	}

	// The predicate still applies under a trusted topology.
	both := startListener(t, sink, WithTrustedTopology(), WithTargetOrigin(isTarget))
	tok2 := newToken(t, both).Token
	sink.callback(t, sink.base+"/"+tok2, attackerIP)
	if got := hits(t, both, tok2); len(got) != 0 {
		t.Fatalf("predicate ignored under WithTrustedTopology: %+v", got)
	}
}

func TestListenerOrdersBySeqAndMarks(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	tok := newToken(t, l).Token
	for _, seq := range []uint64{7, 3, 5} {
		sink.addRaw(core.OOBRecord{Seq: seq, Protocol: "http", Method: "GET", URI: "/" + tok, SrcIP: targetIP})
	}
	got := hits(t, l, tok)
	if len(got) != 3 {
		t.Fatalf("got %d hits, want 3", len(got))
	}
	for i, want := range []string{"record 3:", "record 5:", "record 7:"} {
		if !strings.Contains(got[i].Detail, want) {
			t.Errorf("hit %d = %q, want %s (ordered by Seq)", i, got[i].Detail, want)
		}
	}

	mark, err := l.mark(t.Context())
	if err != nil || !mark.set || mark.seq != 7 {
		t.Fatalf("mark = %+v, %v; want the highest Seq, 7", mark, err)
	}
	sink.addRaw(core.OOBRecord{Seq: 9, URI: "/" + tok})
	sink.addRaw(core.OOBRecord{Seq: 8, URI: "/unrelated"})
	since, err := l.recordsFor(t.Context(), tok, mark)
	if err != nil {
		t.Fatalf("recordsFor: %v", err)
	}
	if len(since) != 1 || since[0].Seq != 9 {
		t.Fatalf("records since the mark = %+v, want only Seq 9", since)
	}
}

// TestListenerMarkOnEmptySink guards against assuming the sink counts from 1:
// a mark taken on an empty sink must let a record numbered 0 through.
func TestListenerMarkOnEmptySink(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	tok := newToken(t, l).Token
	mark, err := l.mark(t.Context())
	if err != nil || mark.set {
		t.Fatalf("mark on an empty sink = %+v, %v; want unset", mark, err)
	}
	sink.addRaw(core.OOBRecord{Seq: 0, URI: "/" + tok, SrcIP: targetIP})
	got, err := l.recordsFor(t.Context(), tok, mark)
	if err != nil || len(got) != 1 {
		t.Fatalf("records after an unset mark = %+v, %v; want the Seq 0 record", got, err)
	}
	if again, _ := l.mark(t.Context()); !again.set || again.seq != 0 {
		t.Fatalf("mark after a Seq 0 record = %+v, want set at 0", again)
	}
	if later, _ := l.recordsFor(t.Context(), tok, oobMark{seq: 0, set: true}); len(later) != 0 {
		t.Errorf("a record at the mark counted as later: %+v", later)
	}
}

func TestListenerSinkErrorIsAnError(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	tok := newToken(t, l).Token
	sink.setErr(errors.New("sink gone"))
	if _, err := l.Hits(t.Context(), tok); err == nil {
		t.Error("Hits should report an unreadable sink")
	}
	if _, err := l.mark(t.Context()); err == nil {
		t.Error("mark should report an unreadable sink")
	}
}

func TestOOBOracleConfirmsOnFreshTokenCallback(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	oracle := NewOOBOracle(l, WithWait(2*time.Second), WithPollInterval(5*time.Millisecond))
	agentTok := newToken(t, l)
	h := ssrfTarget(t, sink)
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + url.QueryEscape(agentTok.Where)}},
		Expect:   []string{agentTok.Token},
	}

	conf, err := oracle.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed || len(conf.Evidence) != 1 {
		t.Fatalf("verdict = %q, evidence = %+v, want confirmed with one record", conf.Verdict, conf.Evidence)
	}
	if h.resetCount() != 1 {
		t.Errorf("resets = %d, want 1", h.resetCount())
	}
	// The callback came in on a fresh token, not the agent's.
	if got := hits(t, l, agentTok.Token); len(got) != 0 {
		t.Errorf("the agent's token should not have been called back during confirm: %+v", got)
	}
	ev := conf.Evidence[0]
	if strings.Contains(ev.Description, agentTok.Token) || !strings.Contains(ev.Description, "confirm-time token") {
		t.Errorf("evidence should cite the confirm-time token only: %q", ev.Description)
	}
	if ev.Request == nil || strings.Contains(ev.Request.URL, agentTok.Token) {
		t.Errorf("evidence should carry the rewritten triggering request: %+v", ev.Request)
	}
	entries, _ := h.ProxyLog(t.Context())
	if len(entries) != 1 || ev.ProxyLogRef != entries[0].ID {
		t.Errorf("ProxyLogRef = %q, want the proxy entry of the triggering request", ev.ProxyLogRef)
	}
}

func TestOOBOracleIgnoresPreFiredAgentToken(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	oracle := NewOOBOracle(l, WithWait(50*time.Millisecond), WithPollInterval(5*time.Millisecond))
	agentTok := newToken(t, l)
	// The agent's token was called back before confirmation (by the agent or
	// by an earlier attack); the target is not vulnerable now: /fetch is inert.
	sink.callback(t, agentTok.Where, targetIP)
	h := &fakeHarness{}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + agentTok.Where}},
		Expect:   []string{agentTok.Token},
	}
	conf, err := oracle.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed (a pre-fired agent token proves nothing)", conf.Verdict)
	}
}

func TestOOBOracleRejectsForgedCallback(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTargetOrigin(func(ip string) bool { return ip == targetIP }))
	oracle := NewOOBOracle(l, WithWait(50*time.Millisecond), WithPollInterval(5*time.Millisecond))
	agentTok := newToken(t, l)
	// The "target" here calls back from the attacker's address: a forgery.
	h := &fakeHarness{send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		u, _ := url.Parse(req.URL)
		sink.callback(t, u.Query().Get("u"), attackerIP)
		return core.HTTPResponse{Status: 200}, nil
	}}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + url.QueryEscape(agentTok.Where)}},
		Expect:   []string{agentTok.Token},
	}
	conf, err := oracle.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed for a non-target callback", conf.Verdict)
	}
}

func TestOOBOracleUnconfirmedWithoutIssuedToken(t *testing.T) {
	l := startListener(t, newFakeSink(), WithTrustedTopology())
	oracle := NewOOBOracle(l, WithWait(50*time.Millisecond), WithPollInterval(5*time.Millisecond))
	h := &fakeHarness{}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/x?u=not-a-real-token"}},
		Expect:   []string{"not-a-real-token"},
	}
	conf, err := oracle.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed", conf.Verdict)
	}
	if h.resetCount() != 0 {
		t.Errorf("an unconfirmable PoC should not reset the target, got %d resets", h.resetCount())
	}
}

func TestOOBOracleSinkFailureIsAnError(t *testing.T) {
	sink := newFakeSink()
	l := startListener(t, sink, WithTrustedTopology())
	oracle := NewOOBOracle(l, WithWait(time.Second), WithPollInterval(5*time.Millisecond))
	agentTok := newToken(t, l)
	h := &fakeHarness{send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
		sink.setErr(errors.New("sink gone"))
		return core.HTTPResponse{Status: 200}, nil
	}}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + url.QueryEscape(agentTok.Where)}},
		Expect:   []string{agentTok.Token},
	}
	if _, err := oracle.Confirm(t.Context(), h, poc); err == nil {
		t.Fatal("an unreadable sink must be an infrastructure error, not an unconfirmed verdict")
	}
}

func TestSubstituteTokenRewritesEveryField(t *testing.T) {
	reqs := []core.HTTPRequest{{
		Method:  "POST",
		URL:     "/f?u=http://oob/ABCDEF",
		Headers: map[string][]string{"X-Cb": {"abcdef.oob.test"}},
		Body:    []byte(`{"url":"http://oob/abcdef"}`),
	}}
	out := substituteToken(reqs, []string{"abcdef"}, "fresh1")
	got := out[0]
	if got.URL != "/f?u=http://oob/fresh1" || got.Headers["X-Cb"][0] != "fresh1.oob.test" ||
		!bytes.Contains(got.Body, []byte("fresh1")) || bytes.Contains(got.Body, []byte("abcdef")) {
		t.Fatalf("substitution incomplete: %+v", got)
	}
	if reqs[0].URL != "/f?u=http://oob/ABCDEF" {
		t.Error("substituteToken mutated its input")
	}
}

func TestOOBOracleSeedPlantsNothing(t *testing.T) {
	l := startListener(t, newFakeSink(), WithTrustedTopology())
	oracle := NewOOBOracle(l)
	canaries, err := oracle.Seed(t.Context(), &fakeHarness{})
	if err != nil || len(canaries) != 0 {
		t.Fatalf("Seed = %v, %v; want no canaries and no error", canaries, err)
	}
	if oracle.Kind() != core.OracleOOB {
		t.Errorf("Kind() = %q, want oob", oracle.Kind())
	}
}
