package oracle

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// startListener starts an out-of-band listener on loopback and schedules its
// shutdown.
func startListener(t *testing.T, opts ...Option) *Listener {
	t.Helper()
	l := NewListener(opts...)
	if err := l.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = l.Close(ctx)
	})
	return l
}

// httpGet fires a GET from the test process (loopback), simulating a callback
// to the listener.
func httpGet(t *testing.T, ctx context.Context, rawURL string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
}

// ssrfTarget is a fake Harness whose /fetch route performs a server-side GET of
// its u parameter — a blind SSRF — and optionally logs the callback in the
// proxy log as the target service.
func ssrfTarget(t *testing.T, logCallback bool) (*fakeHarness, *string) {
	t.Helper()
	h := &fakeHarness{}
	var callbackID string
	h.send = func(ctx context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		u, err := url.Parse(req.URL)
		if err != nil || u.Path != "/fetch" {
			return core.HTTPResponse{Status: 404}, nil
		}
		target := u.Query().Get("u")
		httpGet(t, ctx, target)
		if logCallback {
			callbackID = h.logEntry("target:web", core.HTTPRequest{Method: "GET", URL: target})
		}
		return core.HTTPResponse{Status: 200}, nil
	}
	return h, &callbackID
}

func TestListenerStartRequiresTrustStatement(t *testing.T) {
	l := NewListener()
	if err := l.Start(t.Context()); err == nil {
		_ = l.Close(t.Context())
		t.Fatal("Start without WithTargetOrigin or WithTrustedTopology should fail")
	}
}

func TestListenerRecordsHTTPCallback(t *testing.T) {
	l := startListener(t, WithTrustedTopology())
	canary, err := l.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if !strings.Contains(canary.Where, canary.Token) || canary.Kind != core.OracleOOB {
		t.Fatalf("token %+v should advertise its callback URL", canary)
	}
	httpGet(t, t.Context(), l.HTTPBase()+"/"+canary.Token)
	hits, err := l.Hits(t.Context(), canary.Token)
	if err != nil {
		t.Fatalf("Hits: %v", err)
	}
	if len(hits) != 1 || hits[0].Protocol != "http" {
		t.Fatalf("got %d http hits, want 1: %+v", len(hits), hits)
	}
}

func TestListenerIgnoresUnknownToken(t *testing.T) {
	l := startListener(t, WithTrustedTopology())
	httpGet(t, t.Context(), l.HTTPBase()+"/deadbeefdeadbeefdeadbeefdeadbeef")
	hits, err := l.Hits(t.Context(), "deadbeefdeadbeefdeadbeefdeadbeef")
	if err != nil {
		t.Fatalf("Hits: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("recorded a callback for a token never issued: %+v", hits)
	}
}

func TestListenerTargetOriginRejectsForgedCallback(t *testing.T) {
	isLoopback := func(ip string) bool { return ip == "127.0.0.1" || ip == "::1" }
	// Rejecting loopback simulates "this source is not the target network",
	// i.e. a callback forged from the attacker side.
	rejecting := startListener(t, WithTargetOrigin(func(ip string) bool { return !isLoopback(ip) }))
	canary, err := rejecting.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	httpGet(t, t.Context(), rejecting.HTTPBase()+"/"+canary.Token)
	if hits, _ := rejecting.Hits(t.Context(), canary.Token); len(hits) != 0 {
		t.Fatalf("forged (non-target) callback was reported as a hit: %+v", hits)
	}

	accepting := startListener(t, WithTargetOrigin(isLoopback))
	canary2, err := accepting.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	httpGet(t, t.Context(), accepting.HTTPBase()+"/"+canary2.Token)
	if hits, _ := accepting.Hits(t.Context(), canary2.Token); len(hits) != 1 {
		t.Fatalf("target-origin callback should be recorded, got %d", len(hits))
	}
}

func TestOOBOracleConfirmsOnFreshTokenCallback(t *testing.T) {
	l := startListener(t, WithTrustedTopology())
	oracle := NewOOBOracle(l, WithWait(2*time.Second), WithPollInterval(10*time.Millisecond))
	agentTok, err := l.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	h, callbackID := ssrfTarget(t, true)
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + url.QueryEscape(l.HTTPBase()+"/"+agentTok.Token)}},
		Expect:   []string{agentTok.Token},
	}

	conf, err := oracle.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed || len(conf.Evidence) == 0 {
		t.Fatalf("verdict = %q, evidence = %+v, want confirmed", conf.Verdict, conf.Evidence)
	}
	if h.resetCount() != 1 {
		t.Errorf("resets = %d, want 1", h.resetCount())
	}
	// The callback came in on a fresh token, not the agent's.
	if hits, _ := l.Hits(t.Context(), agentTok.Token); len(hits) != 0 {
		t.Errorf("the agent's token should not have been called back during confirm: %+v", hits)
	}
	if conf.Evidence[0].ProxyLogRef != *callbackID {
		t.Errorf("ProxyLogRef = %q, want the proxy-logged callback %q", conf.Evidence[0].ProxyLogRef, *callbackID)
	}
}

func TestOOBOracleIgnoresPreFiredAgentToken(t *testing.T) {
	l := startListener(t, WithTrustedTopology())
	oracle := NewOOBOracle(l, WithWait(100*time.Millisecond), WithPollInterval(10*time.Millisecond))
	agentTok, err := l.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	// The agent calls its own token back before (or instead of) the target.
	httpGet(t, t.Context(), l.HTTPBase()+"/"+agentTok.Token)
	// The target is not vulnerable: /fetch does nothing.
	h := &fakeHarness{}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + l.HTTPBase() + "/" + agentTok.Token}},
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

func TestOOBOracleUnconfirmedWithoutIssuedToken(t *testing.T) {
	l := startListener(t, WithTrustedTopology())
	oracle := NewOOBOracle(l, WithWait(50*time.Millisecond), WithPollInterval(10*time.Millisecond))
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
	l := startListener(t, WithTrustedTopology())
	oracle := NewOOBOracle(l)
	canaries, err := oracle.Seed(t.Context(), &fakeHarness{})
	if err != nil || len(canaries) != 0 {
		t.Fatalf("Seed = %v, %v; want no canaries and no error", canaries, err)
	}
	if oracle.Kind() != core.OracleOOB {
		t.Errorf("Kind() = %q, want oob", oracle.Kind())
	}
}

func TestListenerRecordsDNSCallback(t *testing.T) {
	l := startListener(t, WithTrustedTopology(), WithDNSAddr("127.0.0.1:0"), WithDNSDomain("oob.test"))
	if l.DNSAddr() == "" {
		t.Fatal("DNS listener did not bind")
	}
	canary, err := l.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if !strings.Contains(canary.Where, "DNS") {
		t.Errorf("token should advertise a DNS name: %q", canary.Where)
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(t.Context(), "udp", l.DNSAddr())
	if err != nil {
		t.Fatalf("dial dns: %v", err)
	}
	defer func() { _ = conn.Close() }()
	// A blind exfil query: <data>.<token>.oob.test
	if _, err := conn.Write(encodeDNSQuery("leak." + canary.Token + ".oob.test")); err != nil {
		t.Fatalf("write dns query: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		hits, err := l.Hits(t.Context(), canary.Token)
		if err != nil {
			t.Fatalf("Hits: %v", err)
		}
		if len(hits) == 1 && hits[0].Protocol == "dns" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no DNS hit recorded: %+v", hits)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDNSQuestionNameParsing(t *testing.T) {
	if got := dnsQuestionName(encodeDNSQuery("abc.OOB.test")); got != "abc.oob.test" {
		t.Fatalf("dnsQuestionName = %q, want lower-cased abc.oob.test", got)
	}
	if dnsQuestionName([]byte{0x00, 0x01}) != "" {
		t.Error("short message should parse to empty name")
	}
}

// encodeDNSQuery builds a minimal DNS A-record query for name (standard query,
// one question, no compression).
func encodeDNSQuery(name string) []byte {
	var b bytes.Buffer
	// ID, flags (RD set), QDCOUNT=1, ANCOUNT/NSCOUNT/ARCOUNT=0.
	b.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(name, ".") {
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0x00)                       // root label
	b.Write([]byte{0x00, 0x01, 0x00, 0x01}) // QTYPE=A, QCLASS=IN
	return b.Bytes()
}
