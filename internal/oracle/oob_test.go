package oracle

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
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

// httpGet fires a GET from the test process (loopback), simulating a target
// callback to the listener.
func httpGet(t *testing.T, ctx context.Context, url string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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

func TestListenerRecordsHTTPCallback(t *testing.T) {
	l := startListener(t)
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
	l := startListener(t)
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
	// A predicate that rejects loopback simulates "this source is not the
	// target network" — i.e. an attacker-forged callback.
	rejecting := startListener(t, WithTargetOrigin(func(srcIP string) bool {
		return srcIP != "127.0.0.1" && srcIP != "::1"
	}))
	canary, err := rejecting.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	httpGet(t, t.Context(), rejecting.HTTPBase()+"/"+canary.Token)
	hits, err := rejecting.Hits(t.Context(), canary.Token)
	if err != nil {
		t.Fatalf("Hits: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("forged (non-target) callback was reported as a hit: %+v", hits)
	}

	// The same callback from an accepted origin is recorded.
	accepting := startListener(t, WithTargetOrigin(func(srcIP string) bool {
		return srcIP == "127.0.0.1" || srcIP == "::1"
	}))
	canary2, err := accepting.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	httpGet(t, t.Context(), accepting.HTTPBase()+"/"+canary2.Token)
	hits2, err := accepting.Hits(t.Context(), canary2.Token)
	if err != nil {
		t.Fatalf("Hits: %v", err)
	}
	if len(hits2) != 1 {
		t.Fatalf("target-origin callback should be recorded, got %d", len(hits2))
	}
}

func TestOOBOracleConfirmsOnCallback(t *testing.T) {
	l := startListener(t)
	oracle := NewOOBOracle(l, WithWait(2*time.Second), WithPollInterval(10*time.Millisecond))

	canary, err := l.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	callbackURL := l.HTTPBase() + "/" + canary.Token

	// The "target" makes the out-of-band call when the PoC is fired.
	h := &fakeHarness{send: func(ctx context.Context, _ core.HTTPRequest) (core.HTTPResponse, error) {
		httpGet(t, ctx, callbackURL)
		return core.HTTPResponse{Status: 200}, nil
	}}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + callbackURL}},
		Expect:   []string{canary.Token},
	}

	conf, err := oracle.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed || len(conf.Evidence) == 0 {
		t.Fatalf("verdict = %q, evidence = %+v, want confirmed with evidence", conf.Verdict, conf.Evidence)
	}
}

func TestOOBOracleUnconfirmedWithoutIssuedToken(t *testing.T) {
	l := startListener(t)
	oracle := NewOOBOracle(l, WithWait(50*time.Millisecond), WithPollInterval(10*time.Millisecond))
	h := &fakeHarness{}
	// Expect holds a string the listener never issued; no callback happens.
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/x"}},
		Expect:   []string{"not-a-real-token"},
	}
	conf, err := oracle.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed", conf.Verdict)
	}
}

func TestOOBOracleSeedPlantsNothing(t *testing.T) {
	l := startListener(t)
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
	l := startListener(t, WithDNSAddr("127.0.0.1:0"), WithDNSDomain("oob.test"))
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
	got := dnsQuestionName(encodeDNSQuery("abc.OOB.test"))
	if got != "abc.oob.test" {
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
