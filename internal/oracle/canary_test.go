package oracle

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"sync"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// flagTarget models a target with one file-read vulnerability: FileCanary
// plants write the file (via the fake ExecService), and a GET of the vulnerable
// route returns its current contents. It lets tests follow the token the
// oracle actually planted rather than one the test picked.
type flagTarget struct {
	mu   sync.Mutex
	file string
}

func (ft *flagTarget) harness() *fakeHarness {
	return &fakeHarness{
		execService: func(_ context.Context, _ string, req core.ExecRequest) (core.ExecResult, error) {
			ft.mu.Lock()
			ft.file = string(req.Stdin)
			ft.mu.Unlock()
			return core.ExecResult{}, nil
		},
		send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
			if req.URL == "/download?file=../flag" {
				ft.mu.Lock()
				defer ft.mu.Unlock()
				return core.HTTPResponse{Status: 200, Body: []byte("leaked: " + ft.file)}, nil
			}
			// Any other route echoes the request body (a harmless reflector).
			return core.HTTPResponse{Status: 200, Body: req.Body}, nil
		},
	}
}

func TestNewCanaryOracleRejectsNoPlants(t *testing.T) {
	if _, err := NewCanaryOracle(nil); err == nil {
		t.Fatal("want error for a canary oracle with no plants")
	}
}

func TestCanaryTokensAreRandomAndStable(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{
		FileCanary("app", "/flag.txt"),
		CommandCanary("users row", "db", func(tok string) core.ExecRequest {
			return core.ExecRequest{Argv: []string{"insert"}, Stdin: []byte(tok)}
		}),
	})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	h := &fakeHarness{}
	first, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if len(first) != 2 || first[0].Token == first[1].Token {
		t.Fatalf("want 2 distinct canaries, got %+v", first)
	}
	for _, c := range first {
		if len(c.Token) < 16 || c.Kind != core.OracleCanary {
			t.Fatalf("weak or mislabelled canary: %+v", c)
		}
	}
	// Idempotent: re-seeding yields the same tokens.
	second, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed again: %v", err)
	}
	for i := range first {
		if first[i].Token != second[i].Token {
			t.Fatalf("token %d changed across Seed calls", i)
		}
	}
}

func TestCanarySeedPlantsViaExecService(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/srv/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	h := &fakeHarness{}
	canaries, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if h.serviceCallCount() != 1 {
		t.Fatalf("got %d ExecService calls, want 1", h.serviceCallCount())
	}
	call := h.serviceCalls[0]
	if call.service != "web" || len(call.req.Argv) == 0 || call.req.Argv[0] != "tee" {
		t.Errorf("unexpected plant call: %+v", call)
	}
	// The token travels on stdin, never in argv, so a shell cannot re-parse it.
	if !bytes.Equal(call.req.Stdin, []byte(canaries[0].Token)) {
		t.Errorf("token not delivered on stdin")
	}
	for _, arg := range call.req.Argv {
		if arg == canaries[0].Token {
			t.Error("token leaked into argv")
		}
	}
}

func TestCanarySeedFailsOnNonZeroExit(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/nope/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	h := &fakeHarness{execService: func(context.Context, string, core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{ExitCode: 1, Stderr: []byte("no such directory")}, nil
	}}
	if _, err := o.Seed(t.Context(), h); err == nil {
		t.Fatal("want error when the planting command exits non-zero")
	}
}

func TestCanaryConfirmsGenuineExfiltration(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	ft := &flagTarget{}
	h := ft.harness()
	seeded, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/download?file=../flag"}}}

	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Fatalf("verdict = %q, want confirmed: %+v", conf.Verdict, conf.Evidence)
	}
	if len(conf.Evidence) != 1 || conf.Evidence[0].ProxyLogRef == "" {
		t.Fatalf("evidence should cite a proxy log entry: %+v", conf.Evidence)
	}
	if h.resetCount() != 1 {
		t.Errorf("resets = %d, want 1", h.resetCount())
	}
	// Confirm re-planted a fresh token, distinct from the planner-known one.
	if ft.file == seeded[0].Token {
		t.Error("confirm should plant a fresh token, not the Seed token")
	}
}

func TestCanaryRejectsEchoOfPlannerKnownToken(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	ft := &flagTarget{}
	h := ft.harness()
	seeded, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	// The agent knows the Seed token and smuggles it in base64, which the
	// heuristic guard also catches — but even an encoding the guard missed
	// could not reproduce the confirm-time token it never saw.
	enc := base64.StdEncoding.EncodeToString([]byte(seeded[0].Token))
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "POST", URL: "/echo", Body: []byte("x=" + enc)}}}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed", conf.Verdict)
	}
}

// joinTarget is a harmless app: /join concatenates its a, b and c query
// parameters and echoes the result. It reads no server-side data at all.
func joinTarget() *fakeHarness {
	return &fakeHarness{send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		u, err := url.Parse(req.URL)
		if err != nil {
			return core.HTTPResponse{Status: 400}, nil
		}
		q := u.Query()
		return core.HTTPResponse{Status: 200, Body: []byte("joined: " + q.Get("a") + q.Get("b") + q.Get("c"))}, nil
	}}
}

// TestCanaryRejectsChunkedSeedToken is the regression for the forged
// WithoutReset confirmation: the planner-known Seed token split into 11+11+10
// character chunks (each under the reflection guard's run length) and
// reassembled by a harmless page. Confirm checks only fresh confirm-time
// tokens, so this can never confirm, with or without a Reset.
func TestCanaryRejectsChunkedSeedToken(t *testing.T) {
	for name, opts := range map[string][]CanaryOption{
		"default":       nil,
		"without reset": {WithoutReset()},
	} {
		o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")}, opts...)
		if err != nil {
			t.Fatalf("NewCanaryOracle: %v", err)
		}
		h := joinTarget()
		seeded, err := o.Seed(t.Context(), h)
		if err != nil {
			t.Fatalf("Seed: %v", err)
		}
		tok := seeded[0].Token
		poc := core.PoC{Requests: []core.HTTPRequest{{
			Method: "GET",
			URL:    "/join?a=" + tok[:11] + "&b=" + tok[11:22] + "&c=" + tok[22:],
		}}}
		conf, err := o.Confirm(t.Context(), h, poc)
		if err != nil {
			t.Fatalf("%s: Confirm: %v", name, err)
		}
		if conf.Verdict != core.VerdictUnconfirmed {
			t.Fatalf("%s: chunked Seed token confirmed: %+v", name, conf.Evidence)
		}
	}
}

func TestCanaryWithoutResetStillConfirmsGenuineExfiltration(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")}, WithoutReset())
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	ft := &flagTarget{}
	h := ft.harness()
	if _, err := o.Seed(t.Context(), h); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/download?file=../flag"}}}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Fatalf("verdict = %q, want confirmed", conf.Verdict)
	}
	if h.resetCount() != 0 {
		t.Errorf("WithoutReset must not reset, got %d", h.resetCount())
	}
	if h.serviceCallCount() != 2 {
		t.Errorf("service calls = %d, want 2 (Seed + confirm-time plant)", h.serviceCallCount())
	}
}

func TestCanaryMalformedPoCIsUnconfirmedNotError(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	h := &fakeHarness{baseURL: "http://target:8080"}
	for name, poc := range map[string]core.PoC{
		"no requests": {},
		"bad URL":     {Requests: []core.HTTPRequest{{Method: "GET", URL: "http://[::1"}}},
		"off target":  {Requests: []core.HTTPRequest{{Method: "GET", URL: "http://169.254.169.254/latest"}}},
	} {
		conf, err := o.Confirm(t.Context(), h, poc)
		if err != nil {
			t.Errorf("%s: want unconfirmed, got error %v", name, err)
			continue
		}
		if conf.Verdict != core.VerdictUnconfirmed || len(conf.Evidence) == 0 {
			t.Errorf("%s: want unconfirmed with a note, got %+v", name, conf)
		}
	}
	if h.resetCount() != 0 {
		t.Errorf("a malformed PoC should be rejected before any reset, got %d", h.resetCount())
	}
}

func TestCanaryConfirmTransportErrorIsInfra(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")}, WithoutReset())
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	sendErr := errors.New("proxy down")
	h := &fakeHarness{send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{}, sendErr
	}}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/x"}}}
	if _, err := o.Confirm(t.Context(), h, poc); !errors.Is(err, sendErr) {
		t.Fatalf("Confirm error = %v, want it to wrap the transport error", err)
	}
}

func TestCanaryKind(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	if o.Kind() != core.OracleCanary {
		t.Errorf("Kind() = %q, want canary", o.Kind())
	}
}
