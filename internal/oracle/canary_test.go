package oracle

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func TestNewCanaryOracleRejectsNoPlants(t *testing.T) {
	if _, err := NewCanaryOracle(nil); err == nil {
		t.Fatal("want error for a canary oracle with no plants")
	}
}

func TestCanaryTokensAreRandomAndStable(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{
		FileCanary("app", "/flag.txt"),
		CommandCanary("users row", "db", func(tok string) core.ExecRequest {
			return core.ExecRequest{Argv: []string{"insert", tok}}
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
	if len(first) != 2 {
		t.Fatalf("got %d canaries, want 2", len(first))
	}
	if first[0].Token == first[1].Token {
		t.Fatal("two canaries share a token")
	}
	for _, c := range first {
		if len(c.Token) < 16 || c.Kind != core.OracleCanary {
			t.Fatalf("weak or mislabelled canary: %+v", c)
		}
	}
	// Idempotent: re-seeding yields the same tokens (the pipeline re-seeds after
	// every Reset and must get the identical values).
	second, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed again: %v", err)
	}
	for i := range first {
		if first[i].Token != second[i].Token {
			t.Fatalf("token %d changed across Seed calls: %q vs %q", i, first[i].Token, second[i].Token)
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
	if call.service != "web" {
		t.Errorf("planted into service %q, want web", call.service)
	}
	if len(call.req.Argv) == 0 || call.req.Argv[0] != "tee" {
		t.Errorf("argv = %v, want it to start with tee", call.req.Argv)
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

func TestCanaryConfirmsWhenTokenSurfaces(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	h := &fakeHarness{}
	canaries, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	token := canaries[0].Token
	// The exploit reads the flag file; the token comes back in the response body
	// without ever being sent in the request.
	h.send = func(_ context.Context, _ core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{Status: 200, Body: []byte("leaked: " + token)}, nil
	}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/download?file=../flag"}}}

	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Fatalf("verdict = %q, want confirmed", conf.Verdict)
	}
	if len(conf.Evidence) != 1 || conf.Evidence[0].ProxyLogRef == "" {
		t.Fatalf("evidence should cite a proxy log entry: %+v", conf.Evidence)
	}
	// Default Confirm resets and re-seeds first: 2 plants total (initial + reseed).
	if h.resetCount() != 1 {
		t.Errorf("resets = %d, want 1", h.resetCount())
	}
	if h.serviceCallCount() != 2 {
		t.Errorf("service calls = %d, want 2 (initial seed + reseed)", h.serviceCallCount())
	}
}

func TestCanaryRejectsReflectedToken(t *testing.T) {
	o, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")}, WithoutReset())
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	h := &fakeHarness{}
	canaries, err := o.Seed(t.Context(), h)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	token := canaries[0].Token
	// The payload echoes the (agent-known) token in its own request and the app
	// reflects it. That proves nothing, so it must NOT confirm.
	h.send = func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{Status: 200, Body: req.Body}, nil
	}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "POST", URL: "/echo", Body: []byte("x=" + token)}}}

	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed (reflected token is not proof)", conf.Verdict)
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
	if _, err := o.Seed(t.Context(), h); err != nil {
		t.Fatalf("Seed: %v", err)
	}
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
