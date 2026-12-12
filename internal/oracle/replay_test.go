package oracle

import (
	"context"
	"errors"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// stubOracle is an inner oracle that records the order of calls relative to
// the harness's resets.
type stubOracle struct {
	verdict       core.Verdict
	confirmErr    error
	seeds         int
	resetsAtCheck int
}

func (s *stubOracle) Kind() core.OracleKind { return core.OracleCanary }

func (s *stubOracle) Seed(context.Context, core.Harness) ([]core.Canary, error) {
	s.seeds++
	return nil, nil
}

func (s *stubOracle) Confirm(_ context.Context, h core.Harness, _ core.PoC) (core.Confirmation, error) {
	s.resetsAtCheck = h.(*fakeHarness).resetCount()
	if s.confirmErr != nil {
		return core.Confirmation{}, s.confirmErr
	}
	return core.Confirmation{Verdict: s.verdict}, nil
}

func TestNewReplayOracleNeedsInner(t *testing.T) {
	if _, err := NewReplayOracle(nil); err == nil {
		t.Fatal("want error for a replay oracle with no inner oracle")
	}
}

func TestReplayResetsReseedsThenDelegates(t *testing.T) {
	inner := &stubOracle{verdict: core.VerdictConfirmed}
	var hooked bool
	o, err := NewReplayOracle(inner, WithReseed(func(context.Context, core.Harness) error {
		hooked = true
		return nil
	}))
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	h := &fakeHarness{}
	conf, err := o.Confirm(t.Context(), h, core.PoC{})
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Fatalf("verdict = %q, want confirmed", conf.Verdict)
	}
	if inner.resetsAtCheck != 1 || inner.seeds != 1 || !hooked {
		t.Errorf("want reset, inner reseed and hook before delegating: resets=%d seeds=%d hook=%v",
			inner.resetsAtCheck, inner.seeds, hooked)
	}
	if last := conf.Evidence[len(conf.Evidence)-1]; last.Kind != core.OracleReplay {
		t.Errorf("want a replay evidence entry, got %+v", conf.Evidence)
	}
}

func TestReplayUnconfirmedWhenInnerIs(t *testing.T) {
	o, err := NewReplayOracle(&stubOracle{verdict: core.VerdictUnconfirmed})
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	conf, err := o.Confirm(t.Context(), &fakeHarness{}, core.PoC{})
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed", conf.Verdict)
	}
}

// TestReplayIgnoresAgentChosenExpect is the regression for the replay bypass:
// an agent-chosen Expect string that any harmless page contains must not
// confirm. Replay delegates to the canary oracle, which only accepts tokens it
// minted itself.
func TestReplayIgnoresAgentChosenExpect(t *testing.T) {
	canary, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	o, err := NewReplayOracle(canary)
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	h := &fakeHarness{send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{Status: 200, Body: []byte("<html><title>Home</title></html>")}, nil
	}}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/"}}, Expect: []string{"<title>"}}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q: replay confirmed on an agent-chosen string", conf.Verdict)
	}
}

func TestReplayInfraErrorsPropagate(t *testing.T) {
	innerErr := errors.New("inner broke")
	o, err := NewReplayOracle(&stubOracle{confirmErr: innerErr})
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	if _, err := o.Confirm(t.Context(), &fakeHarness{}, core.PoC{}); !errors.Is(err, innerErr) {
		t.Fatalf("Confirm error = %v, want inner error", err)
	}

	reseedErr := errors.New("reseed failed")
	o2, err := NewReplayOracle(&stubOracle{verdict: core.VerdictConfirmed}, WithReseed(func(context.Context, core.Harness) error {
		return reseedErr
	}))
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	if _, err := o2.Confirm(t.Context(), &fakeHarness{}, core.PoC{}); !errors.Is(err, reseedErr) {
		t.Fatalf("Confirm error = %v, want reseed error", err)
	}
}

func TestReplayKindAndSeed(t *testing.T) {
	inner := &stubOracle{}
	o, err := NewReplayOracle(inner)
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	if o.Kind() != core.OracleReplay {
		t.Error("Kind() should be replay")
	}
	if _, err := o.Seed(t.Context(), &fakeHarness{}); err != nil || inner.seeds != 1 {
		t.Errorf("Seed should delegate to the inner oracle: seeds=%d err=%v", inner.seeds, err)
	}
}
