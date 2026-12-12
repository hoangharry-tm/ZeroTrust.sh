package oracle

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// stubOracle is an inner oracle that records, against the fake harness's reset
// counter, when it was seeded and when it judged the PoC.
type stubOracle struct {
	fh            *fakeHarness
	selfReset     bool
	verdict       core.Verdict
	confirmErr    error
	seedAtResets  []int
	resetsAtCheck int
}

func (s *stubOracle) Kind() core.OracleKind { return core.OracleCanary }
func (s *stubOracle) resetsTarget() bool    { return s.selfReset }

func (s *stubOracle) Seed(context.Context, core.Harness) ([]core.Canary, error) {
	s.seedAtResets = append(s.seedAtResets, s.fh.resetCount())
	return nil, nil
}

func (s *stubOracle) Confirm(ctx context.Context, h core.Harness, _ core.PoC) (core.Confirmation, error) {
	if s.selfReset {
		if err := h.Reset(ctx); err != nil {
			return core.Confirmation{}, err
		}
	}
	s.resetsAtCheck = s.fh.resetCount()
	if s.confirmErr != nil {
		return core.Confirmation{}, s.confirmErr
	}
	return core.Confirmation{Verdict: s.verdict}, nil
}

// hookRecorder is a WithReseed hook that records the reset count it ran at.
func hookRecorder(fh *fakeHarness, at *[]int) func(context.Context, core.Harness) error {
	return func(context.Context, core.Harness) error {
		*at = append(*at, fh.resetCount())
		return nil
	}
}

func TestNewReplayOracleNeedsInner(t *testing.T) {
	if _, err := NewReplayOracle(nil); err == nil {
		t.Fatal("want error for a replay oracle with no inner oracle")
	}
}

func TestReplayResetsOnceAndReseedsAfter(t *testing.T) {
	for _, selfReset := range []bool{false, true} {
		fh := &fakeHarness{}
		inner := &stubOracle{fh: fh, selfReset: selfReset, verdict: core.VerdictConfirmed}
		var hookAt []int
		o, err := NewReplayOracle(inner, WithReseed(hookRecorder(fh, &hookAt)))
		if err != nil {
			t.Fatalf("NewReplayOracle: %v", err)
		}
		conf, err := o.Confirm(t.Context(), fh, core.PoC{})
		if err != nil {
			t.Fatalf("selfReset=%v: Confirm: %v", selfReset, err)
		}
		if conf.Verdict != core.VerdictConfirmed {
			t.Fatalf("selfReset=%v: verdict = %q", selfReset, conf.Verdict)
		}
		if fh.resetCount() != 1 {
			t.Errorf("selfReset=%v: resets = %d, want exactly 1", selfReset, fh.resetCount())
		}
		if len(inner.seedAtResets) != 1 || inner.seedAtResets[0] != 1 || len(hookAt) != 1 || hookAt[0] != 1 {
			t.Errorf("selfReset=%v: reseed must run once, after the reset: seed=%v hook=%v",
				selfReset, inner.seedAtResets, hookAt)
		}
		if inner.resetsAtCheck != 1 {
			t.Errorf("selfReset=%v: inner judged at reset %d, want 1", selfReset, inner.resetsAtCheck)
		}
		if last := conf.Evidence[len(conf.Evidence)-1]; last.Kind != core.OracleReplay {
			t.Errorf("want a replay evidence entry, got %+v", conf.Evidence)
		}
	}
}

func TestReplayAroundCanaryResetsOnceAndKeepsReseed(t *testing.T) {
	canary, err := NewCanaryOracle([]CanaryPlant{FileCanary("web", "/flag")})
	if err != nil {
		t.Fatalf("NewCanaryOracle: %v", err)
	}
	ft := &flagTarget{}
	h := ft.harness()
	var hookAt []int
	o, err := NewReplayOracle(canary, WithReseed(hookRecorder(h, &hookAt)))
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/download?file=../flag"}}}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Fatalf("verdict = %q: %+v", conf.Verdict, conf.Evidence)
	}
	if h.resetCount() != 1 || len(hookAt) != 1 || hookAt[0] != 1 {
		t.Fatalf("resets = %d, hook ran at %v; want one reset with the reseed after it", h.resetCount(), hookAt)
	}
}

func TestReplayAroundOOBResetsOnce(t *testing.T) {
	l := startListener(t, WithTrustedTopology())
	inner := NewOOBOracle(l, WithWait(2*time.Second), WithPollInterval(10*time.Millisecond))
	agentTok, err := l.NewToken(t.Context())
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	h, _ := ssrfTarget(t, false)
	var hookAt []int
	o, err := NewReplayOracle(inner, WithReseed(hookRecorder(h, &hookAt)))
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?u=" + url.QueryEscape(l.HTTPBase()+"/"+agentTok.Token)}},
		Expect:   []string{agentTok.Token},
	}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Fatalf("verdict = %q: %+v", conf.Verdict, conf.Evidence)
	}
	if h.resetCount() != 1 || len(hookAt) != 1 || hookAt[0] != 1 {
		t.Fatalf("resets = %d, hook ran at %v; want one reset with the reseed after it", h.resetCount(), hookAt)
	}
}

func TestReplayUnconfirmedWhenInnerIs(t *testing.T) {
	fh := &fakeHarness{}
	o, err := NewReplayOracle(&stubOracle{fh: fh, verdict: core.VerdictUnconfirmed})
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	conf, err := o.Confirm(t.Context(), fh, core.PoC{})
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
	fh := &fakeHarness{}
	o, err := NewReplayOracle(&stubOracle{fh: fh, confirmErr: innerErr})
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	if _, err := o.Confirm(t.Context(), fh, core.PoC{}); !errors.Is(err, innerErr) {
		t.Fatalf("Confirm error = %v, want inner error", err)
	}

	reseedErr := errors.New("reseed failed")
	for _, selfReset := range []bool{false, true} {
		fh := &fakeHarness{}
		o, err := NewReplayOracle(&stubOracle{fh: fh, selfReset: selfReset, verdict: core.VerdictConfirmed},
			WithReseed(func(context.Context, core.Harness) error { return reseedErr }))
		if err != nil {
			t.Fatalf("NewReplayOracle: %v", err)
		}
		if _, err := o.Confirm(t.Context(), fh, core.PoC{}); !errors.Is(err, reseedErr) {
			t.Fatalf("selfReset=%v: Confirm error = %v, want reseed error", selfReset, err)
		}
	}
}

func TestReplayKindAndSeed(t *testing.T) {
	fh := &fakeHarness{}
	inner := &stubOracle{fh: fh}
	o, err := NewReplayOracle(inner)
	if err != nil {
		t.Fatalf("NewReplayOracle: %v", err)
	}
	if o.Kind() != core.OracleReplay {
		t.Error("Kind() should be replay")
	}
	if _, err := o.Seed(t.Context(), fh); err != nil || len(inner.seedAtResets) != 1 {
		t.Errorf("Seed should delegate to the inner oracle: seeds=%v err=%v", inner.seedAtResets, err)
	}
}
