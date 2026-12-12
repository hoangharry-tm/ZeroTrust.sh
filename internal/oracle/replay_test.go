package oracle

import (
	"context"
	"errors"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func TestReplayConfirmsReproducibleEffect(t *testing.T) {
	const token = "canary-abc123"
	var reseeded bool
	o := NewReplayOracle(WithReseed(func(context.Context, core.Harness) error {
		reseeded = true
		return nil
	}))
	h := &fakeHarness{send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{Status: 200, Body: []byte("value=" + token)}, nil
	}}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/item/1"}},
		Expect:   []string{token},
	}

	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Fatalf("verdict = %q, want confirmed", conf.Verdict)
	}
	if h.resetCount() != 1 {
		t.Errorf("resets = %d, want 1", h.resetCount())
	}
	if !reseeded {
		t.Error("reseed hook was not run")
	}
	if len(conf.Evidence) != 1 || conf.Evidence[0].ProxyLogRef == "" {
		t.Errorf("evidence should cite a proxy log entry: %+v", conf.Evidence)
	}
}

func TestReplayUnconfirmedWhenEffectDoesNotReproduce(t *testing.T) {
	o := NewReplayOracle()
	h := &fakeHarness{send: func(context.Context, core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{Status: 404, Body: []byte("gone")}, nil
	}}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "GET", URL: "/item/1"}},
		Expect:   []string{"canary-xyz"},
	}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed", conf.Verdict)
	}
}

func TestReplayUnconfirmedWithoutExpect(t *testing.T) {
	o := NewReplayOracle()
	h := &fakeHarness{}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/x"}}}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed", conf.Verdict)
	}
	// With nothing to verify it must not even reset.
	if h.resetCount() != 0 {
		t.Errorf("resets = %d, want 0 for an empty Expect", h.resetCount())
	}
}

func TestReplayRejectsReflectedSignal(t *testing.T) {
	const token = "sig-123"
	o := NewReplayOracle()
	h := &fakeHarness{send: func(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
		return core.HTTPResponse{Status: 200, Body: req.Body}, nil
	}}
	poc := core.PoC{
		Requests: []core.HTTPRequest{{Method: "POST", URL: "/echo", Body: []byte(token)}},
		Expect:   []string{token},
	}
	conf, err := o.Confirm(t.Context(), h, poc)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed (reflected signal is not proof)", conf.Verdict)
	}
}

func TestReplayReseedErrorIsInfra(t *testing.T) {
	reseedErr := errors.New("reseed failed")
	o := NewReplayOracle(WithReseed(func(context.Context, core.Harness) error {
		return reseedErr
	}))
	h := &fakeHarness{}
	poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/x"}}, Expect: []string{"t"}}
	if _, err := o.Confirm(t.Context(), h, poc); !errors.Is(err, reseedErr) {
		t.Fatalf("Confirm error = %v, want it to wrap the reseed error", err)
	}
}

func TestReplayKind(t *testing.T) {
	if NewReplayOracle().Kind() != core.OracleReplay {
		t.Error("Kind() should be replay")
	}
}
