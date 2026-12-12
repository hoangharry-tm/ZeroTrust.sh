package oracle

import (
	"context"
	"fmt"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// ReplayOracle confirms a PoC by resetting the target to a clean, just-booted
// state, re-seeding, and replaying the request sequence. A finding that only
// reproduced because of state the attack phase happened to leave behind will not
// reproduce from a clean reset — so replay guards against state-dependent
// flukes.
//
// It confirms only when every signal the PoC declared in Expect surfaces in a
// response and was not merely reflected from one of the PoC's own requests. A
// PoC with no Expect signals gives replay nothing deterministic to verify, so it
// is left unconfirmed rather than guessed at.
type ReplayOracle struct {
	reseed func(ctx context.Context, h core.Harness) error
}

var _ core.Oracle = (*ReplayOracle)(nil)

// ReplayOption configures a [ReplayOracle].
type ReplayOption func(*ReplayOracle)

// WithReseed sets a hook run after the Reset and before the replay, to re-plant
// any server-side state the PoC depends on (typically the canaries, which the
// Reset discards). The pipeline wires this to re-run the relevant oracles' Seed.
func WithReseed(reseed func(ctx context.Context, h core.Harness) error) ReplayOption {
	return func(o *ReplayOracle) { o.reseed = reseed }
}

// NewReplayOracle builds a replay validator.
func NewReplayOracle(opts ...ReplayOption) *ReplayOracle {
	o := &ReplayOracle{}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// Kind identifies this as the replay oracle.
func (o *ReplayOracle) Kind() core.OracleKind { return core.OracleReplay }

// Seed plants nothing of its own; replay re-plants through the WithReseed hook
// when it resets.
func (o *ReplayOracle) Seed(_ context.Context, _ core.Harness) ([]core.Canary, error) {
	return nil, nil
}

// Confirm resets the target, re-seeds, replays the PoC, and confirms only if
// every Expect signal reproduces in a response (and was not reflected from a
// request). A reset, reseed or transport failure is returned as an error,
// distinct from an unconfirmed verdict.
func (o *ReplayOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	if len(poc.Expect) == 0 {
		// Nothing concrete to check for; replay cannot confirm by guesswork.
		return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
	}

	if err := h.Reset(ctx); err != nil {
		return core.Confirmation{}, fmt.Errorf("oracle: reset before replay: %w", err)
	}
	if o.reseed != nil {
		if err := o.reseed(ctx, h); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: re-seed before replay: %w", err)
		}
	}

	responses, err := fireRequests(ctx, h, poc.Requests)
	if err != nil {
		return core.Confirmation{}, err
	}

	evidence := make([]core.Evidence, 0, len(poc.Expect))
	for _, signal := range poc.Expect {
		if reflectedInAny(poc.Requests, signal) {
			// A reflected signal is not proof the effect reproduced, so replay
			// cannot deterministically confirm it.
			return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
		}
		idx := firstResponseWith(responses, signal)
		if idx < 0 {
			// A required effect did not reproduce on the clean target.
			return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
		}
		resp := responses[idx]
		evidence = append(evidence, core.Evidence{
			Kind:        core.OracleReplay,
			Description: fmt.Sprintf("signal %q reproduced on a freshly reset target in the response to PoC request %d", signal, idx),
			Request:     reqPtr(poc.Requests, idx),
			Response:    &resp,
			ProxyLogRef: proxyRefFor(ctx, h, signal),
		})
	}

	return core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: evidence}, nil
}
