package oracle

import (
	"context"
	"fmt"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// ReplayOracle confirms a PoC by resetting the target to a clean, just-booted
// state, re-seeding, and then asking a deterministic inner oracle (canary, OOB,
// browser) to confirm against that clean target. A finding that only
// reproduced because of state the attack phase happened to leave behind will
// not reproduce here, so replay guards against state-dependent flukes.
//
// Replay deliberately has no detection logic of its own. In particular it never
// looks at poc.Expect: that field is agent-written, and confirming on "this
// string appeared in a response" would let the agent pick any string a harmless
// page already contains. What counts as the effect is decided entirely by the
// inner oracle's own unforgeable signal.
type ReplayOracle struct {
	inner  core.Oracle
	reseed func(ctx context.Context, h core.Harness) error
}

var _ core.Oracle = (*ReplayOracle)(nil)

// ReplayOption configures a [ReplayOracle].
type ReplayOption func(*ReplayOracle)

// WithReseed adds a hook run after the inner oracle's own Seed, to re-plant
// other server-side state the PoC depends on (for example another oracle's
// canaries), since the Reset discards it.
func WithReseed(reseed func(ctx context.Context, h core.Harness) error) ReplayOption {
	return func(o *ReplayOracle) { o.reseed = reseed }
}

// NewReplayOracle wraps inner in a replay validator. inner is required.
func NewReplayOracle(inner core.Oracle, opts ...ReplayOption) (*ReplayOracle, error) {
	if inner == nil {
		return nil, fmt.Errorf("oracle: replay oracle needs an inner oracle")
	}
	o := &ReplayOracle{inner: inner}
	for _, opt := range opts {
		opt(o)
	}
	return o, nil
}

// Kind identifies this as the replay oracle.
func (o *ReplayOracle) Kind() core.OracleKind { return core.OracleReplay }

// Seed delegates to the inner oracle, so a replay-wrapped oracle is seeded even
// when it is not registered on its own. Seeding is idempotent, so registering
// both is harmless.
func (o *ReplayOracle) Seed(ctx context.Context, h core.Harness) ([]core.Canary, error) {
	return o.inner.Seed(ctx, h)
}

// Confirm resets the target, re-seeds the inner oracle (and runs any WithReseed
// hook), then delegates to the inner oracle's Confirm. It confirms only if the
// inner oracle does. A reset, reseed or inner infrastructure failure is returned
// as an error, distinct from an unconfirmed verdict.
func (o *ReplayOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	if err := h.Reset(ctx); err != nil {
		return core.Confirmation{}, fmt.Errorf("oracle: reset before replay: %w", err)
	}
	if _, err := o.inner.Seed(ctx, h); err != nil {
		return core.Confirmation{}, fmt.Errorf("oracle: re-seed %s oracle before replay: %w", o.inner.Kind(), err)
	}
	if o.reseed != nil {
		if err := o.reseed(ctx, h); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: re-seed before replay: %w", err)
		}
	}

	conf, err := o.inner.Confirm(ctx, h, poc)
	if err != nil {
		return core.Confirmation{}, err
	}
	if conf.Verdict != core.VerdictConfirmed {
		return core.Confirmation{
			Verdict: core.VerdictUnconfirmed,
			Evidence: append(conf.Evidence, core.Evidence{
				Kind:        core.OracleReplay,
				Description: fmt.Sprintf("unconfirmed: the %s oracle did not reproduce the effect on a freshly reset target", o.inner.Kind()),
			}),
		}, nil
	}
	return core.Confirmation{
		Verdict: core.VerdictConfirmed,
		Evidence: append(conf.Evidence, core.Evidence{
			Kind:        core.OracleReplay,
			Description: fmt.Sprintf("reproduced on a freshly reset and re-seeded target, confirmed by the %s oracle", o.inner.Kind()),
		}),
	}, nil
}
