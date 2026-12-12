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
//
// Each Confirm resets the target exactly once, and re-seeding always happens
// after that Reset, so nothing it re-plants is wiped before the inner oracle
// looks. When the inner oracle resets the target itself (canary by default,
// OOB), replay does not reset again; it hands the inner oracle a harness whose
// Reset re-seeds right after the real one.
type ReplayOracle struct {
	inner  core.Oracle
	reseed func(ctx context.Context, h core.Harness) error
}

var _ core.Oracle = (*ReplayOracle)(nil)

// selfResetting is implemented by oracles whose Confirm resets the target
// itself, so a wrapper must not reset it again.
type selfResetting interface {
	resetsTarget() bool
}

// reseedingHarness is a Harness whose Reset re-runs the reseed function right
// after the real Reset, so state re-planted for a replay survives an inner
// oracle that resets the target itself.
type reseedingHarness struct {
	core.Harness
	reseed func(ctx context.Context) error
}

var _ core.Harness = reseedingHarness{}

// Reset resets the target, then re-seeds it.
func (r reseedingHarness) Reset(ctx context.Context) error {
	if err := r.Harness.Reset(ctx); err != nil {
		return err
	}
	if err := r.reseed(ctx); err != nil {
		return fmt.Errorf("oracle: re-seed after reset: %w", err)
	}
	return nil
}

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

// Confirm resets the target once, re-seeds the inner oracle (and runs any
// WithReseed hook) after that Reset, then delegates to the inner oracle's
// Confirm. It confirms only if the inner oracle does. A reset, reseed or inner
// infrastructure failure is returned as an error, distinct from an unconfirmed
// verdict.
func (o *ReplayOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	rh := reseedingHarness{Harness: h, reseed: func(ctx context.Context) error {
		if _, err := o.inner.Seed(ctx, h); err != nil {
			return fmt.Errorf("re-seed %s oracle: %w", o.inner.Kind(), err)
		}
		if o.reseed != nil {
			return o.reseed(ctx, h)
		}
		return nil
	}}
	if sr, ok := o.inner.(selfResetting); !ok || !sr.resetsTarget() {
		if err := rh.Reset(ctx); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: reset before replay: %w", err)
		}
	}

	conf, err := o.inner.Confirm(ctx, rh, poc)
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
