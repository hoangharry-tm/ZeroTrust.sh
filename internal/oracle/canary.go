package oracle

import (
	"context"
	"fmt"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// CanaryOracle confirms an exploit by planting per-run random secrets inside the
// target before the attack and then checking that firing the PoC makes one of
// those secrets surface in a response. Because a token is unguessable and exists
// only because the oracle planted it server-side, observing it in a response is
// unforgeable proof the exploit reached real data — the oracle never takes the
// agent's word for it.
//
// The one trap a canary must avoid is reflection. The planter tokens are handed
// to the planner so it can aim an exploit at them, so a payload could simply
// send a token in its own request and have the app echo it back. CanaryOracle
// defends against that by discounting any token that appears in the PoC's own
// requests: a token counts only when it surfaces in a response without having
// been sent in.
type CanaryOracle struct {
	canaries []seededCanary
	reset    bool
}

var _ core.Oracle = (*CanaryOracle)(nil)

type seededCanary struct {
	canary core.Canary
	plant  func(ctx context.Context, h core.Harness, token string) error
}

// CanaryPlant describes one secret to plant inside a target service container,
// together with a human note on where it lives. Build one with [FileCanary] or
// [CommandCanary]; the oracle assigns each plant a fresh random token at
// construction time.
type CanaryPlant struct {
	where string
	seed  func(ctx context.Context, h core.Harness, token string) error
}

// CanaryOption configures a [CanaryOracle].
type CanaryOption func(*CanaryOracle)

// WithoutReset makes Confirm fire the PoC against the target as it stands
// instead of resetting and re-seeding first. Use it when a Reset would be more
// disruptive than the determinism it buys; by default Confirm resets so it runs
// against a clean, freshly-seeded target.
func WithoutReset() CanaryOption { return func(o *CanaryOracle) { o.reset = false } }

// NewCanaryOracle builds a canary oracle that plants the given canaries. Each
// plant is assigned a fresh random token once, here, so Seed is idempotent (the
// pipeline re-seeds after every Reset and must get the same tokens) and no two
// runs share a secret. It needs at least one plant.
func NewCanaryOracle(plants []CanaryPlant, opts ...CanaryOption) (*CanaryOracle, error) {
	if len(plants) == 0 {
		return nil, fmt.Errorf("oracle: canary oracle needs at least one plant")
	}
	o := &CanaryOracle{reset: true}
	for _, p := range plants {
		token, err := randomToken()
		if err != nil {
			return nil, err
		}
		o.canaries = append(o.canaries, seededCanary{
			canary: core.Canary{Kind: core.OracleCanary, Token: token, Where: p.where},
			plant:  p.seed,
		})
	}
	for _, opt := range opts {
		opt(o)
	}
	return o, nil
}

// FileCanary plants the token as the sole contents of a file inside the named
// compose service. The token is delivered on stdin (via tee), never on the
// command line, so a shell cannot re-interpret it.
func FileCanary(service, path string) CanaryPlant {
	return CanaryPlant{
		where: fmt.Sprintf("file %q in service %q", path, service),
		seed: func(ctx context.Context, h core.Harness, token string) error {
			return execServiceOK(ctx, h, service, core.ExecRequest{
				Argv:  []string{"tee", path},
				Stdin: []byte(token),
			})
		},
	}
}

// CommandCanary plants the token with a caller-supplied command, for secrets
// that are not files (a DB row, an admin object, a cache entry). build receives
// the token and returns the exact [core.ExecRequest] to run inside the named
// service; prefer passing the token on stdin or as a bound parameter over
// concatenating it into a shell string. where is a human note recorded on the
// resulting canary.
func CommandCanary(where, service string, build func(token string) core.ExecRequest) CanaryPlant {
	return CanaryPlant{
		where: where,
		seed: func(ctx context.Context, h core.Harness, token string) error {
			return execServiceOK(ctx, h, service, build(token))
		},
	}
}

// execServiceOK runs a seeding command inside a service and turns a non-zero
// exit into an error, so a silently-failed plant cannot leave the oracle
// confirming against a secret that was never written.
func execServiceOK(ctx context.Context, h core.Harness, service string, req core.ExecRequest) error {
	res, err := h.ExecService(ctx, service, req)
	if err != nil {
		return fmt.Errorf("oracle: exec in service %q: %w", service, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("oracle: seeding service %q exited %d: %s", service, res.ExitCode, snippet(res.Stderr))
	}
	return nil
}

// Kind identifies this as the canary oracle.
func (o *CanaryOracle) Kind() core.OracleKind { return core.OracleCanary }

// Seed plants every canary and returns them so the planner can hint the agent at
// what to exfiltrate. It is idempotent: the tokens were fixed at construction,
// so re-seeding after a Reset re-plants the same values.
func (o *CanaryOracle) Seed(ctx context.Context, h core.Harness) ([]core.Canary, error) {
	out := make([]core.Canary, 0, len(o.canaries))
	for _, sc := range o.canaries {
		if err := sc.plant(ctx, h, sc.canary.Token); err != nil {
			return nil, err
		}
		out = append(out, sc.canary)
	}
	return out, nil
}

// Confirm fires the PoC and confirms only if a planted canary surfaces in a
// response without having been reflected from one of the PoC's own requests. By
// default it first resets and re-seeds so the check runs against a clean,
// freshly-planted target. A transport or reset failure is returned as an error,
// distinct from an unconfirmed verdict.
func (o *CanaryOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	if o.reset {
		if err := h.Reset(ctx); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: reset before canary confirm: %w", err)
		}
		if _, err := o.Seed(ctx, h); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: re-seed canaries after reset: %w", err)
		}
	}

	responses, err := fireRequests(ctx, h, poc.Requests)
	if err != nil {
		return core.Confirmation{}, err
	}

	var evidence []core.Evidence
	for _, sc := range o.canaries {
		token := sc.canary.Token
		if reflectedInAny(poc.Requests, token) {
			// The payload sent the token in itself; an echo in the response
			// proves nothing. Discount it rather than trust a reflection.
			continue
		}
		idx := firstResponseWith(responses, token)
		if idx < 0 {
			continue
		}
		resp := responses[idx]
		evidence = append(evidence, core.Evidence{
			Kind:        core.OracleCanary,
			Description: fmt.Sprintf("canary planted as %s surfaced in the response to PoC request %d", sc.canary.Where, idx),
			Request:     reqPtr(poc.Requests, idx),
			Response:    &resp,
			ProxyLogRef: proxyRefFor(ctx, h, token),
		})
	}

	if len(evidence) == 0 {
		return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
	}
	return core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: evidence}, nil
}
