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
// The one trap a canary must avoid is reflection. The Seed tokens are handed to
// the planner so it can aim an exploit at them, so a payload could send a token
// in its own request (encoded, if need be) and have the app echo it back.
// CanaryOracle defends in two layers: Confirm always re-plants fresh tokens the
// agent has never seen and checks only for those (the Seed tokens are never
// accepted as proof), and any token that appears in the PoC's own requests —
// literally or under a common encoding — is discounted.
type CanaryOracle struct {
	canaries []seededCanary
	reset    bool
}

var (
	_ core.Oracle   = (*CanaryOracle)(nil)
	_ selfResetting = (*CanaryOracle)(nil)
)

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

// WithoutReset makes Confirm skip its Reset and fire the PoC against the target
// as it stands. It still plants and checks fresh confirm-time tokens, so the
// plants must overwrite the previous value (FileCanary does; a CommandCanary
// should upsert) or a PoC may read the stale Seed token and go unconfirmed. Use
// it when a Reset would be more disruptive than the determinism it buys.
func WithoutReset() CanaryOption { return func(o *CanaryOracle) { o.reset = false } }

// resetsTarget reports whether Confirm resets the target itself.
func (o *CanaryOracle) resetsTarget() bool { return o.reset }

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
// response without having been reflected from one of the PoC's own requests.
//
// Before firing it plants a fresh set of tokens minted for this confirmation
// alone and checks only for those. The planner told the agent the Seed tokens,
// so a payload could smuggle one in — split into chunks, hex- or
// multiply-base64-encoded — and have the app reassemble and echo it; the
// confirm-time tokens were never shown to anyone, so they can only reach a
// response by the exploit actually reading the planted data. By default the
// target is reset first; WithoutReset skips only that Reset. The target is left
// holding the confirm-time tokens; the pipeline re-runs Seed after its next
// Reset.
//
// A malformed PoC is unconfirmed with a note; a reset, plant or transport
// failure is returned as an error, distinct from an unconfirmed verdict.
func (o *CanaryOracle) Confirm(ctx context.Context, h core.Harness, poc core.PoC) (core.Confirmation, error) {
	if len(poc.Requests) == 0 {
		return unconfirmed(core.OracleCanary, "PoC has no requests to fire"), nil
	}
	if note := checkRequests(h.BaseURL(), poc.Requests); note != "" {
		return unconfirmed(core.OracleCanary, note), nil
	}

	if o.reset {
		if err := h.Reset(ctx); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: reset before canary confirm: %w", err)
		}
	}
	active := make([]core.Canary, len(o.canaries))
	for i, sc := range o.canaries {
		token, err := randomToken()
		if err != nil {
			return core.Confirmation{}, err
		}
		if err := sc.plant(ctx, h, token); err != nil {
			return core.Confirmation{}, fmt.Errorf("oracle: plant confirm-time canary: %w", err)
		}
		active[i] = sc.canary
		active[i].Token = token
	}

	pre := proxyLen(ctx, h)
	responses, err := fireRequests(ctx, h, poc.Requests)
	if err != nil {
		return core.Confirmation{}, err
	}

	var evidence []core.Evidence
	for _, c := range active {
		if reflectedInAny(poc.Requests, c.Token) {
			// The payload sent the token in itself (possibly encoded); an echo
			// in the response proves nothing.
			continue
		}
		idx := firstResponseWith(responses, c.Token)
		if idx < 0 {
			continue
		}
		resp := responses[idx]
		req := reqPtr(poc.Requests, idx)
		evidence = append(evidence, core.Evidence{
			Kind:        core.OracleCanary,
			Description: fmt.Sprintf("canary planted as %s surfaced in the response to PoC request %d", c.Where, idx+1),
			Request:     req,
			Response:    &resp,
			ProxyLogRef: proxyRefFor(ctx, h, pre, c.Token, req),
		})
	}

	if len(evidence) == 0 {
		return unconfirmed(core.OracleCanary, "no planted canary surfaced in a PoC response"), nil
	}
	return core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: evidence}, nil
}
