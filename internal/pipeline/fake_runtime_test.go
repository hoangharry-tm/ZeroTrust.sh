package pipeline

import (
	"context"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// fakeRuntime is a scripted Runtime for the pipeline stage-logic tests. It
// records the lifecycle calls so a test can assert ordering and that teardown
// always runs, and returns scripted outcomes for each stage.
type fakeRuntime struct {
	bootErr   error
	recon     core.ContextPack
	reconErr  error
	oracles   Oracles
	seedErr   error
	attackRes agent.Result
	attackErr error
	stopErr   error
	meta      Meta
	proxyPath string
	proxyErr  error
	harness   core.Harness

	// recorded
	events            []string
	bootCalls         int
	reconCalls        int
	seedCalls         int
	attackCalls       int
	stopAttackerCalls int
	teardownCalls     int
}

func (r *fakeRuntime) Boot(ctx context.Context) error {
	r.bootCalls++
	r.events = append(r.events, "boot")
	if r.bootErr != nil {
		return r.bootErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (r *fakeRuntime) Recon(_ context.Context) (core.ContextPack, error) {
	r.reconCalls++
	r.events = append(r.events, "recon")
	return r.recon, r.reconErr
}

func (r *fakeRuntime) SeedOracles(_ context.Context) (Oracles, error) {
	r.seedCalls++
	r.events = append(r.events, "seed")
	return r.oracles, r.seedErr
}

func (r *fakeRuntime) Attack(_ context.Context, _ core.ContextPack, _ Oracles) (agent.Result, error) {
	r.attackCalls++
	r.events = append(r.events, "attack")
	return r.attackRes, r.attackErr
}

func (r *fakeRuntime) StopAttacker(_ context.Context) error {
	r.stopAttackerCalls++
	r.events = append(r.events, "stop")
	return r.stopErr
}

func (r *fakeRuntime) Harness() core.Harness { return r.harness }

func (r *fakeRuntime) ProxyLogPath(_ context.Context) (string, error) {
	return r.proxyPath, r.proxyErr
}

func (r *fakeRuntime) Meta() Meta { return r.meta }

func (r *fakeRuntime) Teardown(_ context.Context) error {
	r.teardownCalls++
	r.events = append(r.events, "teardown")
	return nil
}

// oracleStep scripts one Confirm call's outcome.
type oracleStep struct {
	verdict core.Verdict
	err     error
}

// fakeOracle is a scripted core.Oracle for the confirm-stage tests. Each Confirm
// consumes the next step (the last repeats), so a test can make one oracle error
// on the first candidate and confirm on the next.
type fakeOracle struct {
	kind  core.OracleKind
	steps []oracleStep
	calls int
}

func (o *fakeOracle) Kind() core.OracleKind { return o.kind }

func (o *fakeOracle) Seed(context.Context, core.Harness) ([]core.Canary, error) { return nil, nil }

func (o *fakeOracle) Confirm(_ context.Context, _ core.Harness, _ core.PoC) (core.Confirmation, error) {
	i := o.calls
	o.calls++
	step := oracleStep{verdict: core.VerdictUnconfirmed}
	if len(o.steps) > 0 {
		if i >= len(o.steps) {
			i = len(o.steps) - 1
		}
		step = o.steps[i]
	}
	if step.err != nil {
		return core.Confirmation{}, step.err
	}
	return core.Confirmation{
		Verdict:  step.verdict,
		Evidence: []core.Evidence{{Kind: o.kind, Description: "fake " + string(o.kind)}},
	}, nil
}

// candidate builds a candidate finding of a class with a minimal PoC.
func candidate(class core.VulnClass, title string) core.Finding {
	return core.Finding{
		Class:    class,
		Title:    title,
		Severity: core.SeverityHigh,
		PoC:      core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/x"}}},
	}
}
