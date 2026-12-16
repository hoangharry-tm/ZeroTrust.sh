package pipeline

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// fakeRuntime is a scripted Runtime for the pipeline stage-logic tests. It
// records the lifecycle calls so a test can assert ordering and that teardown
// always runs, and returns scripted outcomes for each stage.
type fakeRuntime struct {
	bootErr     error
	recon       core.ContextPack
	reconErr    error
	oracles     Oracles
	seedErr     error
	attackRes   agent.Result
	attackErr   error
	stopErr     error
	meta        Meta
	proxyPath   string
	proxyErr    error
	teardownErr error
	harness     core.Harness

	// optional hooks, run inside the matching call
	onAttack   func(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error)
	onProxyLog func(ctx context.Context)
	onTeardown func(ctx context.Context)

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

func (r *fakeRuntime) Attack(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error) {
	r.attackCalls++
	r.events = append(r.events, "attack")
	if r.onAttack != nil {
		return r.onAttack(ctx, pack, o)
	}
	return r.attackRes, r.attackErr
}

func (r *fakeRuntime) StopAttacker(_ context.Context) error {
	r.stopAttackerCalls++
	r.events = append(r.events, "stop")
	return r.stopErr
}

func (r *fakeRuntime) Harness() core.Harness { return r.harness }

func (r *fakeRuntime) ProxyLogPath(ctx context.Context) (string, error) {
	r.events = append(r.events, "proxylog")
	if r.onProxyLog != nil {
		r.onProxyLog(ctx)
	}
	return r.proxyPath, r.proxyErr
}

func (r *fakeRuntime) Meta() Meta { return r.meta }

func (r *fakeRuntime) Teardown(ctx context.Context) error {
	r.teardownCalls++
	r.events = append(r.events, "teardown")
	if r.onTeardown != nil {
		r.onTeardown(ctx)
	}
	return r.teardownErr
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

	// events, when set, gets "confirm:<kind>" appended on every Confirm, so a
	// test can order confirmations against the runtime's lifecycle calls.
	events *[]string
	// harnesses records the harness each Confirm received.
	harnesses []core.Harness
}

func (o *fakeOracle) Kind() core.OracleKind { return o.kind }

func (o *fakeOracle) Seed(context.Context, core.Harness) ([]core.Canary, error) { return nil, nil }

func (o *fakeOracle) Confirm(_ context.Context, h core.Harness, _ core.PoC) (core.Confirmation, error) {
	i := o.calls
	o.calls++
	o.harnesses = append(o.harnesses, h)
	if o.events != nil {
		*o.events = append(*o.events, "confirm:"+string(o.kind))
	}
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

// fakeHarness is a scripted core.Harness (and OOB sink and browser host) for
// tests that need a real oracle or the real engine to run without Docker. It
// simulates a target that calls back to the OOB sink whenever a request it is
// sent carries a callback URL, and records every Reset, Send and ExecService.
type fakeHarness struct {
	mu           sync.Mutex
	base         string
	oobBase      string
	resets       int
	sends        []core.HTTPRequest
	execs        map[string]int // service -> ExecService calls
	records      []core.OOBRecord
	sendErr      error
	execErr      error
	execExits    int
	resetErrs    []error              // consumed one per Reset call; nil entries succeed
	proxyEntries []core.ProxyLogEntry // returned by ProxyLog; defaults to one entry
	proxyErr     error                // when set, ProxyLog returns it
}

var (
	_ core.Harness     = (*fakeHarness)(nil)
	_ core.OOBSink     = (*fakeHarness)(nil)
	_ core.BrowserHost = (*fakeHarness)(nil)
)

func newFakeHarness() *fakeHarness {
	return &fakeHarness{
		base:    "http://zt-target:8080",
		oobBase: "http://zt-oob:8080",
		execs:   map[string]int{},
		// A booted sandbox whose attack sent at least one request: the default
		// so a test that only needs a harness is not treated as zero-traffic.
		// The zero-attack-traffic tests set this to nil.
		proxyEntries: []core.ProxyLogEntry{{ID: "p1"}},
	}
}

func (h *fakeHarness) Boot(context.Context) error { return nil }
func (h *fakeHarness) BaseURL() string            { return h.base }

func (h *fakeHarness) Send(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sendErr != nil {
		return core.HTTPResponse{}, h.sendErr
	}
	h.sends = append(h.sends, req)
	// A vulnerable target: fetch any callback URL found in the request.
	if i := strings.Index(req.URL, h.oobBase+"/"); i >= 0 {
		rest := req.URL[i+len(h.oobBase)+1:]
		if j := strings.IndexAny(rest, "&?#/"); j >= 0 {
			rest = rest[:j]
		}
		h.records = append(h.records, core.OOBRecord{
			Seq: uint64(len(h.records) + 1), Protocol: "http", Method: "GET", URI: "/" + rest, Host: "zt-oob:8080",
		})
	}
	return core.HTTPResponse{Status: 200}, nil
}

func (h *fakeHarness) Exec(context.Context, core.ExecRequest) (core.ExecResult, error) {
	return core.ExecResult{}, nil
}

func (h *fakeHarness) Reset(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.resets++
	if len(h.resetErrs) > 0 {
		err := h.resetErrs[0]
		h.resetErrs = h.resetErrs[1:]
		return err
	}
	return nil
}

func (h *fakeHarness) Teardown(context.Context) error { return nil }

func (h *fakeHarness) ProxyLog(context.Context) ([]core.ProxyLogEntry, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proxyErr != nil {
		return nil, h.proxyErr
	}
	return append([]core.ProxyLogEntry(nil), h.proxyEntries...), nil
}

func (h *fakeHarness) ExecService(_ context.Context, service string, _ core.ExecRequest) (core.ExecResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.execs[service]++
	if h.execErr != nil {
		return core.ExecResult{}, h.execErr
	}
	return core.ExecResult{ExitCode: h.execExits}, nil
}

func (h *fakeHarness) OOBCallbackBase() string { return h.oobBase }

func (h *fakeHarness) OOBRecords(context.Context) ([]core.OOBRecord, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.OOBRecord(nil), h.records...), nil
}

func (h *fakeHarness) DialBrowser(context.Context) (net.Conn, error) {
	return nil, errors.New("fakeHarness: no browser")
}

func (h *fakeHarness) counts() (resets int, execs map[string]int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make(map[string]int, len(h.execs))
	for k, v := range h.execs {
		cp[k] = v
	}
	return h.resets, cp
}
