package pipeline

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/oracle"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/recon"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/sandbox"
	"google.golang.org/adk/v2/model"
)

// dockerRuntime is the production Runtime: a real sandbox plus the real oracle
// and agent constructors. It is deliberately thin — the stage sequencing lives
// in runWith; this type only builds and holds the concrete objects.
type dockerRuntime struct {
	cfg    Config
	spec   parsedHarness
	sb     *sandbox.Sandbox
	oh     core.Harness
	recon  *recon.Builder
	logger *slog.Logger
}

var _ Runtime = (*dockerRuntime)(nil)

// newDockerRuntime builds the production runtime: it constructs the sandbox from
// the config and resolved entrypoint and a recon builder pinned to the
// preflight scanner paths. It does not contact Docker (Boot does).
func newDockerRuntime(cfg Config, spec parsedHarness) (*dockerRuntime, error) {
	sbCfg := sandbox.Config{
		Target:       cfg.Target,
		RunID:        cfg.RunID,
		EntryService: spec.entryService,
		EntryPort:    spec.entryPort,
		AddCaps:      spec.capGrants,
		BootTimeout:  cfg.BootTimeout,
		Logger:       cfg.Logger,
	}
	sb, err := sandbox.New(sbCfg)
	if err != nil {
		return nil, fmt.Errorf("pipeline: build sandbox: %w", err)
	}
	return &dockerRuntime{
		cfg:    cfg,
		spec:   spec,
		sb:     sb,
		oh:     sb.OracleHarness(),
		recon:  recon.New(recon.ToolPaths(cfg.ToolPaths)),
		logger: cfg.Logger,
	}, nil
}

func (r *dockerRuntime) Boot(ctx context.Context) error { return r.sb.Boot(ctx) }

func (r *dockerRuntime) Recon(ctx context.Context) (core.ContextPack, error) {
	return r.recon.Build(ctx, r.cfg.Target, r.cfg.ContextMode)
}

func (r *dockerRuntime) Harness() core.Harness { return r.oh }

func (r *dockerRuntime) Meta() Meta {
	svc, port := r.sb.Entry()
	return Meta{
		EntryService:  svc,
		EntryPort:     port,
		SafetyChanges: r.sb.Changes(),
		CapGrants:     r.sb.CapGrants(),
		BaseURL:       r.sb.BaseURL(),
	}
}

// StopAttacker ends the agent's influence through the sandbox. An error
// wrapping sandbox.ErrOOBSinkDown means only the OOB sink is lost; any other
// error leaves the oracle path refusing with sandbox.ErrOracleNotReady.
func (r *dockerRuntime) StopAttacker(ctx context.Context) error { return r.sb.StopAttacker(ctx) }

func (r *dockerRuntime) Teardown(ctx context.Context) error { return r.sb.Teardown(ctx) }

// ProxyLogPath forces a fresh proxy-log snapshot and returns its on-disk path
// in the sandbox state dir, so the report can copy it.
func (r *dockerRuntime) ProxyLogPath(ctx context.Context) (string, error) {
	if _, err := r.sb.ProxyLog(ctx); err != nil {
		return "", err
	}
	dir := r.sb.StateDir()
	if dir == "" {
		return "", nil
	}
	return filepath.Join(dir, "proxy.jsonl"), nil
}

// SeedOracles builds and seeds the oracle set against the booted sandbox: the
// sandbox is the OOB sink and the browser host, and every seed goes through
// the oracle harness.
func (r *dockerRuntime) SeedOracles(ctx context.Context) (Oracles, error) {
	return buildOracles(ctx, oracleDeps{sink: r.sb, host: r.sb, harness: r.oh}, r.spec)
}

// oracleDeps is what buildOracles needs from the sandbox, as interfaces so the
// wiring is unit-testable without Docker.
type oracleDeps struct {
	sink    core.OOBSink
	host    core.BrowserHost
	harness core.Harness // the oracle harness; never the agent-facing sandbox
}

// buildOracles builds the OOB, browser and (when the spec plants any) canary
// oracles, wraps each in a replay validator, and seeds them all through the
// oracle harness. Missing canaries, and every degradation the spec carries
// (such as an unverified victim login), make the result Partial.
//
// Re-seeding after a confirmation's Reset happens exactly once per oracle:
// the replay wrapper re-seeds its own inner oracle, and its WithReseed hook
// re-seeds every other one. The OOB oracle gets no WithOOBReseed hook of its
// own, since it only ever confirms inside a replay wrapper whose harness
// already re-seeds on Reset; adding one would plant everything twice.
func buildOracles(ctx context.Context, d oracleDeps, spec parsedHarness) (Oracles, error) {
	out := Oracles{Confirmers: map[core.OracleKind]core.Oracle{}}
	out.Notes = append(out.Notes, spec.notes...)
	out.Partial = len(spec.notes) > 0

	// OOB: sink-backed, trusted topology (only target services can reach it).
	listener := oracle.NewListener(oracle.WithSink(d.sink), oracle.WithTrustedTopology())
	if err := listener.Start(ctx); err != nil {
		return Oracles{}, fmt.Errorf("start OOB listener: %w", err)
	}
	out.OOB = listener
	inner := []core.Oracle{oracle.NewOOBOracle(listener)}

	// Browser: one shared *Victim between the agent-facing browser and the
	// browser oracle, so both log in with the seeded password.
	browserOpts := []oracle.BrowserOption{oracle.WithBrowserHost(d.host)}
	if spec.victim != nil {
		browserOpts = append(browserOpts, oracle.WithVictim(spec.victim))
	}
	agentBrowser, err := oracle.NewBrowser(d.harness.BaseURL(), append(slices.Clone(browserOpts), oracle.WithLoginHarness(d.harness))...)
	if err != nil {
		return Oracles{}, fmt.Errorf("build victim browser: %w", err)
	}
	out.Browser = agentBrowser
	browserOracle, err := oracle.NewBrowserOracle(browserOpts...)
	if err != nil {
		return Oracles{}, fmt.Errorf("build browser oracle: %w", err)
	}
	inner = append(inner, browserOracle)

	// Canary: only when the spec declares plants.
	if len(spec.canaries) > 0 {
		canaryOracle, cerr := oracle.NewCanaryOracle(spec.canaries)
		if cerr != nil {
			return Oracles{}, fmt.Errorf("build canary oracle: %w", cerr)
		}
		inner = append(inner, canaryOracle)
	} else {
		out.Partial = true
		out.Notes = append(out.Notes, "no canaries configured: canary oracle not wired")
	}

	for _, o := range inner {
		ro, rerr := oracle.NewReplayOracle(o, oracle.WithReseed(reseedOthers(inner, o)))
		if rerr != nil {
			return Oracles{}, fmt.Errorf("wrap %s oracle in replay: %w", o.Kind(), rerr)
		}
		out.Confirmers[o.Kind()] = ro
	}

	// Seed every oracle through the oracle harness, collecting canaries.
	for _, o := range inner {
		cs, serr := o.Seed(ctx, d.harness)
		if serr != nil {
			return Oracles{}, fmt.Errorf("seed %s oracle: %w", o.Kind(), serr)
		}
		out.Canaries = append(out.Canaries, cs...)
	}
	return out, nil
}

// reseedOthers returns a replay reseed hook that re-seeds every oracle in all
// except self (the replay wrapper re-seeds self already).
func reseedOthers(all []core.Oracle, self core.Oracle) func(context.Context, core.Harness) error {
	return func(ctx context.Context, h core.Harness) error {
		for _, o := range all {
			if o == self {
				continue
			}
			if _, err := o.Seed(ctx, h); err != nil {
				return fmt.Errorf("re-seed %s oracle: %w", o.Kind(), err)
			}
		}
		return nil
	}
}

// Attack builds the agent engine on the plain sandbox (never the oracle
// harness) and runs it against the target.
func (r *dockerRuntime) Attack(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error) {
	mdl, err := r.model(ctx)
	if err != nil {
		return agent.Result{}, err
	}
	return attackWith(ctx, r.cfg, mdl, r.sb, o, pack)
}

// attackWith builds the agent engine from the run config — the USD cap priced
// with the operator's Price, the call cap, the seeded canaries and the XSS
// probe — and runs it. It is separate from dockerRuntime so a test can drive
// the real engine and budget against a fake sandbox.
func attackWith(ctx context.Context, cfg Config, mdl model.LLM, sb core.Sandbox, o Oracles, pack core.ContextPack) (agent.Result, error) {
	eng, err := agent.NewEngine(engineConfig(cfg, mdl, sb, o))
	if err != nil {
		return agent.Result{}, err
	}
	return eng.Attack(ctx, pack)
}

// engineConfig maps the run config onto the engine's. The budget is priced
// with cfg.Price for every model name, so the cap cannot be dodged by a model
// name that is missing from a table.
func engineConfig(cfg Config, mdl model.LLM, sb core.Sandbox, o Oracles) agent.EngineConfig {
	budget := agent.BudgetConfig{
		MaxUSD:       cfg.Budget.MaxUSD,
		MaxLLMCalls:  cfg.Budget.MaxLLMCalls,
		MaxRunCalls:  cfg.Budget.MaxRunCalls,
		DefaultPrice: cfg.Price,
	}
	if cfg.MaxLLMCalls != 0 {
		budget.MaxLLMCalls = cfg.MaxLLMCalls
	}
	var traceDir string
	if cfg.Trace {
		traceDir = filepath.Join(cfg.OutputRoot, cfg.RunID, traceSubdir)
	}
	return agent.EngineConfig{
		Model:    mdl,
		Sandbox:  sb,
		OOB:      o.OOB,
		Browser:  o.Browser,
		Target:   cfg.Target,
		Mode:     cfg.ContextMode,
		Budget:   budget,
		Canaries: o.Canaries,
		XSSProbe: oracle.ProbeJS(),
		Logger:   cfg.Logger,
		Events:   cfg.eventSink(),
		RunID:    cfg.RunID,
		TraceDir: traceDir,
	}
}

// traceSubdir is the run-dir subdirectory the LLM transcript is written under,
// so runs/<id>/trace/<agent.TraceFileName>. It is the pipeline's half of the
// path run.json records (see tracePath).
const traceSubdir = "trace"

// traceRecordPath is the run-dir-relative path of the LLM transcript, recorded
// in run.json so a traced run is self-describing. It is empty when tracing is
// off (nothing was written).
func traceRecordPath(cfg Config) string {
	if !cfg.Trace {
		return ""
	}
	return filepath.ToSlash(filepath.Join(traceSubdir, agent.TraceFileName))
}

// model returns the configured model, building one from the provider/model when
// none was injected.
func (r *dockerRuntime) model(ctx context.Context) (model.LLM, error) {
	if r.cfg.LLM != nil {
		return r.cfg.LLM, nil
	}
	provider, err := agent.ParseProvider(r.cfg.Provider)
	if err != nil {
		return nil, err
	}
	return agent.NewModel(ctx, agent.Config{
		Provider: provider,
		Model:    r.cfg.Model,
		BaseURL:  r.cfg.BaseURL,
		APIKey:   r.cfg.APIKey,
	})
}
