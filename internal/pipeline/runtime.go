package pipeline

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"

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

	// inner holds the pre-replay oracles, so the reseed hook can re-seed every
	// one of them after a confirmation Reset.
	inner []core.Oracle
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
		BaseURL:       r.sb.BaseURL(),
	}
}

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

// SeedOracles builds the canary / OOB / browser oracles from the parsed harness
// spec, each wrapped in a replay validator whose reseed hook re-seeds every
// oracle, then seeds them all through the oracle harness. Without canaries the
// canary oracle is not wired and the stage is partial.
func (r *dockerRuntime) SeedOracles(ctx context.Context) (Oracles, error) {
	oh := r.oh
	out := Oracles{Confirmers: map[core.OracleKind]core.Oracle{}}
	out.Notes = append(out.Notes, r.spec.notes...)

	// reseedAll re-seeds every inner oracle, run after a confirmation Reset.
	reseedAll := func(ctx context.Context, h core.Harness) error {
		for _, o := range r.inner {
			if _, err := o.Seed(ctx, h); err != nil {
				return fmt.Errorf("re-seed %s oracle: %w", o.Kind(), err)
			}
		}
		return nil
	}

	// OOB: sink-backed, trusted topology (only the target can reach the sink).
	listener := oracle.NewListener(oracle.WithSink(r.sb), oracle.WithTrustedTopology())
	if err := listener.Start(ctx); err != nil {
		return Oracles{}, fmt.Errorf("start OOB listener: %w", err)
	}
	oobOracle := oracle.NewOOBOracle(listener, oracle.WithOOBReseed(reseedAll))
	out.OOB = listener
	r.inner = append(r.inner, oobOracle)
	if err := r.wrapConfirmer(&out, oobOracle, reseedAll); err != nil {
		return Oracles{}, err
	}

	// Browser: one shared *Victim between the agent-facing browser and the
	// browser oracle, so both use the seeded password.
	browserOpts := []oracle.BrowserOption{oracle.WithBrowserHost(r.sb)}
	if r.spec.victim != nil {
		browserOpts = append(browserOpts, oracle.WithVictim(r.spec.victim))
	}
	agentBrowser, err := oracle.NewBrowser(oh.BaseURL(), append(append([]oracle.BrowserOption(nil), browserOpts...), oracle.WithLoginHarness(oh))...)
	if err != nil {
		return Oracles{}, fmt.Errorf("build victim browser: %w", err)
	}
	out.Browser = agentBrowser
	browserOracle, err := oracle.NewBrowserOracle(browserOpts...)
	if err != nil {
		return Oracles{}, fmt.Errorf("build browser oracle: %w", err)
	}
	r.inner = append(r.inner, browserOracle)
	if err := r.wrapConfirmer(&out, browserOracle, reseedAll); err != nil {
		return Oracles{}, err
	}

	// Canary: only when the spec declares plants.
	if len(r.spec.canaries) > 0 {
		canaryOracle, cerr := oracle.NewCanaryOracle(r.spec.canaries)
		if cerr != nil {
			return Oracles{}, fmt.Errorf("build canary oracle: %w", cerr)
		}
		r.inner = append(r.inner, canaryOracle)
		if err := r.wrapConfirmer(&out, canaryOracle, reseedAll); err != nil {
			return Oracles{}, err
		}
	} else {
		out.Partial = true
		out.Notes = append(out.Notes, "no canaries configured: canary oracle not wired")
	}

	// Seed every oracle through the oracle harness, collecting canaries.
	for _, o := range r.inner {
		cs, serr := o.Seed(ctx, oh)
		if serr != nil {
			return Oracles{}, fmt.Errorf("seed %s oracle: %w", o.Kind(), serr)
		}
		out.Canaries = append(out.Canaries, cs...)
	}
	return out, nil
}

// wrapConfirmer wraps inner in a replay oracle (reseed hook re-seeds all) and
// registers it under the inner oracle's kind.
func (r *dockerRuntime) wrapConfirmer(out *Oracles, inner core.Oracle, reseed func(context.Context, core.Harness) error) error {
	ro, err := oracle.NewReplayOracle(inner, oracle.WithReseed(reseed))
	if err != nil {
		return fmt.Errorf("wrap %s oracle in replay: %w", inner.Kind(), err)
	}
	out.Confirmers[inner.Kind()] = ro
	return nil
}

// Attack builds the agent engine with the plain sandbox, the sink-backed
// listener, the in-sandbox browser, the seeded canaries and the XSS probe, and
// runs it against the target.
func (r *dockerRuntime) Attack(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error) {
	mdl, err := r.model(ctx)
	if err != nil {
		return agent.Result{}, err
	}
	budget := r.cfg.Budget
	if r.cfg.MaxLLMCalls != 0 {
		budget.MaxLLMCalls = r.cfg.MaxLLMCalls
	}
	eng, err := agent.NewEngine(agent.EngineConfig{
		Model:    mdl,
		Sandbox:  r.sb, // the plain sandbox, never the oracle harness
		OOB:      o.OOB,
		Browser:  o.Browser,
		Target:   r.cfg.Target,
		Mode:     r.cfg.ContextMode,
		Budget:   budget,
		Canaries: o.Canaries,
		XSSProbe: oracle.ProbeJS(),
		Logger:   r.logger,
	})
	if err != nil {
		return agent.Result{}, err
	}
	return eng.Attack(ctx, pack)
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
