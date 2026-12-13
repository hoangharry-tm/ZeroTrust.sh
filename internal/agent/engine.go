package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/plugin"
	"google.golang.org/adk/v2/runner"
	"google.golang.org/adk/v2/session"
	"google.golang.org/genai"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"google.golang.org/adk/v2/model"
)

const (
	engineAppName = "zerotrust"
	engineUser    = "zerotrust"
)

// defaultRunTools is the attacker toolbox the run_tool tool exposes when a
// caller names none. It is an allow-list: run_tool refuses anything outside it.
//
// It must name exactly the tools the attacker image installs
// (internal/sandbox/toolbox/Dockerfile): offering a tool the image lacks only
// wastes agent calls on "executable not found". Change the two together. The
// image also carries python3 and chromium, deliberately not offered here.
var defaultRunTools = []string{"curl", "sqlmap", "ffuf", "nuclei"}

// EngineConfig configures an Engine. Model and Sandbox are required; the rest
// default (a nil Registry uses DefaultRegistry, nil RunTools uses
// defaultRunTools, a nil Logger uses slog.Default). OOB and Browser may be nil:
// the tools that need them are then skipped and reported as gaps, so an engine
// can run in a reduced environment without failing.
type EngineConfig struct {
	Model    model.LLM
	Sandbox  core.Sandbox
	OOB      core.OOBListener
	Browser  core.VictimBrowser
	Target   core.Target
	Mode     core.ContextMode
	Registry *Registry
	Budget   BudgetConfig
	RunTools []string
	Logger   *slog.Logger

	// Canaries are the per-run secrets the oracle layer seeded before the
	// attack. They are rendered, fenced, into every exploit agent's input as
	// what to exfiltrate and where, so a payload aims at an unforgeable value
	// the oracle can confirm rather than guessing at target data. Empty when no
	// canary oracle is wired.
	Canaries []core.Canary

	// XSSProbe is the JavaScript the victim browser oracle recognises
	// (oracle.ProbeJS()); the XSS exploit agent is told to embed it verbatim in
	// any XSS payload so a confirmed injection actually fires the probe. Empty
	// disables the hint (the generic xss_check guidance still applies).
	XSSProbe string

	// Events receives the attack's observe-only events (agent invocations,
	// tool calls, budget ticks, submitted candidates); nil discards them. It
	// is fed values only and never read back. The pipeline passes its run
	// core.Emitter, which never blocks.
	Events core.EventSink
	// RunID names the run, so candidate_submitted events carry the
	// candidate's run-unique ID (core.CandidateID). Empty leaves it unset.
	RunID string
}

// Engine drives one attack run: it plans an attack queue from the context pack,
// then runs each class's exploit agent, enforcing the budget across every model
// call. It depends only on the core interfaces and the ADK runtime; it never
// imports the sandbox/oracle/recon implementations.
type Engine struct {
	model       model.LLM
	sandbox     core.Sandbox
	oob         core.OOBListener
	browser     core.VictimBrowser
	sourceDir   string
	mode        core.ContextMode
	registry    *Registry
	runTools    []string
	canaries    []core.Canary
	xssProbe    string
	maxLLMCalls int
	budgetCfg   BudgetConfig
	logger      *slog.Logger
	events      core.EventSink
	runID       string
	session     atomic.Uint64
}

// Result is the outcome of an Engine run. Findings are candidate findings the
// agents submitted (unconfirmed — the pipeline's oracles confirm them before
// anything is reported). Stopped names the cap that ended the run early, if any:
// "budget", "max_llm_calls", "usage_unreported" (a priced model reported no
// token usage, so the USD cap could not be enforced), or "" for a clean finish.
type Result struct {
	Findings []core.Finding
	Plan     []core.AttackPlanItem
	Usage    Usage
	Gaps     []string
	Stopped  string
}

// NewEngine validates and builds an Engine.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.Model == nil {
		return nil, errors.New("agent: engine requires a model")
	}
	if cfg.Sandbox == nil {
		return nil, errors.New("agent: engine requires a sandbox")
	}
	reg := cfg.Registry
	if reg == nil {
		reg = DefaultRegistry()
	}
	runTools := cfg.RunTools
	if runTools == nil {
		runTools = defaultRunTools
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	events := cfg.Events
	if events == nil {
		events = core.NopSink{}
	}
	return &Engine{
		model:       cfg.Model,
		sandbox:     cfg.Sandbox,
		oob:         cfg.OOB,
		browser:     cfg.Browser,
		sourceDir:   cfg.Target.SourceDir,
		mode:        cfg.Mode,
		registry:    reg,
		runTools:    runTools,
		canaries:    cfg.Canaries,
		xssProbe:    cfg.XSSProbe,
		maxLLMCalls: cfg.Budget.MaxLLMCalls,
		budgetCfg:   cfg.Budget,
		logger:      logger,
		events:      events,
		runID:       cfg.RunID,
	}, nil
}

// Attack runs the full loop: plan, then exploit each queued surface. It stops
// and returns the wrapped cap error (and whatever was collected so far) the
// moment the USD budget or a per-invocation MaxLLMCalls limit is hit, or a
// priced model answers without usage. In that last case it also records a gap,
// and returns ErrUsageUnreported even if the run otherwise finished, since the
// recorded spend is then only a lower bound.
func (e *Engine) Attack(ctx context.Context, pack core.ContextPack) (Result, error) {
	if err := pack.Validate(); err != nil {
		return Result{}, fmt.Errorf("agent: invalid context pack: %w", err)
	}
	b := newBudget(e.budgetCfg.priceFor(e.model.Name()), e.budgetCfg.MaxUSD)
	findings := &findingSink{events: e.events, runID: e.runID}
	gaps := newGapSet()

	finish := func(stopped string) Result {
		if b.isUnmetered() {
			gaps.add(gapUsageUnreported)
		}
		return Result{
			Findings: findings.all(),
			Plan:     nil, // set by caller below
			Usage:    b.snapshot(),
			Gaps:     gaps.list(),
			Stopped:  stopped,
		}
	}

	plan, err := e.plan(ctx, pack, b)
	if err != nil {
		r := finish(stopReason(err))
		r.Plan = plan
		return r, err
	}
	e.logger.DebugContext(ctx, "agent: planned attack queue", slog.Int("items", len(plan)), slog.String("mode", e.mode.String()))

	for i, item := range plan {
		m, ok := e.registry.Module(item.Class)
		if !ok {
			gaps.add(fmt.Sprintf("no specialist for class %s", item.Class))
			continue
		}
		deps := toolDeps{
			sandbox:   e.sandbox,
			oob:       e.oob,
			browser:   e.browser,
			sourceDir: e.sourceDir,
			mode:      e.mode,
			runTools:  e.runTools,
			findings:  findings,
		}
		name := fmt.Sprintf("exploit-%s-%d", item.Class, i)
		a, agaps, berr := buildExploitAgent(name, m, e.model, deps)
		if berr != nil {
			r := finish("")
			r.Plan = plan
			return r, berr
		}
		for _, g := range agaps {
			gaps.add(g)
		}
		input := exploitInput(item, e.sandbox.BaseURL(), pack, e.canaries, e.xssProbe)
		if runErr := e.runAgent(ctx, a, input, b); runErr != nil {
			e.logger.DebugContext(ctx, "agent: exploit run stopped", slog.String("class", string(item.Class)), slog.Any("err", runErr))
			r := finish(stopReason(runErr))
			r.Plan = plan
			return r, runErr
		}
	}

	if b.isUnmetered() {
		r := finish(stopUsageUnreported)
		r.Plan = plan
		return r, fmt.Errorf("%w: the USD cap cannot be enforced", ErrUsageUnreported)
	}
	r := finish("")
	r.Plan = plan
	return r, nil
}

// plan returns the attack queue. In plan mode with a pre-computed queue it uses
// that (the ablation point); otherwise it runs the planner agent.
func (e *Engine) plan(ctx context.Context, pack core.ContextPack, b *budget) ([]core.AttackPlanItem, error) {
	if pack.Mode.IncludesPlan() && len(pack.Plan) > 0 {
		return pack.Plan, nil
	}
	sink := &planSink{}
	a, err := buildPlannerAgent(e.model, e.registry, sink)
	if err != nil {
		return nil, err
	}
	if err := e.runAgent(ctx, a, plannerInput(pack, e.registry), b); err != nil {
		return sink.all(), err
	}
	return sink.all(), nil
}

// runAgent runs one agent invocation to completion, draining its event stream.
// It registers the shared budget plugin (so cost accumulates across the planner
// and every exploit agent) and wires MaxLLMCalls into the run config. The first
// error the stream yields ends the invocation.
func (e *Engine) runAgent(ctx context.Context, a adkagent.Agent, msg string, b *budget) error {
	pl, err := b.plugin()
	if err != nil {
		return err
	}
	ev, err := eventsPlugin(e.events, b)
	if err != nil {
		return err
	}
	r, err := runner.New(runner.Config{
		AppName:           engineAppName,
		Agent:             a,
		SessionService:    session.InMemoryService(),
		AutoCreateSession: true,
		PluginConfig:      runner.PluginConfig{Plugins: []*plugin.Plugin{pl, ev}}, // budget first: events observe its settled total
	})
	if err != nil {
		return err
	}
	cfg := adkagent.RunConfig{}
	if e.maxLLMCalls != 0 {
		cfg.MaxLLMCalls = e.maxLLMCalls
	}
	sid := fmt.Sprintf("s%d", e.session.Add(1))
	emit(e.events, core.Event{Kind: core.EventAgentInvoked, Stage: string(core.StageAttack), Agent: a.Name()})
	msgContent := genai.NewContentFromText(msg, genai.RoleUser)
	for _, runErr := range r.Run(ctx, engineUser, sid, msgContent, cfg) {
		if runErr != nil {
			return runErr
		}
	}
	return nil
}

// stopUsageUnreported is Result.Stopped when a priced model reported no usage.
const stopUsageUnreported = "usage_unreported"

// stopReason classifies a run-ending error as one of the caps, or "" otherwise.
func stopReason(err error) string {
	switch {
	case errors.Is(err, ErrBudgetExceeded):
		return "budget"
	case errors.Is(err, ErrUsageUnreported):
		return stopUsageUnreported
	case errors.Is(err, adkagent.ErrLLMCallsLimitExceeded):
		return "max_llm_calls"
	default:
		return ""
	}
}

// gapSet is an insertion-ordered set of gap strings, so repeated per-item gaps
// (e.g. "oob skipped") appear once.
type gapSet struct {
	seen  map[string]bool
	order []string
}

func newGapSet() *gapSet { return &gapSet{seen: map[string]bool{}} }

func (g *gapSet) add(s string) {
	if g.seen[s] {
		return
	}
	g.seen[s] = true
	g.order = append(g.order, s)
}

func (g *gapSet) list() []string {
	if len(g.order) == 0 {
		return nil
	}
	return append([]string(nil), g.order...)
}
