package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"

	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/model/openaimodel"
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

// maxRenudges bounds how many times a single exploit specialist that ended a
// turn without acting is re-prompted to use a tool. Each re-nudge is a model
// call, counted against the shared USD budget and the per-invocation call cap
// like any other; this count only caps the extra attempts so a stubborn model
// cannot spin.
const maxRenudges = 2

// renudgePrompt is the trusted instruction sent when a specialist ends a turn
// having sent no probe and submitted nothing. It carries no target-derived
// text, so it is never fenced as untrusted data: it is a direct harness
// instruction to act.
const renudgePrompt = "Narration is not an action. You have not sent a probe or submitted a finding yet. " +
	"Use a tool now — send a probe with http_request or run_tool, or call submit_finding — before you conclude. " +
	"You may decide you cannot confirm an exploit only after you have probed the target at least once."

// plannerMaxLLMCalls is the fallback per-invocation call cap for the planner.
// The planner's submit_plan ends the invocation on the first accepted plan, so
// a well-behaved planner makes one call; this bounds a planner that keeps
// emitting rejected plans or narration, independent of the run-wide cap (which
// may be ADK's default or disabled).
const plannerMaxLLMCalls = 4

// isActionTool reports whether a tool name counts as the specialist acting on
// the target rather than merely preparing: a probe through the sandbox, or a
// submitted candidate. Reading or searching source is preparation, not action,
// so it does not satisfy the "must probe first" rule the re-nudge enforces.
func isActionTool(name string) bool {
	switch name {
	case toolHTTPRequest, toolRunTool, toolSubmitFinding:
		return true
	default:
		return false
	}
}

// plannerCallCap resolves the planner's per-invocation call cap from the
// run-wide MaxLLMCalls. It always bounds the planner at plannerMaxLLMCalls,
// even when the run-wide cap is ADK's default (0) or disabled (negative), but
// honours a smaller explicit positive cap.
func plannerCallCap(configured int) int {
	if configured > 0 && configured < plannerMaxLLMCalls {
		return configured
	}
	return plannerMaxLLMCalls
}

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
	// TraceDir, when non-empty, turns on the raw LLM transcript: every model
	// call appends one JSONL record (full request and response, untruncated) to
	// TraceDir/<TraceFileName>. Empty disables tracing entirely — no file is
	// opened and no wrapper is installed. The transcript is sensitive (see
	// llmTracer); it is opt-in for that reason.
	TraceDir string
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
	tracer      *llmTracer // nil unless EngineConfig.TraceDir is set
	session     atomic.Uint64
}

// Result is the outcome of an Engine run. Findings are candidate findings the
// agents submitted (unconfirmed — the pipeline's oracles confirm them before
// anything is reported). Stopped names the cap that ended the run early, if any:
// "budget", "run_call_budget" (the run-global LLM-call cap), "max_llm_calls",
// "usage_unreported" (a priced model reported no token usage, so the USD cap
// could not be enforced), or "" for a clean finish.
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
	var tracer *llmTracer
	if cfg.TraceDir != "" {
		var err error
		if tracer, err = newLLMTracer(cfg.TraceDir); err != nil {
			return nil, err
		}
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
		tracer:      tracer,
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
	if e.tracer != nil {
		defer func() {
			if cerr := e.tracer.close(); cerr != nil {
				e.logger.WarnContext(ctx, "agent: closing the LLM trace file failed", slog.Any("err", cerr))
			}
		}()
	}
	b := newBudget(e.budgetCfg.priceFor(e.model.Name()), e.budgetCfg.MaxUSD, e.budgetCfg.MaxRunCalls)
	findings := &findingSink{events: e.events, runID: e.runID}
	gaps := newGapSet()

	finish := func(stopped string) Result {
		for _, g := range findings.gapList() {
			gaps.add(g)
		}
		if b.isUnmetered() {
			gaps.add(gapUsageUnreported)
		}
		if e.tracer.firstErr() != nil {
			gaps.add(gapTraceWriteFailed)
		}
		return Result{
			Findings: findings.all(),
			Plan:     nil, // set by caller below
			Usage:    b.snapshot(),
			Gaps:     gaps.list(),
			Stopped:  stopped,
		}
	}

	// sawContentless records that at least one agent (the planner or a
	// specialist) ended on a contentless model response. It is a soft failure:
	// the run continues and finishes partial rather than failing the whole attack
	// and discarding every candidate collected so far.
	sawContentless := false

	plan, err := e.plan(ctx, pack, b)
	if err != nil {
		if !isContentlessResponse(err) {
			r := finish(stopReason(err))
			r.Plan = plan
			return r, err
		}
		// The planner itself overflowed/returned contentless. Keep whatever queue
		// it managed to submit (usually none) and carry on to the finish below, so
		// the pipeline still confirms what any later work collects.
		gaps.add(contentlessGap("planner"))
		sawContentless = true
		e.logger.WarnContext(ctx, "agent: planner stopped on a contentless model response", slog.Any("err", err))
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
			logger:    e.logger,
		}
		name := fmt.Sprintf("exploit-%s-%d", item.Class, i)
		mdl := newTracingModel(e.model, e.tracer, name, traceRoleSpecialist, string(item.Class))
		a, agaps, berr := buildExploitAgent(name, m, mdl, deps)
		if berr != nil {
			r := finish("")
			r.Plan = plan
			return r, berr
		}
		for _, g := range agaps {
			gaps.add(g)
		}
		input := exploitInput(item, e.sandbox.BaseURL(), pack, e.canaries, e.xssProbe)
		if runErr := e.runAgent(ctx, a, input, b, e.maxLLMCalls, true); runErr != nil {
			if isContentlessResponse(runErr) {
				// This specialist's model returned neither text nor a tool call
				// (commonly its context window was exhausted). Stop only this
				// specialist: record the gap, keep its already-submitted
				// candidates, and move on to the next queued surface. It never
				// fails the whole attack.
				gaps.add(contentlessGap(name))
				sawContentless = true
				e.logger.WarnContext(ctx, "agent: specialist stopped on a contentless model response",
					slog.String("agent", name), slog.String("class", string(item.Class)))
				continue
			}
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
	if sawContentless {
		r := finish(stopContentless)
		r.Plan = plan
		return r, ErrContentlessResponse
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
	mdl := newTracingModel(e.model, e.tracer, "planner", traceRolePlanner, "")
	a, err := buildPlannerAgent(mdl, e.registry, sink)
	if err != nil {
		return nil, err
	}
	if err := e.runAgent(ctx, a, plannerInput(pack, e.registry), b, plannerCallCap(e.maxLLMCalls), false); err != nil {
		return sink.all(), err
	}
	return sink.all(), nil
}

// runAgent runs one agent invocation to completion, draining its event stream.
// It registers the shared budget plugin (so cost accumulates across the planner
// and every exploit agent) and wires maxCalls into the run config. The first
// error the stream yields ends the invocation.
//
// When renudge is set (the attack path), a specialist that ends its run having
// sent no probe and submitted no finding is re-prompted with a trusted
// instruction to act, up to maxRenudges times, continuing the same session so
// the model sees its own prior turn. Each re-nudge is a separate r.Run on the
// same runner, so MaxLLMCalls is enforced per invocation: every Run (the first
// turn and each re-nudge alike) gets the full call cap afresh — ADK builds a
// fresh internal run config with a zeroed call counter per Run — so it is not a
// shared cumulative ceiling. The only run-wide hard ceiling is the shared USD
// budget (--budget-usd, enforced by the budget plugin across every invocation);
// the extra re-nudge attempts are bounded separately by maxRenudges. A cap or
// budget stop mid-re-nudge still ends the run with that error. The planner never
// re-nudges (its loop is ended by submit_plan's escalation).
func (e *Engine) runAgent(ctx context.Context, a adkagent.Agent, msg string, b *budget, maxCalls int, renudge bool) error {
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
	// Set only MaxLLMCalls on this RunConfig/runner: the --trace model wrapper
	// (trace.go) does not forward ADK's RunHTTPOptionsFilter/RunLabelsFilter, so
	// any run-wide HTTP options or labels set here would be silently dropped
	// under --trace and could make a hosted provider reject the request.
	cfg := adkagent.RunConfig{}
	if maxCalls != 0 {
		cfg.MaxLLMCalls = maxCalls
	}
	sid := fmt.Sprintf("s%d", e.session.Add(1))
	emit(e.events, core.Event{Kind: core.EventAgentInvoked, Stage: string(core.StageAttack), Agent: a.Name()})
	msgContent := genai.NewContentFromText(msg, genai.RoleUser)

	acted := false
	for nudges := 0; ; nudges++ {
		for ev, runErr := range r.Run(ctx, engineUser, sid, msgContent, cfg) {
			if runErr != nil {
				return runErr
			}
			for fc := range ev.FunctionCalls() {
				if isActionTool(fc.Name) {
					acted = true
				}
			}
		}
		if !renudge || acted || nudges >= maxRenudges {
			return nil
		}
		// The specialist ended its turn without probing the target or
		// submitting a finding. Re-prompt it, on the same session, with a
		// trusted instruction to act. The nudge is our own text, never mixed
		// with target-derived content.
		e.logger.DebugContext(ctx, "agent: re-nudging a specialist that produced no probe", slog.Int("attempt", nudges+1))
		msgContent = genai.NewContentFromText(renudgePrompt, genai.RoleUser)
	}
}

// stopUsageUnreported is Result.Stopped when a priced model reported no usage.
const stopUsageUnreported = "usage_unreported"

// stopRunCallBudget is Result.Stopped (and the pipeline's StopReason) when the
// run-global LLM-call cap ended the run. It is deliberately distinct from
// "max_llm_calls" (the per-invocation ADK limit), so the two caps never collide.
const stopRunCallBudget = "run_call_budget"

// ErrContentlessResponse is returned (wrapped) by Attack when at least one agent
// ended on a model response that carried neither text nor a tool call. That is a
// soft failure, not a hard one: the affected agent is stopped, every candidate
// already submitted by any agent is preserved, and the run continues so the
// pipeline can confirm what was collected. The commonest cause is a specialist
// whose accumulated conversation overflowed the model's served context window
// (see the tool-result truncation in tools.go, which bounds that growth). The
// pipeline classifies this as a partial attack, like the budget/timeout stops.
var ErrContentlessResponse = errors.New("agent: a model returned a contentless response (no text, no tool call)")

// stopContentless is Result.Stopped (and the pipeline's StopReason) when a
// contentless response ended one or more agents.
const stopContentless = "contentless_response"

// stopReason classifies a run-ending error as one of the caps, or "" otherwise.
func stopReason(err error) string {
	switch {
	case errors.Is(err, ErrBudgetExceeded):
		return "budget"
	case errors.Is(err, ErrRunCallBudgetExceeded):
		return stopRunCallBudget
	case errors.Is(err, ErrUsageUnreported):
		return stopUsageUnreported
	case errors.Is(err, adkagent.ErrLLMCallsLimitExceeded):
		return "max_llm_calls"
	default:
		return ""
	}
}

// isContentlessResponse reports whether err is the backend signalling a model
// turn that carried neither text nor a tool call. The ADK OpenAI-compatible
// model path (which also serves Ollama) surfaces it as the exported sentinel
// openaimodel.ErrNoTextOrToolContent, so match that typed signal first. The
// string fallback is a guard against a differently-typed error carrying the same
// message (a future ADK version, or another OpenAI-compatible adapter), so the
// soft-fail does not silently regress into a hard attack failure if the typed
// identity is ever lost.
func isContentlessResponse(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, openaimodel.ErrNoTextOrToolContent) {
		return true
	}
	return strings.Contains(err.Error(), "did not contain text or tool content")
}

// contentlessGap is the attack gap recorded when an agent ends on a contentless
// response. It names the agent and the condition so the run output shows which
// specialist was cut short and why; candidates it had already submitted survive.
func contentlessGap(agentName string) string {
	return agentName + ": the model returned a contentless response (no text, no tool call), " +
		"likely the context window was exhausted; the agent was stopped and its submitted candidates kept"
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
