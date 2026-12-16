// Package pipeline wires the four v2 slices — sandbox, recon, oracle, agent —
// into one end-to-end run, driven by `zerotrust run`. It owns the stage
// sequence and the RunManifest: boot the target in the sandbox, build the
// static context, seed the oracles, let the agents attack, stop the attacker
// and confirm every candidate against a freshly reset target, then write the
// run's output tree. Only oracle-confirmed findings are reported.
//
// The pipeline depends on the slices only through the small Runtime interface
// below, so its stage logic (status transitions, exit status, confirmation
// oracle selection, teardown) is unit-testable with a fake runtime; production
// wiring (dockerRuntime) uses the real sandbox and oracle constructors.
package pipeline

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
	"google.golang.org/adk/v2/model"
)

// DefaultAttackTimeout bounds the attack stage when Config.AttackTimeout is
// unset. On expiry the attack stage is partial and confirmation still runs on
// whatever candidates were collected.
const DefaultAttackTimeout = 30 * time.Minute

// confirmTimeout bounds one candidate's confirmation attempt against one oracle.
const confirmTimeout = 5 * time.Minute

// teardownTimeout bounds the teardown stage, which runs on a fresh context so
// it fires even when the run's context was cancelled.
const teardownTimeout = 3 * time.Minute

// proxySnapshotTimeout bounds the final proxy-log snapshot taken just before
// teardown, on its own fresh context so a hung snapshot cannot eat into the
// teardown's budget.
const proxySnapshotTimeout = 30 * time.Second

// runIDPattern mirrors the sandbox's accepted run-ID shape, so a generated or
// supplied ID is valid for the compose project namespace.
var runIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,48}$`)

// Config drives one run. Target is required; everything else defaults.
type Config struct {
	// Target is the app under test: its source tree and compose file.
	Target core.Target

	// HarnessSpecPath is the zerotrust.yaml harness spec. Empty means
	// <source>/zerotrust.yaml if it exists, otherwise no spec (anonymous
	// victim, no canaries). Run replaces it with the spec actually loaded ("" when
	// there was none), so run.json records what the run used.
	HarnessSpecPath string

	// ContextMode selects the static-context ablation arm.
	ContextMode core.ContextMode

	// Provider and Model name the LLM backend, recorded in run.json and used to
	// build the model when LLM is nil.
	Provider string
	Model    string
	// APIKey and BaseURL configure the provider when LLM is nil.
	APIKey  string
	BaseURL string
	// LLM, when set, is used as-is instead of building one from Provider/Model.
	// Tests inject a scripted fake here.
	LLM model.LLM

	// Budget and MaxLLMCalls cap the attack's cost and per-agent call count.
	// Budget.Prices and Budget.DefaultPrice are ignored: Price is the one
	// price the run uses.
	Budget      agent.BudgetConfig
	MaxLLMCalls int

	// Price is what the model costs, in USD per million tokens. There is no
	// built-in price table: the operator states it, it is recorded in
	// run.json, and the USD cap is computed from it. Any provider other than
	// ollama needs both prices and Budget.MaxUSD > 0; ollama runs locally,
	// costs nothing, and must leave Price zero.
	Price agent.ModelPrice

	// AttackTimeout bounds the attack stage; zero means DefaultAttackTimeout.
	AttackTimeout time.Duration

	// BootTimeout bounds the sandbox boot (including first-time image builds);
	// zero uses the sandbox's own default.
	BootTimeout time.Duration

	// OutputRoot is the directory runs/<id>/ is written under; empty means
	// "runs". It is refused if it lies inside the target source tree.
	OutputRoot string

	// EntryService and EntryPort override the target entrypoint (and the harness
	// spec's entry), for a compose file with several candidate services.
	EntryService string
	EntryPort    int

	// Preflight results: the doctor-resolved toolchain the run must use.
	DockerVersion  string
	ComposeVersion string
	ToolPaths      map[string]string // scanner name -> resolved path
	ToolVersions   map[string]string // scanner name -> version

	// RunID names the run; empty means a generated timestamp-based ID.
	RunID string

	// Trace turns on the raw LLM transcript: when set, every model call appends
	// one JSONL record (full request and response, untruncated) to
	// runs/<id>/trace/. Off by default. The transcript is sensitive — it carries
	// fenced untrusted target content and may echo the victim's per-run
	// credentials — so it is opt-in and must be scrubbed before publishing.
	Trace bool

	// Logger receives stage lifecycle events. Nil discards them.
	Logger *slog.Logger

	// Events observes the run: stage, agent, tool, budget, candidate and
	// verdict events (see core.Event). Nil means core.NopSink. It is one-way:
	// the sink is fed copies through the run's core.Emitter, which never
	// waits on it and recovers its panics, and nothing it does can change
	// the run. The run records the same events in runs/<id>/events.jsonl
	// whatever the sink.
	Events core.EventSink

	// emitter is the run's event emitter, built by prepare from Events.
	emitter *core.Emitter

	// now is the clock, injected in tests for deterministic timings. Nil means
	// time.Now.
	now func() time.Time
}

// Result is the outcome of a run: its identity, output directory, manifest and
// the confirmed findings. The overall status drives the process exit code.
type Result struct {
	RunID          string
	Dir            string // runs/<id>, empty if nothing was written
	Manifest       *core.RunManifest
	Overall        core.StageStatus
	Confirmed      []core.Finding
	CandidateCount int
}

// ExitCode maps the overall status to the process exit code: 0 complete, 2
// partial, 1 failed (or anything unexpected).
func (r Result) ExitCode() int {
	switch r.Overall {
	case core.StatusComplete:
		return 0
	case core.StatusPartial:
		return 2
	default:
		return 1
	}
}

// Oracles is the seeded oracle set the attack and confirm stages use. The
// Confirmers are replay-wrapped oracles keyed by the inner oracle's kind; the
// attack stage gets the raw OOB listener and victim browser the agent tools
// bind to. Canaries are the seeded secrets handed to the agents.
type Oracles struct {
	Confirmers map[core.OracleKind]core.Oracle
	Canaries   []core.Canary
	OOB        core.OOBListener
	Browser    core.VictimBrowser
	Notes      []string // oracle-stage notes (e.g. "no canaries configured")
	Partial    bool     // true when the oracle stage was degraded
}

// Runtime is everything the pipeline needs from the sandbox and oracle slices.
// The production implementation (dockerRuntime) wraps the real constructors; a
// fake stands in for unit tests.
type Runtime interface {
	// Boot starts the sandbox (and runs its egress self-test).
	Boot(ctx context.Context) error
	// Recon builds the static context pack for the configured mode.
	Recon(ctx context.Context) (core.ContextPack, error)
	// SeedOracles builds and seeds the canary/OOB/browser oracles from the
	// harness spec. An error is an infrastructure failure (oracle stage failed);
	// a degraded-but-usable result sets Oracles.Partial.
	SeedOracles(ctx context.Context) (Oracles, error)
	// Attack runs the agent engine against the target. The returned error is the
	// engine's run-ending error (a budget/cap stop, a timeout, or a failure);
	// the pipeline classifies it.
	Attack(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error)
	// StopAttacker ends the agent's influence before confirmation: it stops
	// the attacker container, resets the victim browser and rotates the OOB
	// epoch. An error wrapping sandbox.ErrOOBSinkDown means all of that happened except
	// that the OOB sink is down, so confirmation can continue without the OOB
	// oracle; any other error means the agent's influence may not have ended,
	// and nothing may be confirmed.
	StopAttacker(ctx context.Context) error
	// Harness is the oracle harness confirmation runs through (never the
	// agent-facing sandbox).
	Harness() core.Harness
	// ProxyLogPath takes a fresh snapshot of the sandbox proxy log and returns
	// the on-disk path to copy into the run directory.
	ProxyLogPath(ctx context.Context) (string, error)
	// Meta reports run metadata known after boot (entry service/port, the
	// compose safety-rewrite changes, the base URL).
	Meta() Meta
	// Teardown removes everything the sandbox created. Idempotent.
	Teardown(ctx context.Context) error
}

// Meta is run metadata the runtime exposes after boot.
type Meta struct {
	EntryService  string
	EntryPort     int
	SafetyChanges []string
	CapGrants     []string // per-service capability opt-ins the rewrite applied
	BaseURL       string
}

// Run executes the full pipeline for cfg: it prepares the config, loads the
// harness spec, builds the production runtime and drives the stages. It returns
// a non-nil error only when the run could not start (bad config or spec); a run
// that started but ended partial or failed returns a Result whose Overall and
// ExitCode reflect that, with a nil error.
func Run(ctx context.Context, cfg Config) (Result, error) {
	cfg, err := cfg.prepare()
	if err != nil {
		return Result{Overall: core.StatusFailed}, err
	}
	defer cfg.emitter.Close()
	spec, err := loadHarnessSpec(cfg)
	if err != nil {
		return Result{RunID: cfg.RunID, Overall: core.StatusFailed}, err
	}
	cfg.HarnessSpecPath = spec.path
	rt, err := newDockerRuntime(cfg, spec)
	if err != nil {
		return Result{RunID: cfg.RunID, Overall: core.StatusFailed}, err
	}
	return runWith(ctx, cfg, rt)
}

// prepare fills defaults and validates the config. It is idempotent so Run and
// runWith (and tests) may both call it.
func (cfg Config) prepare() (Config, error) {
	if cfg.OutputRoot == "" {
		cfg.OutputRoot = "runs"
	}
	if cfg.AttackTimeout <= 0 {
		cfg.AttackTimeout = DefaultAttackTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.RunID == "" {
		cfg.RunID = generateRunID(cfg.now())
	}
	if !runIDPattern.MatchString(cfg.RunID) {
		return cfg, fmt.Errorf("pipeline: run ID %q must match %s", cfg.RunID, runIDPattern)
	}
	// Write under exactly the root CheckTarget checked (absolute, cleaned).
	_, outRoot, err := CheckTarget(cfg.Target.SourceDir, cfg.OutputRoot)
	if err != nil {
		return cfg, err
	}
	cfg.OutputRoot = outRoot
	if err := cfg.checkPricing(); err != nil {
		return cfg, err
	}
	if cfg.emitter == nil {
		// The wall clock, not cfg.now: event timestamps must not draw on
		// (and so shift) the clock the manifest's timings come from.
		cfg.emitter = core.NewEmitter(cfg.Events, time.Now)
	}
	return cfg, nil
}

// checkPricing enforces the cost contract: a hosted provider needs a spend cap
// and both token prices (there is no built-in price table, so without them
// the cap could never fire); ollama is local and costs nothing.
func (cfg Config) checkPricing() error {
	p := cfg.Price
	// A non-finite value (NaN or ±Inf) defeats the USD cap: every comparison
	// with NaN is false, so the spend ceiling would never fire and a NaN price
	// yields a NaN spend. Reject it before any other pricing check.
	if nonFinite(cfg.Budget.MaxUSD) || nonFinite(p.InputPerMTok) || nonFinite(p.OutputPerMTok) {
		return errors.New("pipeline: budget and prices must be finite (not NaN or Inf)")
	}
	if cfg.Budget.MaxUSD < 0 || p.InputPerMTok < 0 || p.OutputPerMTok < 0 {
		return errors.New("pipeline: budget and prices must not be negative")
	}
	if cfg.Provider == string(agent.ProviderOllama) {
		if p.InputPerMTok != 0 || p.OutputPerMTok != 0 {
			return errors.New("pipeline: ollama runs locally and costs nothing; leave the token prices unset")
		}
		return nil
	}
	if cfg.Budget.MaxUSD <= 0 || p.InputPerMTok <= 0 || p.OutputPerMTok <= 0 {
		return fmt.Errorf("pipeline: provider %q needs a USD budget and both token prices (USD per million tokens), all > 0", cfg.Provider)
	}
	return nil
}

// nonFinite reports whether x is NaN or an infinity. Such a value silently
// defeats the budget guard, so the money/float fields in the cost contract are
// rejected when non-finite.
func nonFinite(x float64) bool {
	return math.IsNaN(x) || math.IsInf(x, 0)
}

// generateRunID builds a sortable, pattern-valid run ID from the clock plus a
// short random suffix (e.g. 20261212-153000-a1b2), so two runs in the same
// second do not collide.
func generateRunID(now time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return now.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}

// zerotrustVersion reports the built binary's version via debug.ReadBuildInfo,
// for the run record. It is "(unknown)" when build info is unavailable.
func zerotrustVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := strings.TrimSpace(bi.Main.Version); v != "" {
			return v
		}
	}
	return "(unknown)"
}

// toolInfoMap builds the report's scanner map from the preflight paths/versions.
func (cfg Config) toolInfoMap() map[string]report.ToolInfo {
	if len(cfg.ToolPaths) == 0 && len(cfg.ToolVersions) == 0 {
		return nil
	}
	out := map[string]report.ToolInfo{}
	for name, path := range cfg.ToolPaths {
		info := out[name]
		info.Path = path
		out[name] = info
	}
	for name, ver := range cfg.ToolVersions {
		info := out[name]
		info.Version = ver
		out[name] = info
	}
	return out
}

// eventSink is the run emitter as an EventSink, or nil when there is none
// (a nil *core.Emitter must not become a non-nil interface).
func (cfg Config) eventSink() core.EventSink {
	if cfg.emitter == nil {
		return nil
	}
	return cfg.emitter
}
