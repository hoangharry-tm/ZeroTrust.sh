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
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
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

	// Logger receives stage lifecycle events. Nil discards them.
	Logger *slog.Logger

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
	// epoch. An error wrapping errOOBSinkDown means all of that happened except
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
	if _, err := CheckTarget(cfg.Target.SourceDir, cfg.OutputRoot); err != nil {
		return cfg, err
	}
	if err := cfg.checkPricing(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// checkPricing enforces the cost contract: a hosted provider needs a spend cap
// and both token prices (there is no built-in price table, so without them
// the cap could never fire); ollama is local and costs nothing.
func (cfg Config) checkPricing() error {
	p := cfg.Price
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

// CheckTarget validates the target source tree and the output root before
// anything else runs, and returns the source tree's real path (absolute, every
// symlink resolved). The source must be an existing directory. The output root
// must not lie inside it: a scan must not write its results into the code it
// scans (recon would read them back, and a reset could wipe them). Both sides
// are compared after resolving symlinks, the output root through its nearest
// existing ancestor, so a symlinked path cannot smuggle it in.
func CheckTarget(sourceDir, outputRoot string) (string, error) {
	if strings.TrimSpace(sourceDir) == "" {
		return "", errors.New("pipeline: target source directory is required")
	}
	src, err := realPath(sourceDir)
	if err != nil {
		return "", fmt.Errorf("pipeline: target source directory: %w", err)
	}
	info, err := os.Stat(src)
	if err != nil {
		return "", fmt.Errorf("pipeline: target source directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("pipeline: target source %q is not a directory", sourceDir)
	}
	out, err := realPathAllowMissing(outputRoot)
	if err != nil {
		return "", fmt.Errorf("pipeline: resolve output root: %w", err)
	}
	if within(src, out) {
		return "", fmt.Errorf("pipeline: output root %q resolves to %q, inside the target source tree %q; choose a root outside it", outputRoot, out, src)
	}
	return src, nil
}

// InsideTree reports whether path lies within the real directory root (as
// returned by CheckTarget), judged two ways: where the path itself sits (its
// directory resolved, its final name not followed) and what it finally
// resolves to. Either one inside root counts, so a binary in the tree, a
// symlink placed in the tree, and a symlink elsewhere pointing into the tree
// are all caught. It is how the CLI refuses to execute a tool binary supplied
// by the target's own source tree.
func InsideTree(root, path string) (bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	dir, err := realPathAllowMissing(filepath.Dir(abs))
	if err != nil {
		return false, err
	}
	if within(root, filepath.Join(dir, filepath.Base(abs))) {
		return true, nil
	}
	resolved, err := realPathAllowMissing(abs)
	if err != nil {
		return false, err
	}
	return within(root, resolved), nil
}

// realPath returns the absolute, symlink-free form of an existing path.
func realPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// realPathAllowMissing resolves p's nearest existing ancestor through its
// symlinks and re-attaches the components that do not exist yet, so a
// not-yet-created output root is placed where it will really be created.
func realPathAllowMissing(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	var missing []string
	cur := abs
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return resolved, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
}

// within reports whether child is parent or lies under it.
func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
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
