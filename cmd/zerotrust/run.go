package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/pipeline"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/tui"
)

// runFlags holds the parsed `run` flags. Keeping them in a struct makes the
// command testable and keeps newRunCmd readable.
type runFlags struct {
	compose       string
	provider      string
	model         string
	contextMode   string
	budgetUSD     float64
	priceIn       float64
	priceOut      float64
	maxLLMCalls   int
	maxRunCalls   int
	harness       string
	entryService  string
	entryPort     int
	out           string
	attackTimeout time.Duration
	trace         bool
	verbose       bool
	ui            string
}

func newRunCmd() *cobra.Command {
	var f runFlags
	cmd := &cobra.Command{
		Use:   "run [target-dir]",
		Short: "Boot a target app, attack it, and report confirmed vulnerabilities",
		Long: "run takes the path to a web application's source tree (containing a compose\n" +
			"file) and runs the full pipeline against it: boot the target in an isolated\n" +
			"sandbox, build the static context, seed the oracles, let the agent team attack,\n" +
			"then confirm every candidate against a freshly reset target. Only findings a\n" +
			"deterministic oracle confirmed are reported. Output is written to runs/<id>/,\n" +
			"including report.html and events.jsonl; `zerotrust view runs/<id>` replays it.\n\n" +
			"Exit status: 0 when every stage completed, 2 when the worst stage was partial,\n" +
			"1 when a stage failed, the run could not start, report.html could not be\n" +
			"written, or the tui failed.\n\n" +
			"Any provider other than ollama needs --budget-usd, --price-input-per-mtok and\n" +
			"--price-output-per-mtok (USD per million tokens, from the provider's price\n" +
			"list); the run refuses to start without them, since there is no built-in price\n" +
			"table and the cost cap could not otherwise fire. Set the API key in the\n" +
			"environment (ZT_LLM_API_KEY, or the provider's own variable); ZT_LLM_BASE_URL\n" +
			"overrides the endpoint.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := parseRunConfig(args[0], f)
			if err != nil {
				return exitCode(1, err)
			}
			requested, err := parseUIMode(f.ui, true)
			if err != nil {
				return exitCode(1, fmt.Errorf("run: %w", err))
			}
			env := detectTermEnv(cmd.InOrStdin(), cmd.OutOrStdout(), os.Getenv)
			mode, err := resolveUIMode(requested, env)
			if err != nil {
				return exitCode(1, fmt.Errorf("run: %w", err))
			}
			cfg.toolsDir = pinnedToolsDir()
			ui := runUI{mode: mode, color: env.plainColor(), verbose: f.verbose}
			return runPipeline(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), cfg, ui)
		},
	}
	fs := cmd.Flags()
	fs.StringVar(&f.compose, "compose", "", "path to the compose file (default: the first of compose.yaml, compose.yml,\n"+
		"docker-compose.yaml, docker-compose.yml at the top level of the target directory)")
	fs.StringVar(&f.provider, "provider", string(agent.ProviderOllama),
		"LLM provider ("+strings.Join(agent.ProviderNames(), "|")+")")
	fs.StringVar(&f.model, "model", "", "model name for the chosen provider (required)")
	fs.StringVar(&f.contextMode, "context-mode", core.ContextSourceStatic.String(),
		"static context given to the agent ("+strings.Join(core.ContextModeNames(), "|")+")")
	fs.Float64Var(&f.budgetUSD, "budget-usd", 0, "hard cost cap in USD, estimated from the --price-* flags (required > 0 for every provider except ollama)")
	fs.Float64Var(&f.priceIn, "price-input-per-mtok", 0, "model price in USD per million input tokens (required > 0 for every provider except ollama)")
	fs.Float64Var(&f.priceOut, "price-output-per-mtok", 0, "model price in USD per million output tokens (required > 0 for every provider except ollama)")
	fs.IntVar(&f.maxLLMCalls, "max-llm-calls", 0, "cap on LLM calls per agent invocation (0 = the agent framework's own default)")
	fs.IntVar(&f.maxRunCalls, "max-run-calls", 0, "cap on the total LLM calls across the whole run, the model-neutral exploration budget (0 = unlimited)")
	fs.StringVar(&f.harness, "harness", "", "path to the harness spec (default: zerotrust.yaml under the target dir, if present)")
	fs.StringVar(&f.entryService, "entry-service", "", "override the target's HTTP entry compose service")
	fs.IntVar(&f.entryPort, "entry-port", 0, "override the target's HTTP entry container port")
	fs.StringVar(&f.out, "out", "runs", "directory to write runs/<id>/ under (must not be inside the target source tree)")
	fs.DurationVar(&f.attackTimeout, "attack-timeout", pipeline.DefaultAttackTimeout, "wall-clock cap on the attack stage; on expiry the attack is partial and confirmation still runs")
	fs.BoolVar(&f.trace, "trace", false,
		"capture the raw LLM request/response transcript for every model call into runs/<id>/trace/llm.jsonl "+
			"(off by default). SENSITIVE: the transcript contains fenced untrusted target content verbatim and may "+
			"echo the victim's per-run credentials and session — capture it locally and scrub before publishing")
	fs.BoolVar(&f.verbose, "verbose", false, "log stage events to stderr (not shown in the tui, which shows the stages itself)")
	fs.StringVar(&f.ui, "ui", string(uiAuto), "how to show the run: auto (tui when stdin and stdout are terminals\n"+
		"and TERM is not dumb, else plain), tui, plain (one line per stage, candidate,\n"+
		"verdict, gap and warning, plus budget lines; coloured only on a terminal, never\n"+
		"under NO_COLOR or TERM=dumb) or none (only the final summary)")
	return cmd
}

// runConfig is the validated form of the run flags plus the target. It is what
// the pipeline consumes.
type runConfig struct {
	target        core.Target
	provider      agent.Provider
	model         string
	contextMode   core.ContextMode
	budgetUSD     float64
	price         agent.ModelPrice
	maxLLMCalls   int
	maxRunCalls   int
	harness       string
	entryService  string
	entryPort     int
	out           string
	attackTimeout time.Duration
	trace         bool

	// toolsDir is the pinned scanners directory (pinnedToolsDir), injectable so
	// tests never depend on where the test binary lives.
	toolsDir string
}

// parseRunConfig validates and normalises the raw flags. It is pure (no I/O) so
// it can be unit-tested, and it fails on any invalid input rather than guessing.
func parseRunConfig(targetDir string, f runFlags) (runConfig, error) {
	var cfg runConfig

	if strings.TrimSpace(targetDir) == "" {
		return cfg, fmt.Errorf("run: target directory is required")
	}

	provider, err := agent.ParseProvider(f.provider)
	if err != nil {
		return cfg, fmt.Errorf("run: %w", err)
	}

	if strings.TrimSpace(f.model) == "" {
		return cfg, fmt.Errorf("run: --model is required (no default; pick a model for provider %q)", provider)
	}

	mode, err := core.ParseContextMode(f.contextMode)
	if err != nil {
		return cfg, fmt.Errorf("run: %w", err)
	}

	// NaN passes every comparison below (each is false), and a NaN budget
	// would never trip the USD cap; Inf is no price at all.
	for _, money := range []struct {
		flag string
		v    float64
	}{{"--budget-usd", f.budgetUSD}, {"--price-input-per-mtok", f.priceIn}, {"--price-output-per-mtok", f.priceOut}} {
		if math.IsNaN(money.v) || math.IsInf(money.v, 0) {
			return cfg, fmt.Errorf("run: %s must be a finite number, got %v", money.flag, money.v)
		}
	}
	if f.budgetUSD < 0 || f.priceIn < 0 || f.priceOut < 0 {
		return cfg, fmt.Errorf("run: --budget-usd and the --price-* flags must not be negative")
	}
	if provider == agent.ProviderOllama {
		// Local Ollama costs nothing; a price here would put an invented cost in
		// run.json.
		if f.priceIn != 0 || f.priceOut != 0 {
			return cfg, fmt.Errorf("run: ollama runs locally and costs nothing; drop --price-input-per-mtok and --price-output-per-mtok")
		}
	} else {
		// A hosted provider can run up a real bill. The cap is computed from the
		// operator's prices (there is no built-in table), so all three are needed
		// for it to fire.
		if f.budgetUSD == 0 {
			return cfg, fmt.Errorf("run: --budget-usd must be > 0 for provider %q", provider)
		}
		if f.priceIn == 0 || f.priceOut == 0 {
			return cfg, fmt.Errorf("run: --price-input-per-mtok and --price-output-per-mtok (USD per million tokens) must both be > 0 for provider %q", provider)
		}
	}
	if f.maxLLMCalls < 0 {
		return cfg, fmt.Errorf("run: --max-llm-calls must not be negative")
	}
	if f.maxRunCalls < 0 {
		return cfg, fmt.Errorf("run: --max-run-calls must not be negative")
	}
	if f.entryPort < 0 || f.entryPort > 65535 {
		return cfg, fmt.Errorf("run: --entry-port %d out of range", f.entryPort)
	}
	if f.attackTimeout < 0 {
		return cfg, fmt.Errorf("run: --attack-timeout must not be negative")
	}

	cfg = runConfig{
		target:        core.Target{SourceDir: targetDir, ComposeFile: f.compose},
		provider:      provider,
		model:         f.model,
		contextMode:   mode,
		budgetUSD:     f.budgetUSD,
		price:         agent.ModelPrice{InputPerMTok: f.priceIn, OutputPerMTok: f.priceOut},
		maxLLMCalls:   f.maxLLMCalls,
		maxRunCalls:   f.maxRunCalls,
		harness:       f.harness,
		entryService:  f.entryService,
		entryPort:     f.entryPort,
		out:           f.out,
		attackTimeout: f.attackTimeout,
		trace:         f.trace,
	}
	return cfg, nil
}

// runUI is how a run is shown: the resolved mode (tui, plain or none, never
// auto), whether plain output is coloured, and --verbose.
type runUI struct {
	mode    uiMode
	color   bool
	verbose bool
	title   string  // tui header; set by runPipeline
	budget  float64 // tui budget cap; set by runPipeline
}

// runPipeline validates the target and output root, resolves the toolchain
// through preflight, hands the resolved paths to the pipeline, runs it (see
// executeRun), prints a short summary, and maps the run's overall status to
// the process exit status.
//
// The order is a security property: the target and output root are checked
// before any tool is resolved or executed, and preflight then refuses every
// tool binary that resolves into the target's source tree, so running
// zerotrust from inside an untrusted checkout cannot execute code it ships.
func runPipeline(ctx context.Context, out, errOut io.Writer, cfg runConfig, ui runUI) error {
	sourceRoot, outRoot, err := pipeline.CheckTarget(cfg.target.SourceDir, cfg.out)
	if err != nil {
		return exitCode(1, fmt.Errorf("run: %w", err))
	}
	cfg.out = outRoot // the cleaned root that was checked is the one written to

	// Docker and compose are always required; the scanners only in static modes.
	needScanners := cfg.contextMode.IncludesStatic()
	tc, _, err := resolvePreflight(ctx, needScanners, sourceRoot, cfg.toolsDir)
	if err != nil {
		return exitCode(1, err)
	}

	ui.title = runTitle(sourceRoot, string(cfg.provider), cfg.model)
	ui.budget = cfg.budgetUSD
	pcfg := buildPipelineConfig(cfg, tc, os.Getenv, runLogger(ui, errOut))
	return executeRun(ctx, out, errOut, pcfg, ui)
}

// runLogger is the pipeline's slog logger. --verbose logs to stderr in plain
// and none modes. In the tui it is discarded: the full-screen UI owns the
// terminal, stderr lines would corrupt it, and every stage transition the
// logger reports is already shown by the tui and recorded in events.jsonl.
func runLogger(ui runUI, errOut io.Writer) *slog.Logger {
	if !ui.verbose || ui.mode == uiTUI {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(slog.NewTextHandler(errOut, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// tearingDownNotice is printed to stderr when the operator leaves the tui
// after cancelling but before the sandbox teardown has finished. The process
// keeps waiting for teardown; a further ctrl+c is a real SIGINT that kills it
// and can leave the sandbox's containers behind.
const tearingDownNotice = "zerotrust: cancelled; tearing down the sandbox — ctrl+c again abandons cleanup"

// drainTimeout bounds how long the plain renderer may take to print the
// events queued when the run ends, so a slow stdout cannot hold up the exit
// with a backlog. (A stdout that blocks outright still blocks the summary.)
const drainTimeout = 5 * time.Second

// drainable is the part of an events.Subscription drainPlain needs.
type drainable interface {
	Done() <-chan struct{}
	Dropped() uint64
}

// drainPlain waits until sub has delivered what is queued, or timeout fires,
// then closes r. A timeout or a dropped event marks r incomplete, so its
// closing budget line says "last", not "final".
func drainPlain(sub drainable, r *plain.Renderer, timeout <-chan time.Time) {
	select {
	case <-sub.Done():
	case <-timeout:
		r.Incomplete()
	}
	if sub.Dropped() > 0 {
		r.Incomplete()
	}
	r.Close()
}

// executeRun runs the pipeline in a goroutine under a cancellable child of
// ctx (so SIGINT, SIGTERM and SIGHUP, which cancel ctx unless SIGHUP is
// ignored, as under nohup, reach it in every mode) and
// shows it as ui.mode says. The engine starts only once its observer is
// subscribed, so no event is missed:
//
//   - tui: a standby plain fallback subscribes to the bus, then the tui
//     subscribes and calls start. Its quit key is the only path from input
//     to the engine, through cancel. If the tui fails (even after the run
//     ended) or returns early, before or after calling start, the run goes
//     on: the standby prints the events the tui never showed and every
//     later one, and the engine is started (a no-op if it already was), so
//     nothing waits on a run that never began.
//     If the run was cancelled and the tui left before teardown finished,
//     tearingDownNotice goes to errOut first.
//   - plain: a plain.Renderer is subscribed to the bus, then the engine
//     started.
//   - none: no event sink at all (Config.Events stays nil). The engine
//     records events.jsonl whatever the sink, so a bus nobody reads would
//     only copy and drop events.
//
// Once the pipeline returns, report.html is written from the run directory.
// After the UI is done, any report.html or tui error goes to errOut and the
// summary to out. The exit status is the engine's, except that a report.html
// or tui failure makes it 1. run.json is never touched here.
func executeRun(ctx context.Context, out, errOut io.Writer, pcfg pipeline.Config, ui runUI) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var bus *events.Bus
	if ui.mode != uiNone {
		bus = events.NewBus(0)
		pcfg.Events = bus
	}

	var (
		res     pipeline.Result
		runErr  error
		htmlErr error
		done    = make(chan struct{})
	)
	startEngine := sync.OnceFunc(func() {
		go func() {
			defer close(done)
			res, runErr = runEngineSafely(runCtx, pcfg)
			if res.Dir != "" {
				_, htmlErr = writeHTMLReport(res.Dir)
			}
			if bus != nil {
				bus.Close() // subscribers deliver what is queued, then stop
			}
		}()
	})

	var plainSub *events.Subscription
	var renderer *plain.Renderer
	var tuiErr error
	tuiReported := false
	switch ui.mode {
	case uiPlain:
		renderer = plain.New(out, ui.color)
		plainSub = bus.Subscribe(renderer.Handle)
		startEngine()
	case uiTUI:
		// The fallback subscribes before the engine can start, so if the
		// tui leaves early it can print what the tui never showed.
		sb := &standby{}
		sbSub := bus.Subscribe(sb.handle)
		tuiErr = runTUISafely(func() error {
			return runTUILive(runCtx, cancel, bus, done, startEngine,
				tui.Options{Title: ui.title, BudgetUSD: ui.budget, Shown: sb.setShown, Dropped: sb.setDropped})
		})
		finished := false
		select {
		case <-done:
			finished = true
		default:
		}
		// A tui that failed hands over even when the run has ended: it may
		// have failed before drawing the last events, and the standby still
		// holds them.
		if tuiErr != nil || !finished {
			// The tui is gone (it failed, panicked or returned early,
			// perhaps before it ever called start) and the run, at least
			// its teardown, may go on: show the rest of it as plain lines.
			if tuiErr != nil {
				_, _ = fmt.Fprintf(errOut, "zerotrust: tui: %v; continuing with plain output\n", tuiErr)
				tuiReported = true
			}
			// The tui leaves before done only on an error or after it
			// has called cancel itself: q, ctrl+c, SIGINT and SIGTERM all
			// go through its quit key, which cancels first (Bubble Tea's
			// own SIGTERM quit is mapped onto it). So when the operator
			// quit, runCtx is already done here, not merely about to be. (A
			// SIGHUP, caught unless ignored, cancels ctx through signalContext
			// and does not pass through the quit key.)
			if !finished && runCtx.Err() != nil {
				// The run was cancelled (q or ctrl+c in the tui, or a
				// signal) and the operator left before teardown finished.
				// The tui read ctrl+c as a key, so the signal handler may
				// still be armed and would swallow the next one; release
				// it so the next ctrl+c does what the line says.
				releaseInterrupt()
				_, _ = fmt.Fprintln(errOut, tearingDownNotice)
			}
			renderer = plain.New(out, ui.color)
			if lost := sb.takeOver(renderer, sbSub.Dropped()); lost > 0 {
				renderer.Incomplete()
				_, _ = fmt.Fprintf(errOut, "zerotrust: %d event(s) the tui may not have shown could not be kept; events.jsonl has every event\n", lost)
			}
			plainSub = sbSub
			startEngine()
		}
		if plainSub == nil {
			sbSub.Unsubscribe() // the tui showed the whole run
		}
	default:
		startEngine()
	}
	<-done
	if plainSub != nil {
		drainPlain(plainSub, renderer, time.After(drainTimeout))
	}

	appFailed := false
	if htmlErr != nil {
		_, _ = fmt.Fprintf(errOut, "zerotrust: report.html: %v\n", htmlErr)
		appFailed = true
	}
	if tuiErr != nil {
		if !tuiReported {
			_, _ = fmt.Fprintf(errOut, "zerotrust: tui: %v\n", tuiErr)
		}
		appFailed = true
	}
	if ui.verbose && ui.mode == uiTUI && res.Dir != "" {
		_, _ = fmt.Fprintf(errOut, "zerotrust: --verbose logs are not shown with the tui; the stage events are in %s\n",
			filepath.Join(res.Dir, "events.jsonl"))
	}
	printSummary(out, res)
	return runExit(res, runErr, appFailed)
}

// runExit maps the engine's result to the command's error: the engine's exit
// status (0/2/1), raised to 1 when the application layer failed (report.html
// or the tui). Its message was printed already, so a run that otherwise
// succeeded exits 1 without a second line.
func runExit(res pipeline.Result, runErr error, appFailed bool) error {
	if runErr != nil {
		// The run could not start, its output could not be written, or it
		// panicked.
		return exitCode(1, runErr)
	}
	code := res.ExitCode()
	if code != 0 {
		if appFailed {
			code = 1
		}
		return exitCode(code, fmt.Errorf("run %s ended %s", res.RunID, res.Overall))
	}
	if appFailed {
		return exitCode(1, nil)
	}
	return nil
}

// runEngineSafely runs the pipeline, turning a panic into an error: the
// pipeline runs off the main goroutine, where guardPanics cannot see it.
func runEngineSafely(ctx context.Context, cfg pipeline.Config) (res pipeline.Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			res = pipeline.Result{Overall: core.StatusFailed}
			err = fmt.Errorf("internal error: pipeline panicked: %v\n%s", p, debug.Stack())
		}
	}()
	return runEngine(ctx, cfg)
}

// runTUISafely runs f, turning a panic into an error, so a tui crash cannot
// take the process (and with it the sandbox teardown) down.
func runTUISafely(f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error: tui panicked: %v", p)
		}
	}()
	return f()
}

// buildPipelineConfig maps the validated flags and the preflight toolchain
// onto the pipeline's config. getenv supplies the provider credentials; it is
// a parameter so the mapping is testable without touching the environment.
func buildPipelineConfig(cfg runConfig, tc toolchain, getenv func(string) string, logger *slog.Logger) pipeline.Config {
	return pipeline.Config{
		Target:          cfg.target,
		HarnessSpecPath: cfg.harness,
		ContextMode:     cfg.contextMode,
		Provider:        string(cfg.provider),
		Model:           cfg.model,
		APIKey:          getenv("ZT_LLM_API_KEY"),
		BaseURL:         getenv("ZT_LLM_BASE_URL"),
		Budget:          agent.BudgetConfig{MaxUSD: cfg.budgetUSD, MaxLLMCalls: cfg.maxLLMCalls, MaxRunCalls: cfg.maxRunCalls},
		Price:           cfg.price,
		MaxLLMCalls:     cfg.maxLLMCalls,
		AttackTimeout:   cfg.attackTimeout,
		OutputRoot:      cfg.out,
		Trace:           cfg.trace,
		EntryService:    cfg.entryService,
		EntryPort:       cfg.entryPort,
		DockerVersion:   tc.dockerVersion,
		ComposeVersion:  tc.composeVersion,
		ToolPaths:       tc.scannerPaths,
		ToolVersions:    tc.scannerVersions,
		Logger:          logger,
	}
}

// printSummary writes the run directory, per-stage statuses and the confirmed
// count, so the operator sees the outcome without opening run.json.
func printSummary(out io.Writer, res pipeline.Result) {
	if res.Manifest == nil {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\nrun %s: %s\n", res.RunID, res.Overall)
	if res.Dir != "" {
		fmt.Fprintf(&b, "output: %s\n", res.Dir)
	}
	for _, s := range res.Manifest.Stages {
		if s.Detail != "" {
			fmt.Fprintf(&b, "  %-8s %s (%s)\n", s.Stage, s.Status, s.Detail)
		} else {
			fmt.Fprintf(&b, "  %-8s %s\n", s.Stage, s.Status)
		}
	}
	fmt.Fprintf(&b, "confirmed findings: %d (of %d candidates)\n", len(res.Confirmed), res.CandidateCount)
	_, _ = io.WriteString(out, b.String())
}

// runTitle is the live TUI's header: the source tree's final element
// alone (runfs.RunDirName, so no folder above it reaches a screenshot),
// then the provider and model.
func runTitle(sourceRoot, provider, model string) string {
	return fmt.Sprintf("%s / %s %s", runfs.RunDirName(sourceRoot), provider, model)
}
