package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/pipeline"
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
			"deterministic oracle confirmed are reported. Output is written to runs/<id>/.\n\n" +
			"Exit status: 0 when every stage completed, 2 when the worst stage was partial,\n" +
			"1 when a stage failed or the run could not start.\n\n" +
			"Any provider other than ollama needs --budget-usd, --price-input-per-mtok and\n" +
			"--price-output-per-mtok (USD per million tokens, from the provider's price\n" +
			"list); the run refuses to start without them, since there is no built-in price\n" +
			"table and the spend cap could not otherwise fire. Set the API key in the\n" +
			"environment (ZT_LLM_API_KEY, or the provider's own variable); ZT_LLM_BASE_URL\n" +
			"overrides the endpoint.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := parseRunConfig(args[0], f)
			if err != nil {
				return exitCode(1, err)
			}
			cfg.toolsDir = pinnedToolsDir()
			return runPipeline(cmd.Context(), cmd.OutOrStdout(), cfg, f.verbose)
		},
	}
	fs := cmd.Flags()
	fs.StringVar(&f.compose, "compose", "", "path to the compose file (default: compose.yaml under the target dir)")
	fs.StringVar(&f.provider, "provider", string(agent.ProviderOllama),
		"LLM provider ("+strings.Join(agent.ProviderNames(), "|")+")")
	fs.StringVar(&f.model, "model", "", "model name for the chosen provider (required)")
	fs.StringVar(&f.contextMode, "context-mode", core.ContextSourceStatic.String(),
		"static context given to the agent ("+strings.Join(core.ContextModeNames(), "|")+")")
	fs.Float64Var(&f.budgetUSD, "budget-usd", 0, "hard spend cap in USD (required > 0 for every provider except ollama)")
	fs.Float64Var(&f.priceIn, "price-input-per-mtok", 0, "model price in USD per million input tokens (required > 0 for every provider except ollama)")
	fs.Float64Var(&f.priceOut, "price-output-per-mtok", 0, "model price in USD per million output tokens (required > 0 for every provider except ollama)")
	fs.IntVar(&f.maxLLMCalls, "max-llm-calls", 0, "cap on LLM calls per agent invocation (0 = project default)")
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
	fs.BoolVar(&f.verbose, "verbose", false, "log stage events to stderr")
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

// runPipeline validates the target and output root, resolves the toolchain
// through preflight, hands the resolved paths to the pipeline, runs it, prints
// a short summary, and maps the run's overall status to the process exit
// status.
//
// The order is a security property: the target and output root are checked
// before any tool is resolved or executed, and preflight then refuses every
// tool binary that resolves into the target's source tree, so running
// zerotrust from inside an untrusted checkout cannot execute code it ships.
func runPipeline(ctx context.Context, out io.Writer, cfg runConfig, verbose bool) error {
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

	logger := slog.New(slog.DiscardHandler)
	if verbose {
		logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	res, runErr := pipeline.Run(ctx, buildPipelineConfig(cfg, tc, os.Getenv, logger))
	printSummary(out, res)
	if runErr != nil {
		// The run could not start, its output could not be written, or it
		// panicked.
		return exitCode(1, runErr)
	}
	if code := res.ExitCode(); code != 0 {
		return exitCode(code, fmt.Errorf("run %s ended %s", res.RunID, res.Overall))
	}
	return nil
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
