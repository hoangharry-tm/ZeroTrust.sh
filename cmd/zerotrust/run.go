package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// runFlags holds the parsed `run` flags. Keeping them in a struct makes the
// command testable and keeps newRunCmd readable.
type runFlags struct {
	compose     string
	provider    string
	model       string
	contextMode string
	budgetUSD   float64
	maxLLMCalls int
}

func newRunCmd() *cobra.Command {
	var f runFlags
	cmd := &cobra.Command{
		Use:   "run [target-dir]",
		Short: "Boot a target app, attack it, and report confirmed vulnerabilities",
		Long: "run takes the path to a web application's source tree (containing a compose\n" +
			"file) and runs the full pipeline against it. The pipeline is not implemented\n" +
			"yet; run currently validates its flags and exits non-zero.",
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if _, err := parseRunConfig(args[0], f); err != nil {
				return err
			}
			// Flags are valid; the pipeline itself is not wired yet.
			return fmt.Errorf("run: %w", errNotImplemented)
		},
	}
	fs := cmd.Flags()
	fs.StringVar(&f.compose, "compose", "", "path to the compose file (default: compose.yaml under the target dir)")
	fs.StringVar(&f.provider, "provider", string(agent.ProviderOllama),
		"LLM provider ("+strings.Join(agent.ProviderNames(), "|")+")")
	fs.StringVar(&f.model, "model", "", "model name for the chosen provider (required)")
	fs.StringVar(&f.contextMode, "context-mode", core.ContextSourceStatic.String(),
		"static context given to the agent ("+strings.Join(core.ContextModeNames(), "|")+")")
	fs.Float64Var(&f.budgetUSD, "budget-usd", 0, "hard spend cap in USD (required > 0 for paid providers; ignored for ollama)")
	fs.IntVar(&f.maxLLMCalls, "max-llm-calls", 0, "cap on LLM calls per agent invocation (0 = project default)")
	return cmd
}

// runConfig is the validated form of the run flags plus the target. It is what
// the pipeline (later waves) will consume.
type runConfig struct {
	target      core.Target
	provider    agent.Provider
	model       string
	contextMode core.ContextMode
	budgetUSD   float64
	maxLLMCalls int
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

	if f.budgetUSD < 0 {
		return cfg, fmt.Errorf("run: --budget-usd must not be negative")
	}
	// A hosted provider can run up a real bill, so require an explicit spend cap
	// for everything except local Ollama.
	if provider != agent.ProviderOllama && f.budgetUSD == 0 {
		return cfg, fmt.Errorf("run: --budget-usd must be > 0 for the paid provider %q", provider)
	}
	if f.maxLLMCalls < 0 {
		return cfg, fmt.Errorf("run: --max-llm-calls must not be negative")
	}

	cfg = runConfig{
		target:      core.Target{SourceDir: targetDir, ComposeFile: f.compose},
		provider:    provider,
		model:       f.model,
		contextMode: mode,
		budgetUSD:   f.budgetUSD,
		maxLLMCalls: f.maxLLMCalls,
	}
	return cfg, nil
}
