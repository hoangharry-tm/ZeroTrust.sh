package main

import (
	"bytes"
	"context"
	"math"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func validFlags() runFlags {
	return runFlags{
		provider:    "ollama",
		model:       "qwen2.5-coder",
		contextMode: "source+static",
	}
}

func TestParseRunConfigValid(t *testing.T) {
	cfg, err := parseRunConfig("/app", validFlags())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.target.SourceDir != "/app" {
		t.Errorf("SourceDir = %q", cfg.target.SourceDir)
	}
	if cfg.provider != agent.ProviderOllama {
		t.Errorf("provider = %v", cfg.provider)
	}
	if cfg.contextMode != core.ContextSourceStatic {
		t.Errorf("contextMode = %v", cfg.contextMode)
	}
}

func TestParseRunConfigPaidProviderNeedsBudgetAndPrices(t *testing.T) {
	paid := func(budget, in, out float64) runFlags {
		f := validFlags()
		f.provider = "openai"
		f.budgetUSD, f.priceIn, f.priceOut = budget, in, out
		return f
	}
	for name, f := range map[string]runFlags{
		"no budget":       paid(0, 3, 15),
		"no prices":       paid(5, 0, 0),
		"no input price":  paid(5, 0, 15),
		"no output price": paid(5, 3, 0),
	} {
		if _, err := parseRunConfig("/app", f); err == nil {
			t.Errorf("%s: a paid provider must be rejected", name)
		}
	}
	cfg, err := parseRunConfig("/app", paid(5, 3, 15))
	if err != nil {
		t.Fatalf("paid provider with a budget and prices should be accepted: %v", err)
	}
	if cfg.budgetUSD != 5 || cfg.price != (agent.ModelPrice{InputPerMTok: 3, OutputPerMTok: 15}) {
		t.Errorf("budget/price not carried: %v %+v", cfg.budgetUSD, cfg.price)
	}
}

func TestParseRunConfigOllamaRejectsPrices(t *testing.T) {
	f := validFlags()
	f.priceIn = 1
	if _, err := parseRunConfig("/app", f); err == nil {
		t.Error("ollama costs nothing; a price must be rejected")
	}
}

func TestBuildPipelineConfig(t *testing.T) {
	f := validFlags()
	f.provider = "openai"
	f.budgetUSD, f.priceIn, f.priceOut = 5, 3, 15
	f.maxLLMCalls = 40
	f.maxRunCalls = 7
	f.harness = "/specs/zerotrust.yaml"
	f.out = "/runs"
	cfg, err := parseRunConfig("/app", f)
	if err != nil {
		t.Fatal(err)
	}
	tc := toolchain{
		dockerVersion: "29.0.0", composeVersion: "2.40.0",
		scannerPaths:    map[string]string{"opengrep": "/opt/opengrep"},
		scannerVersions: map[string]string{"opengrep": "2.1.0"},
	}
	env := map[string]string{"ZT_LLM_API_KEY": "k", "ZT_LLM_BASE_URL": "http://llm"}
	pc := buildPipelineConfig(cfg, tc, func(k string) string { return env[k] }, nil)
	if pc.Price != cfg.price || pc.Budget.MaxUSD != 5 || pc.MaxLLMCalls != 40 || pc.Budget.MaxRunCalls != 7 {
		t.Errorf("cost settings not mapped: price=%+v budget=%+v calls=%d", pc.Price, pc.Budget, pc.MaxLLMCalls)
	}
	if pc.APIKey != "k" || pc.BaseURL != "http://llm" {
		t.Errorf("credentials not mapped: %q %q", pc.APIKey, pc.BaseURL)
	}
	if pc.ToolPaths["opengrep"] != "/opt/opengrep" || pc.DockerVersion != "29.0.0" {
		t.Errorf("toolchain not mapped: %+v", pc)
	}
	if pc.HarnessSpecPath != "/specs/zerotrust.yaml" || pc.OutputRoot != "/runs" || pc.Provider != "openai" {
		t.Errorf("paths/provider not mapped: %+v", pc)
	}
}

func TestTraceFlagMapsThrough(t *testing.T) {
	// Off by default.
	cfg, err := parseRunConfig("/app", validFlags())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.trace {
		t.Error("trace must be off by default")
	}
	if pc := buildPipelineConfig(cfg, toolchain{}, func(string) string { return "" }, nil); pc.Trace {
		t.Error("pipeline Trace must be off by default")
	}

	// On when set, carried all the way to the pipeline config.
	f := validFlags()
	f.trace = true
	cfg, err = parseRunConfig("/app", f)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.trace {
		t.Error("trace flag not carried into runConfig")
	}
	if pc := buildPipelineConfig(cfg, toolchain{}, func(string) string { return "" }, nil); !pc.Trace {
		t.Error("trace flag not mapped into the pipeline config")
	}
}

func TestParseRunConfigOllamaNeedsNoBudget(t *testing.T) {
	f := validFlags() // provider ollama, budget 0
	if _, err := parseRunConfig("/app", f); err != nil {
		t.Errorf("ollama with no budget should be accepted: %v", err)
	}
}

func TestParseRunConfigRejects(t *testing.T) {
	cases := []struct {
		name   string
		target string
		mutate func(*runFlags)
	}{
		{"empty target", "", func(*runFlags) {}},
		{"blank target", "   ", func(*runFlags) {}},
		{"bad provider", "/app", func(f *runFlags) { f.provider = "hal9000" }},
		{"missing model", "/app", func(f *runFlags) { f.model = "" }},
		{"bad context mode", "/app", func(f *runFlags) { f.contextMode = "telepathy" }},
		{"negative budget", "/app", func(f *runFlags) { f.budgetUSD = -1 }},
		{"negative price", "/app", func(f *runFlags) { f.priceOut = -1 }},
		{"negative max calls", "/app", func(f *runFlags) { f.maxLLMCalls = -5 }},
		{"negative max run calls", "/app", func(f *runFlags) { f.maxRunCalls = -5 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := validFlags()
			c.mutate(&f)
			if _, err := parseRunConfig(c.target, f); err == nil {
				t.Errorf("parseRunConfig(%q, %+v): want error", c.target, f)
			}
		})
	}
}

// NaN and ±Inf pass every ordered comparison in the validation (each is
// false), so they are refused first, for every provider.
func TestParseRunConfigRejectsNonFiniteMoney(t *testing.T) {
	for _, provider := range []string{"ollama", "openai"} {
		for _, flag := range []string{"budget", "in", "out"} {
			for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
				f := validFlags()
				f.provider = provider
				if provider != "ollama" {
					f.budgetUSD, f.priceIn, f.priceOut = 5, 3, 15
				}
				switch flag {
				case "budget":
					f.budgetUSD = v
				case "in":
					f.priceIn = v
				case "out":
					f.priceOut = v
				}
				_, err := parseRunConfig("/app", f)
				if err == nil || !strings.Contains(err.Error(), "must be a finite number") {
					t.Errorf("%s, %s = %v: err = %v, want a finite-number error", provider, flag, v, err)
				}
			}
		}
	}
}

// From the command line, a non-finite money flag exits 1 with the flag
// named, before anything looks at the target or the toolchain.
func TestRunCommandRejectsNonFiniteMoney(t *testing.T) {
	for _, args := range [][]string{
		{"--budget-usd", "NaN"},
		{"--budget-usd", "+Inf", "--provider", "openai", "--price-input-per-mtok", "3", "--price-output-per-mtok", "15"},
		{"--price-input-per-mtok", "nan", "--provider", "openai", "--budget-usd", "5", "--price-output-per-mtok", "15"},
		{"--price-output-per-mtok", "-Inf", "--provider", "anthropic", "--budget-usd", "5", "--price-input-per-mtok", "3"},
	} {
		cmd := newRootCmd()
		var out, errOut bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		cmd.SetArgs(append([]string{"run", filepath.Join(t.TempDir(), "absent"), "--model", "m"}, args...))
		err := cmd.ExecuteContext(context.Background())
		var stderr bytes.Buffer
		if code := exitStatus(&stderr, err); code != 1 {
			t.Errorf("%v: exit %d, want 1", args, code)
		}
		if msg := stderr.String(); !strings.Contains(msg, args[0]+" must be a finite number") {
			t.Errorf("%v: stderr %q, want the flag named as non-finite", args, msg)
		}
	}
}
