package main

import (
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

func TestParseRunConfigPaidProviderNeedsBudget(t *testing.T) {
	f := validFlags()
	f.provider = "openai"
	f.budgetUSD = 0
	if _, err := parseRunConfig("/app", f); err == nil {
		t.Error("paid provider with no budget must be rejected")
	}
	f.budgetUSD = 5
	if _, err := parseRunConfig("/app", f); err != nil {
		t.Errorf("paid provider with a budget should be accepted: %v", err)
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
		{"negative max calls", "/app", func(f *runFlags) { f.maxLLMCalls = -5 }},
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
