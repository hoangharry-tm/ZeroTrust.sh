package agent

import (
	"context"
	"errors"
	"iter"
	"math"
	"slices"
	"testing"

	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/model"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// noUsageModel wraps a FakeModel and drops the usage metadata from every
// response, standing in for a backend that never reports token counts.
type noUsageModel struct{ *FakeModel }

func (m noUsageModel) GenerateContent(ctx context.Context, req *model.LLMRequest, stream bool) iter.Seq2[*model.LLMResponse, error] {
	return func(yield func(*model.LLMResponse, error) bool) {
		for resp, err := range m.FakeModel.GenerateContent(ctx, req, stream) {
			if resp != nil {
				stripped := *resp
				stripped.UsageMetadata = nil
				resp = &stripped
			}
			if !yield(resp, err) {
				return
			}
		}
	}
}

// loopingPlanner never finishes: it submits a plan on every turn. The class is
// deliberately unregistered, so every item is rejected and the plan is never
// accepted — submit_plan only ends the invocation on an accepted plan, so the
// planner keeps looping and the USD/usage/call cap is what stops it.
func loopingPlanner(promptTokens, outputTokens int32) *FakeModel {
	return NewFakeModel("looping",
		FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
			"items": []any{map[string]any{"class": "none", "path": "/x"}},
		}}}, PromptTokens: promptTokens, OutputTokens: outputTokens},
	).RepeatLast(true)
}

func TestEngineStopsWhenPricedUsageIsUnreported(t *testing.T) {
	priced := BudgetConfig{MaxUSD: 5, MaxLLMCalls: 5, DefaultPrice: ModelPrice{InputPerMTok: 3, OutputPerMTok: 15}}

	cases := []struct {
		name  string
		model func() (model.LLM, *FakeModel)
	}{
		{"no usage metadata", func() (model.LLM, *FakeModel) {
			f := loopingPlanner(100, 100)
			return noUsageModel{f}, f
		}},
		{"all-zero usage metadata", func() (model.LLM, *FakeModel) {
			f := loopingPlanner(0, 0)
			return f, f
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			llm, fake := c.model()
			e, err := NewEngine(EngineConfig{
				Model:   llm,
				Sandbox: &fakeSandbox{base: "http://target.internal:8080"},
				Mode:    core.ContextBlackbox,
				Budget:  priced,
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
			if !errors.Is(err, ErrUsageUnreported) {
				t.Fatalf("Attack err = %v, want ErrUsageUnreported", err)
			}
			if res.Stopped != "usage_unreported" {
				t.Errorf("Stopped = %q, want usage_unreported", res.Stopped)
			}
			if !slices.Contains(res.Gaps, gapUsageUnreported) {
				t.Errorf("gaps = %q, want %q", res.Gaps, gapUsageUnreported)
			}
			if got := fake.Calls(); got != 1 {
				t.Errorf("model calls = %d, want 1: the next call must be refused", got)
			}
		})
	}

	t.Run("a clean finish still reports it", func(t *testing.T) {
		fake := NewFakeModel("quiet", FakeStep{Text: "nothing to attack"})
		e, err := NewEngine(EngineConfig{
			Model:   noUsageModel{fake},
			Sandbox: &fakeSandbox{base: "http://target.internal:8080"},
			Mode:    core.ContextBlackbox,
			Budget:  priced,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
		if !errors.Is(err, ErrUsageUnreported) || res.Stopped != "usage_unreported" {
			t.Fatalf("Attack = (stopped %q, %v), want usage_unreported", res.Stopped, err)
		}
		if !slices.Contains(res.Gaps, gapUsageUnreported) {
			t.Errorf("gaps = %q, want %q", res.Gaps, gapUsageUnreported)
		}
	})
}

// An unpriced model (local Ollama) is not metered, so missing usage changes
// nothing: only the call cap ends the loop.
func TestEngineUnpricedModelIgnoresMissingUsage(t *testing.T) {
	fake := loopingPlanner(100, 100)
	e, err := NewEngine(EngineConfig{
		Model:   noUsageModel{fake},
		Sandbox: &fakeSandbox{base: "http://target.internal:8080"},
		Mode:    core.ContextBlackbox,
		Budget:  BudgetConfig{MaxLLMCalls: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
	if !errors.Is(err, adkagent.ErrLLMCallsLimitExceeded) {
		t.Fatalf("Attack err = %v, want ErrLLMCallsLimitExceeded", err)
	}
	if slices.Contains(res.Gaps, gapUsageUnreported) || res.Stopped != "max_llm_calls" {
		t.Errorf("stopped=%q gaps=%q; an unpriced model must not be flagged", res.Stopped, res.Gaps)
	}
	if got := fake.Calls(); got != 3 {
		t.Errorf("model calls = %d, want 3", got)
	}
}

// TestOverCapFailsClosedOnNonFinite is the defense-in-depth for the USD cap: a
// non-finite spend or cap (NaN or ±Inf) defeats the >= comparison, so overCap
// must treat the run as over budget and refuse the next call. The finite
// behavior must be unchanged.
func TestOverCapFailsClosedOnNonFinite(t *testing.T) {
	nan, posInf, negInf := math.NaN(), math.Inf(1), math.Inf(-1)

	finite := []struct {
		name   string
		maxUSD float64
		spend  float64
		want   bool
	}{
		{"disabled cap", 0, 100, false},
		{"negative cap disabled", -1, 100, false},
		{"under cap", 10, 5, false},
		{"at cap", 10, 10, true},
		{"over cap", 10, 11, true},
	}
	for _, c := range finite {
		t.Run(c.name, func(t *testing.T) {
			b := newBudget(ModelPrice{}, c.maxUSD, 0)
			b.usage.USD = c.spend
			if got := b.overCap(); got != c.want {
				t.Errorf("overCap() = %v, want %v", got, c.want)
			}
		})
	}

	nonFinite := []struct {
		name   string
		maxUSD float64
		spend  float64
	}{
		{"NaN spend", 10, nan},
		{"+Inf spend", 10, posInf},
		{"-Inf spend", 10, negInf},
		{"NaN cap", nan, 1},
		{"+Inf cap", posInf, 1},
		{"-Inf cap", negInf, 1},
		{"NaN cap and spend", nan, nan},
	}
	for _, c := range nonFinite {
		t.Run(c.name, func(t *testing.T) {
			b := newBudget(ModelPrice{}, c.maxUSD, 0)
			b.usage.USD = c.spend
			if !b.overCap() {
				t.Error("overCap() = false, want true (fail closed on non-finite)")
			}
		})
	}
}
