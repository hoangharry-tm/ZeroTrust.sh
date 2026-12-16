package agent

import (
	"errors"
	"fmt"
	"math"
	"sync"

	"google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/plugin"
	"google.golang.org/genai"
)

// ErrBudgetExceeded is returned (wrapped) when a run's accumulated LLM spend
// reaches the configured USD cap. It is the hard stop for cost: once it fires,
// the engine makes no further model calls. It is distinct from
// agent.ErrLLMCallsLimitExceeded, which bounds the number of calls per agent
// invocation (see BudgetConfig.MaxLLMCalls).
var ErrBudgetExceeded = errors.New("agent: USD budget exceeded")

// ErrRunCallBudgetExceeded is returned (wrapped) when a run reaches the
// configured cap on the total number of LLM calls across the whole run. It is
// the model-neutral exploration budget: call count advances for every model
// response, priced or not (unlike token spend, which stays zero for an unpriced
// local model), so this cap fires on any provider. It is distinct from
// agent.ErrLLMCallsLimitExceeded, which bounds the calls of a single agent
// invocation (see BudgetConfig.MaxLLMCalls), and from ErrBudgetExceeded, the
// run-wide USD ceiling.
var ErrRunCallBudgetExceeded = errors.New("agent: run LLM-call budget exceeded")

// ErrUsageUnreported is returned (wrapped) when a priced model answers without
// reporting its token usage. Spend is computed from that usage, so without it
// the USD cap cannot be enforced: the engine stops rather than keep calling a
// paid model blind. An unpriced model (local Ollama) is never metered, so it
// never triggers this.
var ErrUsageUnreported = errors.New("agent: priced model reported no token usage")

// gapUsageUnreported is the attack gap recorded when ErrUsageUnreported fires.
const gapUsageUnreported = "USD cap cannot be enforced: the model reported no token usage"

// ModelPrice is the USD price of a model, per one million tokens, split by
// direction. Prices are a caller input (there is no built-in table): a benchmark
// run commits the exact prices it used alongside its results.
type ModelPrice struct {
	InputPerMTok  float64 `json:"input_per_mtok"`
	OutputPerMTok float64 `json:"output_per_mtok"`
}

// PriceTable maps a model name (as model.LLM.Name reports it) to its price.
type PriceTable map[string]ModelPrice

// BudgetConfig bounds a run's cost in two independent ways. MaxUSD is a hard,
// run-global spend ceiling enforced from accumulated usage. MaxLLMCalls bounds
// the number of model calls a single agent invocation (the planner, or one
// exploit agent) may make; it is wired straight into ADK's
// agent.RunConfig.MaxLLMCalls. The division is deliberate: USD is the global
// stop, while MaxLLMCalls stops one agent's tool loop from running away.
type BudgetConfig struct {
	// MaxUSD is the run-global spend ceiling. Zero (or negative) disables the
	// USD cap.
	MaxUSD float64
	// MaxLLMCalls bounds model calls per agent invocation. Zero leaves ADK's
	// own default in place; a negative value disables the per-invocation limit.
	MaxLLMCalls int
	// MaxRunCalls is the run-global cap on the total number of LLM calls across
	// the whole run (planner plus every exploit agent). Zero (or negative)
	// disables it. Unlike MaxUSD it fires on any model, priced or not, so it is
	// the model-neutral exploration budget for a benchmark.
	MaxRunCalls int
	// Prices resolves a model's price by name.
	Prices PriceTable
	// DefaultPrice is used when a model name is absent from Prices. Leaving it
	// zero makes unknown models cost nothing, so the USD cap never fires on an
	// unpriced model — price every model you want capped.
	DefaultPrice ModelPrice
}

// priceFor resolves the price for a model name, falling back to DefaultPrice.
func (c BudgetConfig) priceFor(name string) ModelPrice {
	if p, ok := c.Prices[name]; ok {
		return p
	}
	return c.DefaultPrice
}

// Usage is a point-in-time account of what a run has spent. Tokens are summed
// across every model call the run made (planner plus all exploit agents).
type Usage struct {
	USD          float64 `json:"usd"`
	LLMCalls     int     `json:"llm_calls"`
	PromptTokens int64   `json:"prompt_tokens"`
	OutputTokens int64   `json:"output_tokens"`
}

// budget accumulates usage across every model call of an engine run and enforces
// the USD cap. One budget is shared by the planner and all exploit agents (via a
// single plugin registered on every runner), so cost is a single running total.
type budget struct {
	mu          sync.Mutex
	price       ModelPrice
	maxUSD      float64
	maxRunCalls int
	usage       Usage
	// unmetered is set once a priced model answers without usage; from then
	// on the running USD total is a lower bound, not the spend.
	unmetered bool
}

// newBudget builds a budget for a resolved per-model price, a USD cap, and a
// run-global LLM-call cap. A non-positive maxUSD or maxRunCalls disables that
// cap.
func newBudget(price ModelPrice, maxUSD float64, maxRunCalls int) *budget {
	return &budget{price: price, maxUSD: maxUSD, maxRunCalls: maxRunCalls}
}

// priced reports whether any token has a price, i.e. whether spend is metered.
func (b *budget) priced() bool {
	return b.price.InputPerMTok > 0 || b.price.OutputPerMTok > 0
}

// usageMissing reports whether a response carries no usage: no metadata at
// all, or metadata whose counts are all zero (what some adapters emit when the
// provider sent none). A real call always has prompt tokens.
func usageMissing(md *genai.GenerateContentResponseUsageMetadata) bool {
	return md == nil || (md.PromptTokenCount == 0 && md.CandidatesTokenCount == 0 &&
		md.ThoughtsTokenCount == 0 && md.TotalTokenCount == 0)
}

// record folds one model response's usage into the running total. When the
// response carries no usage only the call count advances, and a priced budget
// is marked unmetered (see ErrUsageUnreported).
func (b *budget) record(md *genai.GenerateContentResponseUsageMetadata) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.usage.LLMCalls++
	if usageMissing(md) {
		if b.priced() {
			b.unmetered = true
		}
		return
	}
	in := int64(md.PromptTokenCount)
	// Billed output is the visible candidate tokens plus any hidden reasoning
	// ("thoughts") tokens the provider charges for.
	out := int64(md.CandidatesTokenCount) + int64(md.ThoughtsTokenCount)
	b.usage.PromptTokens += in
	b.usage.OutputTokens += out
	b.usage.USD += float64(in)/1e6*b.price.InputPerMTok +
		float64(out)/1e6*b.price.OutputPerMTok
}

// overCap reports whether the USD ceiling has been reached. A disabled cap
// (maxUSD <= 0) is never over.
func (b *budget) overCap() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	// Fail closed: a non-finite cap or spend (NaN or ±Inf) defeats the
	// comparison below, since every comparison with NaN is false. Treat the run
	// as over budget and refuse the next call rather than let it run unbounded.
	if math.IsNaN(b.maxUSD) || math.IsInf(b.maxUSD, 0) ||
		math.IsNaN(b.usage.USD) || math.IsInf(b.usage.USD, 0) {
		return true
	}
	if b.maxUSD <= 0 {
		return false
	}
	return b.usage.USD >= b.maxUSD
}

// overCallCap reports whether the run-global LLM-call ceiling has been reached.
// A disabled cap (maxRunCalls <= 0) is never over. usage.LLMCalls is advanced
// by the after-model hook, so before the (N+1)th before-model callback it reads
// N: a cap of N therefore allows exactly N completed calls and refuses the next.
func (b *budget) overCallCap() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maxRunCalls <= 0 {
		return false
	}
	return b.usage.LLMCalls >= b.maxRunCalls
}

// isUnmetered reports whether a priced model has answered without usage.
func (b *budget) isUnmetered() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unmetered
}

// snapshot returns a copy of the running usage total.
func (b *budget) snapshot() Usage {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.usage
}

// plugin builds the ADK plugin that enforces the budget and accounts usage. The
// before-model hook refuses the next call once the run-global LLM-call cap is
// reached, once a priced model has answered without usage, or once the USD cap
// is reached (so, like ADK's own MaxLLMCalls, the budget is spent and then the
// following call is denied); whichever trips first stops the run. The
// after-model hook folds each response's usage into the total.
func (b *budget) plugin() (*plugin.Plugin, error) {
	return plugin.New(plugin.Config{
		Name: "zerotrust-budget",
		BeforeModelCallback: func(_ agent.Context, _ *model.LLMRequest) (*model.LLMResponse, error) {
			if b.overCallCap() {
				u := b.snapshot()
				return nil, fmt.Errorf("%w: made %d calls, cap %d", ErrRunCallBudgetExceeded, u.LLMCalls, b.maxRunCalls)
			}
			if b.isUnmetered() {
				return nil, fmt.Errorf("%w: the USD cap cannot be enforced", ErrUsageUnreported)
			}
			if b.overCap() {
				u := b.snapshot()
				return nil, fmt.Errorf("%w: spent $%.4f, cap $%.4f", ErrBudgetExceeded, u.USD, b.maxUSD)
			}
			return nil, nil
		},
		AfterModelCallback: func(_ agent.Context, resp *model.LLMResponse, respErr error) (*model.LLMResponse, error) {
			if respErr == nil && resp != nil {
				b.record(resp.UsageMetadata)
			}
			return nil, nil
		},
	})
}
