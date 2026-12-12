// Package agent hosts the LLM-facing side of the pipeline: the provider factory
// (here) and, built on it, the planner and per-class exploit agents.
//
// Only the provider factory is implemented so far. It pins the ADK dependency
// and fixes the factory signature the rest of the slice builds on. The planner,
// tool bindings, budget enforcement and cost plugin are built on top, against
// the interfaces in internal/core.
package agent

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"strings"

	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/model/anthropicmodel"
	"google.golang.org/adk/v2/model/gemini"
	"google.golang.org/adk/v2/model/openaimodel"
	"google.golang.org/genai"
)

// Provider names an LLM backend. The project is provider-agnostic from day one;
// Ollama is served through the OpenAI-compatible Chat Completions surface rather
// than a dedicated backend, because ADK's openaimodel already speaks it.
type Provider string

// The providers ZeroTrust.sh can drive. Ollama is served through ProviderOllama
// (OpenAI-compatible Chat Completions), not a separate backend.
const (
	ProviderGemini    Provider = "gemini"
	ProviderAnthropic Provider = "anthropic"
	ProviderOpenAI    Provider = "openai"
	ProviderOllama    Provider = "ollama"
)

// providers is the closed set, in display order.
var providers = []Provider{ProviderGemini, ProviderAnthropic, ProviderOpenAI, ProviderOllama}

// DefaultOllamaBaseURL is Ollama's OpenAI-compatible endpoint. ADK's
// openaimodel in Chat Completions mode talks to it with no API key.
const DefaultOllamaBaseURL = "http://localhost:11434/v1"

// ProviderNames returns the supported provider identifiers for help/validation.
func ProviderNames() []string {
	out := make([]string, len(providers))
	for i, p := range providers {
		out[i] = string(p)
	}
	return out
}

// ParseProvider parses a provider identifier, strictly — an unknown provider is
// an error, not a silent fallback, so a typo can't quietly pick the wrong
// backend for a benchmark run.
func ParseProvider(s string) (Provider, error) {
	norm := Provider(strings.ToLower(strings.TrimSpace(s)))
	for _, p := range providers {
		if p == norm {
			return p, nil
		}
	}
	return "", fmt.Errorf("agent: unknown provider %q (want one of %s)", s, strings.Join(ProviderNames(), ", "))
}

// Config selects and configures a provider. APIKey is a secret and must never
// be logged or placed anywhere the sandbox can read it; Config implements
// slog.LogValuer to redact it from structured logs.
type Config struct {
	Provider Provider
	Model    string
	// BaseURL overrides the backend endpoint. Required for a non-default
	// OpenAI-compatible host; defaulted for Ollama.
	BaseURL string
	// APIKey authenticates to the backend. Empty for local Ollama.
	APIKey string
}

// LogValue implements slog.LogValuer so logging a Config never leaks the key.
func (c Config) LogValue() slog.Value {
	key := ""
	if c.APIKey != "" {
		key = "set"
	}
	return slog.GroupValue(
		slog.String("provider", string(c.Provider)),
		slog.String("model", c.Model),
		slog.String("base_url", c.BaseURL),
		slog.String("api_key", key),
	)
}

// NewModel builds an ADK model.LLM for the configured provider. OutputSchema is
// unreliable on OpenAI-compatible endpoints, so the agent layer makes findings
// flow through a submit_finding function tool rather than a response schema;
// that choice lives in the agent runtime, not here.
//
// Wave 1 owns the planner and tool wiring that use this model; this function
// only constructs the backend client.
func NewModel(ctx context.Context, cfg Config) (model.LLM, error) {
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, fmt.Errorf("agent: model name is required for provider %q", cfg.Provider)
	}
	switch cfg.Provider {
	case ProviderGemini:
		// genai routes BaseURL through env/HTTPOptions, not a simple field; we
		// do not support a custom Gemini endpoint, so reject it loudly rather
		// than silently ignore it. Pin the backend so GOOGLE_GENAI_USE_VERTEXAI
		// in the environment cannot flip it.
		if cfg.BaseURL != "" {
			return nil, fmt.Errorf("agent: custom base URL is not supported for the gemini provider")
		}
		return gemini.NewModel(ctx, cfg.Model, &genai.ClientConfig{
			APIKey:  cfg.APIKey,
			Backend: genai.BackendGeminiAPI,
		})
	case ProviderAnthropic:
		return anthropicmodel.NewModel(ctx, cfg.Model, anthropicmodel.ClientConfig{
			APIKey:  cfg.APIKey,
			BaseURL: cfg.BaseURL,
		})
	case ProviderOpenAI:
		// Guard against openai-go's ambient fallbacks: with an empty key it
		// would read $OPENAI_API_KEY, and with an empty base URL it would read
		// $OPENAI_BASE_URL — either of which could send a real key to the wrong
		// host. Require an explicit key whenever a custom endpoint is set, and
		// pin the default endpoint rather than inherit it from the environment.
		baseURL := cmp.Or(cfg.BaseURL, "https://api.openai.com/v1")
		if cfg.BaseURL != "" && cfg.APIKey == "" {
			return nil, fmt.Errorf("agent: openai provider with a custom base URL requires an explicit API key")
		}
		return openaimodel.NewModel(ctx, cfg.Model, &openaimodel.ClientConfig{
			APIKey:  cfg.APIKey,
			BaseURL: baseURL,
			API:     openaimodel.APIChatCompletions,
		})
	case ProviderOllama:
		// Local Ollama needs no credentials; set a dummy key so openai-go does
		// not fall back to $OPENAI_API_KEY and ship a real key to localhost.
		return openaimodel.NewModel(ctx, cfg.Model, &openaimodel.ClientConfig{
			APIKey:  cmp.Or(cfg.APIKey, "ollama"),
			BaseURL: cmp.Or(cfg.BaseURL, DefaultOllamaBaseURL),
			API:     openaimodel.APIChatCompletions,
		})
	default:
		return nil, fmt.Errorf("agent: unsupported provider %q", cfg.Provider)
	}
}
