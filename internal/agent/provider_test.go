package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/adk/v2/model"
	"google.golang.org/genai"
)

func TestParseProvider(t *testing.T) {
	for _, name := range ProviderNames() {
		got, err := ParseProvider(name)
		if err != nil || string(got) != name {
			t.Errorf("ParseProvider(%q) = %v, %v", name, got, err)
		}
	}
	if got, err := ParseProvider("  OLLAMA "); err != nil || got != ProviderOllama {
		t.Errorf("ParseProvider trims/folds: %v, %v", got, err)
	}
	for _, bad := range []string{"", "hal9000", "gpt"} {
		if _, err := ParseProvider(bad); err == nil {
			t.Errorf("ParseProvider(%q): want error", bad)
		}
	}
}

func TestNewModelValidation(t *testing.T) {
	ctx := t.Context()

	t.Run("ollama builds with no key", func(t *testing.T) {
		m, err := NewModel(ctx, Config{Provider: ProviderOllama, Model: "qwen"})
		if err != nil || m == nil {
			t.Fatalf("NewModel(ollama) = %v, %v", m, err)
		}
	})

	t.Run("openai builds with a key", func(t *testing.T) {
		m, err := NewModel(ctx, Config{Provider: ProviderOpenAI, Model: "gpt-x", APIKey: "sk-test"})
		if err != nil || m == nil {
			t.Fatalf("NewModel(openai) = %v, %v", m, err)
		}
	})

	t.Run("empty model is rejected", func(t *testing.T) {
		if _, err := NewModel(ctx, Config{Provider: ProviderOllama}); err == nil {
			t.Error("want error for empty model")
		}
	})

	t.Run("openai custom base URL without a key is rejected", func(t *testing.T) {
		_, err := NewModel(ctx, Config{Provider: ProviderOpenAI, Model: "m", BaseURL: "http://proxy.local/v1"})
		if err == nil {
			t.Error("want error: a custom OpenAI endpoint must not inherit an ambient key")
		}
	})

	t.Run("gemini custom base URL is rejected", func(t *testing.T) {
		_, err := NewModel(ctx, Config{Provider: ProviderGemini, Model: "gemini-x", BaseURL: "http://x"})
		if err == nil {
			t.Error("want error for unsupported gemini base URL")
		}
	})

	t.Run("unknown provider is rejected", func(t *testing.T) {
		if _, err := NewModel(ctx, Config{Provider: Provider("hal"), Model: "m"}); err == nil {
			t.Error("want error for unknown provider")
		}
	})
}

// TestOllamaDoesNotLeakAmbientKey is the regression for the ambient-credential
// leak: openai-go falls back to $OPENAI_API_KEY when no key is set, which would
// ship a real OpenAI key to the local Ollama endpoint. NewModel sets a dummy
// key for Ollama to prevent that. We drive one real request at a captured
// endpoint and assert the sentinel never crossed the wire.
func TestOllamaDoesNotLeakAmbientKey(t *testing.T) {
	const sentinel = "sk-SYNTHETIC-DO-NOT-SEND"
	t.Setenv("OPENAI_API_KEY", sentinel)

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","created":0,"model":"m",` +
			`"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	m, err := NewModel(t.Context(), Config{Provider: ProviderOllama, Model: "m", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewModel: %v", err)
	}

	req := &model.LLMRequest{Contents: []*genai.Content{genai.NewContentFromText("hi", genai.RoleUser)}}
	for _, err := range m.GenerateContent(t.Context(), req, false) {
		if err != nil {
			t.Fatalf("GenerateContent: %v", err)
		}
		break // one turn is enough; we only care about the request header
	}

	if gotAuth == "" {
		t.Fatal("server captured no Authorization header; request did not reach it")
	}
	if strings.Contains(gotAuth, sentinel) {
		t.Fatalf("ambient OPENAI_API_KEY leaked to the Ollama endpoint: %q", gotAuth)
	}
	if gotAuth != "Bearer ollama" {
		t.Errorf("Authorization = %q, want the dummy %q", gotAuth, "Bearer ollama")
	}
}

func TestConfigLogValueRedactsKey(t *testing.T) {
	cfg := Config{Provider: ProviderOpenAI, Model: "m", APIKey: "sk-super-secret"}
	rendered := cfg.LogValue().String()
	if strings.Contains(rendered, "sk-super-secret") {
		t.Errorf("LogValue leaked the API key: %s", rendered)
	}
	if !strings.Contains(rendered, "set") {
		t.Errorf("LogValue should note the key is set: %s", rendered)
	}
}
