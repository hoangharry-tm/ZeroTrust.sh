package sandbox

import (
	"slices"
	"testing"
)

func TestComposeEnvWithholdsSecrets(t *testing.T) {
	env := composeEnv([]string{
		"PATH=/usr/bin", "HOME=/home/u", "DOCKER_HOST=unix:///x",
		"OPENAI_API_KEY=sk-x", "ANTHROPIC_API_KEY=a", "AWS_SECRET_ACCESS_KEY=b", "GEMINI_API_KEY=c",
		"COMPOSE_PROFILES=evil", "MALFORMED",
	})
	want := []string{"PATH=/usr/bin", "HOME=/home/u", "DOCKER_HOST=unix:///x", "COMPOSE_DISABLE_ENV_FILE=true"}
	if !slices.Equal(env, want) {
		t.Errorf("composeEnv = %v, want %v", env, want)
	}
}
