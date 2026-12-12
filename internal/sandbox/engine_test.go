package sandbox

import (
	"archive/tar"
	"bytes"
	"slices"
	"strings"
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

func TestFirstRegularFileRefusesToTruncate(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "d", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "proxy.jsonl", Typeflag: tar.TypeReg, Mode: 0o600, Size: 10})
	_, _ = tw.Write([]byte("0123456789"))
	_ = tw.Close()

	if b, err := firstRegularFile(bytes.NewReader(buf.Bytes()), "p", 10); err != nil || string(b) != "0123456789" {
		t.Fatalf("at the limit = %q, %v", b, err)
	}
	if _, err := firstRegularFile(bytes.NewReader(buf.Bytes()), "p", 9); err == nil || !strings.Contains(err.Error(), "over the 9-byte read limit") {
		t.Fatalf("over the limit = %v, want an error", err)
	}
}
