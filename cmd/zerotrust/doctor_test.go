package main

import (
	"errors"
	"strings"
	"testing"
)

func TestSummarizeChecks(t *testing.T) {
	t.Run("all required ok", func(t *testing.T) {
		res := []checkResult{
			{name: "docker daemon", required: true, version: "29.0"},
			{name: "opengrep", required: true, version: "1.0"},
		}
		if err := summarizeChecks(res); err != nil {
			t.Errorf("want nil, got %v", err)
		}
	})

	t.Run("optional failure is tolerated", func(t *testing.T) {
		res := []checkResult{
			{name: "docker daemon", required: true, version: "29.0"},
			{name: "lsp", required: false, err: errors.New("absent")},
		}
		if err := summarizeChecks(res); err != nil {
			t.Errorf("optional failure should not fail doctor: %v", err)
		}
	})

	t.Run("required failures are named", func(t *testing.T) {
		res := []checkResult{
			{name: "docker daemon", required: true, err: errors.New("dead")},
			{name: "opengrep", required: true, err: errors.New("absent")},
			{name: "ast-grep", required: true, version: "0.44"},
		}
		err := summarizeChecks(res)
		if err == nil {
			t.Fatal("want error")
		}
		if !strings.Contains(err.Error(), "docker daemon") || !strings.Contains(err.Error(), "opengrep") {
			t.Errorf("error should name both missing deps: %v", err)
		}
		if strings.Contains(err.Error(), "ast-grep") {
			t.Errorf("error should not name a passing dep: %v", err)
		}
	})
}

func TestFirstLine(t *testing.T) {
	if got := firstLine([]byte("  a\nb\n")); got != "a" {
		t.Errorf("firstLine = %q, want %q", got, "a")
	}
	if got := firstLine([]byte("solo")); got != "solo" {
		t.Errorf("firstLine = %q, want %q", got, "solo")
	}
}
