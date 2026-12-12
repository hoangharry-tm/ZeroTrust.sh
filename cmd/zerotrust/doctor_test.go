package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSemver(t *testing.T) {
	cases := []struct {
		in   string
		want semver
		ok   bool
	}{
		{"1.22.0", semver{1, 22, 0}, true},
		{"ast-grep 0.44.0", semver{0, 44, 0}, true},
		{"osv-scanner version: 2.4.0\ncommit abc", semver{2, 4, 0}, true},
		{"v8.30.1 (release)", semver{8, 30, 1}, true},
		{"no version here", semver{}, false},
	}
	for _, c := range cases {
		got, ok := parseSemver(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseSemver(%q) = %v,%v want %v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestSemverAtLeast(t *testing.T) {
	cases := []struct {
		v, min semver
		want   bool
	}{
		{semver{2, 1, 0}, semver{2, 0, 0}, true},
		{semver{2, 0, 0}, semver{2, 0, 0}, true},
		{semver{1, 22, 0}, semver{2, 0, 0}, false}, // opengrep 1.22 is NOT >= 2.0
		{semver{0, 44, 0}, semver{0, 44, 0}, true},
		{semver{0, 43, 9}, semver{0, 44, 0}, false},
		{semver{8, 30, 1}, semver{8, 19, 0}, true},
	}
	for _, c := range cases {
		if got := c.v.atLeast(c.min); got != c.want {
			t.Errorf("%s.atLeast(%s) = %v want %v", c.v, c.min, got, c.want)
		}
	}
}

func TestResolveToolPrecedence(t *testing.T) {
	tool := externalTool{name: "opengrep", envVar: "ZT_OPENGREP", versionArgs: []string{"--version"}, min: semver{2, 0, 0}}

	t.Run("prefers .tools/bin over PATH and env", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		pinned := filepath.Join(dir, toolsBinDir, "opengrep")
		if err := os.MkdirAll(filepath.Dir(pinned), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pinned, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ZT_OPENGREP", filepath.Join(dir, "elsewhere"))
		got, err := resolveTool(tool)
		if err != nil || got != pinned {
			t.Fatalf("resolveTool = %q, %v; want %q", got, err, pinned)
		}
	})

	t.Run("env override used when no pinned binary", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir) // no .tools/bin here
		envBin := filepath.Join(dir, "myopengrep")
		if err := os.WriteFile(envBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ZT_OPENGREP", envBin)
		got, err := resolveTool(tool)
		if err != nil || got != envBin {
			t.Fatalf("resolveTool = %q, %v; want %q", got, err, envBin)
		}
	})

	t.Run("env pointing at a missing file errors", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		t.Setenv("ZT_OPENGREP", filepath.Join(dir, "nope"))
		if _, err := resolveTool(tool); err == nil {
			t.Error("want error when ZT_OPENGREP points at a missing file")
		}
	})
}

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
