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
	writeBin := func(t *testing.T, p string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("prefers the pinned dir over env and PATH", func(t *testing.T) {
		pinnedDir := t.TempDir()
		pinned := writeBin(t, filepath.Join(pinnedDir, "opengrep"))
		t.Setenv("ZT_OPENGREP", writeBin(t, filepath.Join(t.TempDir(), "elsewhere")))
		got, err := resolveTool(tool, pinnedDir)
		if err != nil || got != pinned {
			t.Fatalf("resolveTool = %q, %v; want %q", got, err, pinned)
		}
	})

	t.Run("never looks in the working directory", func(t *testing.T) {
		cwd := t.TempDir()
		writeBin(t, filepath.Join(cwd, ".tools", "bin", "opengrep"))
		t.Chdir(cwd)
		t.Setenv("ZT_OPENGREP", "")
		t.Setenv("PATH", t.TempDir())
		if got, err := resolveTool(tool, t.TempDir()); err == nil {
			t.Fatalf("resolveTool = %q; the working directory's .tools/bin must not be used", got)
		}
	})

	t.Run("env override used when no pinned binary", func(t *testing.T) {
		envBin := writeBin(t, filepath.Join(t.TempDir(), "myopengrep"))
		t.Setenv("ZT_OPENGREP", envBin)
		got, err := resolveTool(tool, t.TempDir())
		if err != nil || got != envBin {
			t.Fatalf("resolveTool = %q, %v; want %q", got, err, envBin)
		}
	})

	t.Run("env pointing at a missing file errors", func(t *testing.T) {
		t.Setenv("ZT_OPENGREP", filepath.Join(t.TempDir(), "nope"))
		if _, err := resolveTool(tool, ""); err == nil {
			t.Error("want error when ZT_OPENGREP points at a missing file")
		}
	})

	t.Run("relative env value is refused", func(t *testing.T) {
		dir := t.TempDir()
		writeBin(t, filepath.Join(dir, "opengrep"))
		t.Chdir(dir)
		for _, v := range []string{"opengrep", "./opengrep"} {
			t.Setenv("ZT_OPENGREP", v)
			_, err := resolveTool(tool, "")
			if err == nil || !strings.Contains(err.Error(), "absolute path") {
				t.Errorf("ZT_OPENGREP=%q: err = %v, want an absolute-path error", v, err)
			}
		}
	})
}

func TestPinnedToolsDirIsBesideTheBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(filepath.Dir(filepath.Dir(exe)), ".tools", "bin")
	t.Chdir(t.TempDir())
	if got := pinnedToolsDir(); got != want {
		t.Errorf("pinnedToolsDir = %q, want %q (relative to the executable, not the working directory)", got, want)
	}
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
