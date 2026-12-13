//go:build unix

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// markerTool writes an executable at path that records it ran by creating
// marker, and prints a version every probe accepts.
func markerTool(t *testing.T, path, marker string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// Shell builtins only, so the script works under any PATH a test sets.
	script := "#!/bin/sh\n: > '" + marker + "'\necho 99.0.0\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // test fixture must be executable
		t.Fatal(err)
	}
}

func staticRunConfig(target, out string) runConfig {
	return runConfig{
		target:      core.Target{SourceDir: target},
		provider:    agent.ProviderOllama,
		model:       "m",
		contextMode: core.ContextSourceStatic, // needs the scanners
		out:         out,
	}
}

// assertRefused checks that runPipeline failed to start with exit status 1,
// mentioning want, and that marker was never created.
func assertRefused(t *testing.T, err error, want, marker string) {
	t.Helper()
	if err == nil {
		t.Fatal("run must be refused")
	}
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Errorf("err = %v, want exit status 1", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want it to mention %q", err, want)
	}
	if _, serr := os.Stat(marker); !os.IsNotExist(serr) {
		t.Fatalf("a binary ran (marker %s exists)", marker)
	}
}

// TestRunRefusesToolsFromTargetTree is the regression test for running
// zerotrust from inside an untrusted checkout: a tool binary the target ships,
// however it is reached, is refused before it can execute.
func TestRunRefusesToolsFromTargetTree(t *testing.T) {
	t.Run("pinned tools dir inside the tree", func(t *testing.T) {
		target := t.TempDir()
		marker := filepath.Join(t.TempDir(), "ran")
		markerTool(t, filepath.Join(target, ".tools", "bin", "opengrep"), marker)
		t.Setenv("PATH", t.TempDir()) // no docker, so nothing else is executed either
		t.Chdir(t.TempDir())
		cfg := staticRunConfig(target, t.TempDir())
		cfg.toolsDir = filepath.Join(target, ".tools", "bin")
		err := runPipeline(context.Background(), io.Discard, io.Discard, cfg, runUI{mode: uiNone})
		assertRefused(t, err, "inside the target source tree", marker)
	})

	t.Run("case variant of the tree in a ZT_ override", func(t *testing.T) {
		parent := t.TempDir()
		target := filepath.Join(parent, "CaseApp")
		marker := filepath.Join(t.TempDir(), "ran")
		markerTool(t, filepath.Join(target, "bin", "opengrep"), marker)
		if _, err := os.Stat(filepath.Join(parent, "caseapp")); err != nil {
			t.Skip("filesystem is case-sensitive")
		}
		t.Setenv("ZT_OPENGREP", filepath.Join(parent, "caseapp", "bin", "opengrep"))
		t.Setenv("PATH", t.TempDir())
		t.Chdir(t.TempDir())
		err := runPipeline(context.Background(), io.Discard, io.Discard, staticRunConfig(target, t.TempDir()), runUI{mode: uiNone})
		assertRefused(t, err, "inside the target source tree", marker)
	})

	t.Run("ZT_ override into the tree", func(t *testing.T) {
		target := t.TempDir()
		marker := filepath.Join(t.TempDir(), "ran")
		tool := filepath.Join(target, "vendor", "gitleaks")
		markerTool(t, tool, marker)
		t.Setenv("ZT_GITLEAKS", tool)
		t.Setenv("PATH", t.TempDir())
		t.Chdir(t.TempDir())
		err := runPipeline(context.Background(), io.Discard, io.Discard, staticRunConfig(target, t.TempDir()), runUI{mode: uiNone})
		assertRefused(t, err, "inside the target source tree", marker)
	})

	t.Run("symlink outside pointing into the tree", func(t *testing.T) {
		target := t.TempDir()
		marker := filepath.Join(t.TempDir(), "ran")
		tool := filepath.Join(target, "bin", "ast-grep")
		markerTool(t, tool, marker)
		link := filepath.Join(t.TempDir(), "ast-grep")
		if err := os.Symlink(tool, link); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ZT_ASTGREP", link)
		t.Setenv("PATH", t.TempDir())
		t.Chdir(t.TempDir())
		err := runPipeline(context.Background(), io.Discard, io.Discard, staticRunConfig(target, t.TempDir()), runUI{mode: uiNone})
		assertRefused(t, err, "inside the target source tree", marker)
	})

	t.Run("docker on PATH inside the tree", func(t *testing.T) {
		target := t.TempDir()
		marker := filepath.Join(t.TempDir(), "ran")
		markerTool(t, filepath.Join(target, "bin", "docker"), marker)
		t.Setenv("PATH", filepath.Join(target, "bin"))
		t.Chdir(t.TempDir())
		cfg := staticRunConfig(target, t.TempDir())
		cfg.contextMode = core.ContextBlackbox // docker only
		err := runPipeline(context.Background(), io.Discard, io.Discard, cfg, runUI{mode: uiNone})
		assertRefused(t, err, "inside the target source tree", marker)
	})
}

// TestRunChecksPathsBeforeAnyTool proves the order: an output root inside the
// target is refused before preflight resolves or runs anything, even tools
// that live safely outside the tree.
func TestRunChecksPathsBeforeAnyTool(t *testing.T) {
	target := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	bin := t.TempDir()
	markerTool(t, filepath.Join(bin, "docker"), marker)
	markerTool(t, filepath.Join(bin, "opengrep"), marker)
	t.Setenv("PATH", bin)
	t.Chdir(t.TempDir())
	err := runPipeline(context.Background(), io.Discard, io.Discard, staticRunConfig(target, filepath.Join(target, "runs")), runUI{mode: uiNone})
	assertRefused(t, err, "inside the target source tree", marker)
}

// TestResolvePreflightRecordsToolchain checks the happy path: tools outside
// the target are probed and their resolved paths and versions recorded, which
// is what the pipeline hands to recon.
func TestResolvePreflightRecordsToolchain(t *testing.T) {
	target := t.TempDir()
	root, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"docker", "opengrep", "ast-grep", "osv-scanner", "gitleaks"} {
		markerTool(t, filepath.Join(bin, name), marker)
	}
	t.Setenv("PATH", bin)
	// An operator's ZT_* overrides outrank PATH; clear them so the test sees
	// only the marker tools it put there.
	for _, tool := range externalTools {
		t.Setenv(tool.envVar, "")
	}
	t.Chdir(t.TempDir())

	tc, results, err := resolvePreflight(context.Background(), true, root, t.TempDir())
	if err != nil {
		t.Fatalf("resolvePreflight: %v", err)
	}
	if len(results) != 6 {
		t.Errorf("results = %d, want docker, compose and four scanners", len(results))
	}
	if tc.dockerVersion != "99.0.0" || tc.composeVersion != "99.0.0" {
		t.Errorf("docker/compose versions = %q/%q", tc.dockerVersion, tc.composeVersion)
	}
	// The recorded path is the canonical one (symlinks resolved), which is
	// what the probe ran and what recon will run.
	realBin, err := filepath.EvalSymlinks(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"opengrep", "ast-grep", "osv-scanner", "gitleaks"} {
		if tc.scannerPaths[name] != filepath.Join(realBin, name) || tc.scannerVersions[name] != "99.0.0" {
			t.Errorf("%s: path=%q version=%q", name, tc.scannerPaths[name], tc.scannerVersions[name])
		}
	}

	// Without the static modes, no scanner is probed at all.
	tc, results, err = resolvePreflight(context.Background(), false, root, t.TempDir())
	if err != nil || len(results) != 2 || len(tc.scannerPaths) != 0 {
		t.Errorf("no-scanner preflight = %d results, %v paths, err %v", len(results), tc.scannerPaths, err)
	}
}

// TestPreflightUsesOneCanonicalPath checks that a ZT_* override reached
// through a symlink is recorded (and so handed to recon) as the file the
// probe actually ran, not as the name the operator typed.
func TestPreflightUsesOneCanonicalPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"docker", "ast-grep", "osv-scanner", "gitleaks"} {
		markerTool(t, filepath.Join(bin, name), marker)
	}
	real := filepath.Join(t.TempDir(), "opengrep-2.1.0")
	markerTool(t, real, marker)
	link := filepath.Join(t.TempDir(), "opengrep")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZT_OPENGREP", link)
	t.Setenv("PATH", bin)
	t.Chdir(t.TempDir())

	tc, _, err := resolvePreflight(context.Background(), true, root, t.TempDir())
	if err != nil {
		t.Fatalf("resolvePreflight: %v", err)
	}
	want, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	if got := tc.scannerPaths["opengrep"]; got != want {
		t.Errorf("opengrep path = %q, want the canonical %q", got, want)
	}
}

// TestDoctorIgnoresWorkingDirectoryTools runs doctor's checks from inside a
// directory that ships .tools/bin binaries: none may run.
func TestDoctorIgnoresWorkingDirectoryTools(t *testing.T) {
	cwd := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"opengrep", "ast-grep", "osv-scanner", "gitleaks"} {
		markerTool(t, filepath.Join(cwd, ".tools", "bin", name), marker)
	}
	t.Chdir(cwd)
	t.Setenv("PATH", t.TempDir())
	for _, env := range []string{"ZT_OPENGREP", "ZT_ASTGREP", "ZT_OSV", "ZT_GITLEAKS"} {
		t.Setenv(env, "")
	}
	results := runChecks(context.Background(), t.TempDir())
	if err := summarizeChecks(results); err == nil {
		t.Error("doctor should report the scanners missing")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("doctor ran a binary from the working directory's .tools/bin")
	}
}
