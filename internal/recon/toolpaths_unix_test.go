//go:build unix

package recon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeScanner writes an executable that prints version and records each run
// by appending to a log next to it.
func fakeScanner(t *testing.T, dir, name, version string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	script := "#!/bin/sh\necho ran >> '" + p + ".log'\necho " + name + " " + version + "\n"
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil { //nolint:gosec // test fixture must be executable
		t.Fatal(err)
	}
	return p
}

func ran(path string) bool {
	_, err := os.Stat(path + ".log")
	return err == nil
}

func TestToolResolveExplicitPath(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pinned := fakeScanner(t, dir, "opengrep", "2.1.0")

	t.Run("explicit path is verified and used", func(t *testing.T) {
		got, err := toolOpenGrep.resolve(ctx, pinned)
		if err != nil || got != pinned {
			t.Fatalf("resolve = %q, %v; want %q", got, err, pinned)
		}
	})

	t.Run("relative explicit path is refused", func(t *testing.T) {
		cwd := t.TempDir()
		bin := fakeScanner(t, cwd, "opengrep", "2.1.0")
		t.Chdir(cwd)
		for _, rel := range []string{"./opengrep", "opengrep"} {
			got, err := toolOpenGrep.resolve(ctx, rel)
			if !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "not absolute") {
				t.Errorf("resolve(%q) = %q, %v; want a not-absolute refusal", rel, got, err)
			}
		}
		if ran(bin) {
			t.Error("a relative explicit path must not run the binary it happens to name")
		}
	})

	t.Run("explicit path never falls back to the env override or PATH", func(t *testing.T) {
		other := fakeScanner(t, t.TempDir(), "opengrep", "2.1.0")
		t.Setenv("ZT_OPENGREP", other)
		t.Setenv("PATH", filepath.Dir(other))
		_, err := toolOpenGrep.resolve(ctx, filepath.Join(dir, "missing"))
		if !errors.Is(err, errUnavailable) {
			t.Fatalf("err = %v, want errUnavailable", err)
		}
		if ran(other) {
			t.Error("a missing explicit path must not fall back to another install")
		}
	})

	t.Run("explicit path older than the pin is refused", func(t *testing.T) {
		old := fakeScanner(t, t.TempDir(), "opengrep", "1.22.0")
		if _, err := toolOpenGrep.resolve(ctx, old); !errors.Is(err, errUnavailable) {
			t.Fatalf("err = %v, want errUnavailable for an old version", err)
		}
	})

	t.Run("empty explicit path uses env-then-PATH discovery", func(t *testing.T) {
		env := fakeScanner(t, t.TempDir(), "opengrep", "2.1.0")
		t.Setenv("ZT_OPENGREP", env)
		got, err := toolOpenGrep.resolve(ctx, "")
		if err != nil || got != env {
			t.Fatalf("resolve = %q, %v; want the ZT_OPENGREP binary %q", got, err, env)
		}
	})
}

func TestToolPathsPinsAnalyzers(t *testing.T) {
	b := New(ToolPaths(map[string]string{"opengrep": "/opt/og", "gitleaks": "/opt/gl"}))
	want := map[string]string{"opengrep": "/opt/og", "ast-grep": "", "osv-scanner": "", "gitleaks": "/opt/gl"}
	got := map[string]string{}
	for _, a := range b.analyzers {
		switch a := a.(type) {
		case openGrep:
			got["opengrep"] = a.path
		case astGrep:
			got["ast-grep"] = a.path
		case osvScanner:
			got["osv-scanner"] = a.path
		case gitleaks:
			got["gitleaks"] = a.path
		default:
			t.Fatalf("unexpected analyzer %T", a)
		}
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s path = %q, want %q", k, got[k], v)
		}
	}
	if len(got) != 4 {
		t.Errorf("analyzers = %v, want all four", got)
	}
}
