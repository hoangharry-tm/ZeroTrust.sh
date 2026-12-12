package pipeline

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInsideTree(t *testing.T) {
	srcGiven := t.TempDir()
	root, _, err := CheckTarget(srcGiven, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	write := func(p string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // test fixture
			t.Fatal(err)
		}
		return p
	}
	link := func(target, at string) string {
		t.Helper()
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
		return at
	}

	inTree := write(filepath.Join(srcGiven, ".tools", "bin", "opengrep"))
	outTool := write(filepath.Join(outside, "bin", "opengrep"))
	linkOutToIn := link(inTree, filepath.Join(outside, "evil"))
	linkInToOut := link(outTool, filepath.Join(srcGiven, "tool-link"))

	cases := []struct {
		name string
		path string
		want bool
	}{
		{"binary in the tree", inTree, true},
		{"binary outside", outTool, false},
		{"link outside pointing into the tree", linkOutToIn, true},
		{"link placed in the tree pointing outside", linkInToOut, true},
		{"the root itself", srcGiven, true},
	}
	for _, c := range cases {
		got, err := InsideTree(root, c.path)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: InsideTree(%q) = %v, want %v", c.name, c.path, got, c.want)
		}
	}
}

func TestCheckTargetRejectsMissingOrFileSource(t *testing.T) {
	if _, _, err := CheckTarget(filepath.Join(t.TempDir(), "nope"), t.TempDir()); err == nil {
		t.Error("a missing source directory must be refused")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CheckTarget(f, t.TempDir()); err == nil {
		t.Error("a source that is a file must be refused")
	}
	if _, _, err := CheckTarget("", t.TempDir()); err == nil {
		t.Error("an empty source must be refused")
	}
}

// caseInsensitiveFS reports whether dir's filesystem ignores case.
func caseInsensitiveFS(t *testing.T, dir string) bool {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "CaseProbe"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := os.Stat(filepath.Join(dir, "caseprobe"))
	return err == nil
}

func TestContainmentSeesThroughCaseAliases(t *testing.T) {
	parent := t.TempDir()
	if !caseInsensitiveFS(t, parent) {
		t.Skip("filesystem is case-sensitive: a case variant names a different directory")
	}
	src := filepath.Join(parent, "CaseApp")
	alias := filepath.Join(parent, "caseapp")
	tool := filepath.Join(src, ".tools", "bin", "opengrep")
	if err := os.MkdirAll(filepath.Dir(tool), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, nil, 0o700); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	root, _, err := CheckTarget(src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	inside, err := InsideTree(root, filepath.Join(alias, ".tools", "bin", "opengrep"))
	if err != nil {
		t.Fatal(err)
	}
	if !inside {
		t.Error("a case-variant path to a tool in the tree must count as inside it")
	}
	if _, _, err := CheckTarget(src, filepath.Join(alias, "runs")); err == nil {
		t.Error("an output root spelled with a case variant of the tree must be refused")
	}
	if _, _, err := CheckTarget(alias, filepath.Join(src, "runs")); err == nil {
		t.Error("a target spelled with a case variant must still contain its own runs dir")
	}
}

func TestContainmentFollowsDirectorySymlinksInTree(t *testing.T) {
	src := t.TempDir()
	elsewhere := t.TempDir()
	tool := filepath.Join(elsewhere, "bin", "opengrep")
	if err := os.MkdirAll(filepath.Dir(tool), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, nil, 0o700); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(src, ".tools")); err != nil {
		t.Fatal(err)
	}
	root, _, err := CheckTarget(src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	inside, err := InsideTree(root, filepath.Join(src, ".tools", "bin", "opengrep"))
	if err != nil {
		t.Fatal(err)
	}
	if !inside {
		t.Error("a tool reached through a directory symlink placed in the tree must count as inside it")
	}
	if _, _, err := CheckTarget(src, filepath.Join(src, ".tools", "runs")); err == nil {
		t.Error("an output root reached through a directory symlink in the tree must be refused")
	}
}

func TestContainmentAppliesDotDotAfterSymlinks(t *testing.T) {
	// outside/link -> src/sub, so outside/link/../x is src/x to the kernel
	// even though it cleans lexically to outside/x.
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(filepath.Join(src, "sub"), filepath.Join(outside, "link")); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	viaLink := func(name string) string { return filepath.Join(outside, "link") + sep + ".." + sep + name }

	// A tool path goes to the kernel as given, so it is judged the kernel's way.
	inside, err := InsideTree(src, viaLink("tool"))
	if err != nil || !inside {
		t.Errorf("InsideTree(%q) = %v, %v; the kernel resolves it into the tree", viaLink("tool"), inside, err)
	}

	// The output root is written under its cleaned form (outside/runs), so
	// that is what is checked and what is returned to write to.
	_, out, err := CheckTarget(src, viaLink("runs"))
	if err != nil {
		t.Fatalf("CheckTarget(%q): %v; it is written to outside/runs, which is outside the tree", viaLink("runs"), err)
	}
	if want := filepath.Join(outside, "runs"); out != want {
		t.Errorf("output root = %q, want the cleaned %q", out, want)
	}
}

// TestCheckTargetJudgesTheOutputRootItReturns covers output roots whose ".."
// the kernel and filepath.Join resolve differently. The writer joins, so the
// joined (cleaned) path is the one that must be refused.
func TestCheckTargetJudgesTheOutputRootItReturns(t *testing.T) {
	sep := string(filepath.Separator)

	t.Run("dot-dot past a missing component", func(t *testing.T) {
		// parent/outside/missing/../../tgt/runs: the kernel walk stops at
		// "missing", but the cleaned path is parent/tgt/runs, inside the tree.
		parent := t.TempDir()
		src := filepath.Join(parent, "tgt")
		outside := filepath.Join(parent, "outside")
		for _, d := range []string{src, outside} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		out := outside + sep + "missing" + sep + ".." + sep + ".." + sep + "tgt" + sep + "runs"
		if _, _, err := CheckTarget(src, out); err == nil {
			t.Errorf("output root %q is written under %s and must be refused", out, filepath.Join(src, "runs"))
		}
	})

	t.Run("dot-dot after a symlink to elsewhere", func(t *testing.T) {
		// dir/L -> elsewhere/deep, so the kernel takes dir/L/../tgt/runs to
		// elsewhere/tgt/runs, but the cleaned path is dir/tgt/runs.
		dir := t.TempDir()
		src := filepath.Join(dir, "tgt")
		if err := os.Mkdir(src, 0o700); err != nil {
			t.Fatal(err)
		}
		deep := filepath.Join(t.TempDir(), "deep")
		if err := os.Mkdir(deep, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(deep, filepath.Join(dir, "L")); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "L") + sep + ".." + sep + "tgt" + sep + "runs"
		if _, _, err := CheckTarget(src, out); err == nil {
			t.Errorf("output root %q is written under %s and must be refused", out, filepath.Join(src, "runs"))
		}
	})

	t.Run("relative root is returned absolute", func(t *testing.T) {
		src := t.TempDir()
		wd := t.TempDir()
		t.Chdir(wd)
		_, out, err := CheckTarget(src, "runs")
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(wd, "runs"); out != want {
			// macOS temp dirs sit behind /var -> /private/var; Getwd may
			// report either spelling, so compare by identity of the parent.
			a, aerr := os.Stat(filepath.Dir(out))
			b, berr := os.Stat(wd)
			if aerr != nil || berr != nil || !os.SameFile(a, b) || filepath.Base(out) != "runs" || !filepath.IsAbs(out) {
				t.Errorf("output root = %q, want %q", out, want)
			}
		}
	})
}
