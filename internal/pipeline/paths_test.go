package pipeline

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInsideTree(t *testing.T) {
	srcGiven := t.TempDir()
	root, err := CheckTarget(srcGiven, t.TempDir())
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
	if _, err := CheckTarget(filepath.Join(t.TempDir(), "nope"), t.TempDir()); err == nil {
		t.Error("a missing source directory must be refused")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckTarget(f, t.TempDir()); err == nil {
		t.Error("a source that is a file must be refused")
	}
	if _, err := CheckTarget("", t.TempDir()); err == nil {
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
	root, err := CheckTarget(src, t.TempDir())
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
	if _, err := CheckTarget(src, filepath.Join(alias, "runs")); err == nil {
		t.Error("an output root spelled with a case variant of the tree must be refused")
	}
	if _, err := CheckTarget(alias, filepath.Join(src, "runs")); err == nil {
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
	root, err := CheckTarget(src, t.TempDir())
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
	if _, err := CheckTarget(src, filepath.Join(src, ".tools", "runs")); err == nil {
		t.Error("an output root reached through a directory symlink in the tree must be refused")
	}
}

func TestContainmentAppliesDotDotAfterSymlinks(t *testing.T) {
	// outside/link -> src/sub, so outside/link/../runs is src/runs to the
	// kernel even though it cleans lexically to outside/runs.
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(filepath.Join(src, "sub"), filepath.Join(outside, "link")); err != nil {
		t.Fatal(err)
	}
	sneaky := filepath.Join(outside, "link") + string(filepath.Separator) + ".." + string(filepath.Separator) + "runs"
	if _, err := CheckTarget(src, sneaky); err == nil {
		t.Errorf("output root %q resolves into the tree and must be refused", sneaky)
	}
	if _, err := CheckTarget(src, filepath.Join(outside, "runs")); err != nil {
		t.Errorf("a plain outside output root must be accepted: %v", err)
	}
}
