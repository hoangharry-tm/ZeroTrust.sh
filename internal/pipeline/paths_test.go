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
