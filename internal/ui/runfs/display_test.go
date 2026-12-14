package runfs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDisplayPath(t *testing.T) {
	wd := "/home/someone/work/zt"
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"  ", ""},
		{"runs/20261214-063740-2560", "runs/20261214-063740-2560"},
		{"./runs/x/", "runs/x"},
		{".", "."},
		{"../elsewhere/runs/x", "x"},
		{"..", "work"},
		{"/home/someone/work/zt/runs/x", "runs/x"},
		{"/home/someone/work/zt", "."},
		{"/home/someone/work", "work"},
		{"/home/someone/work/ztx/runs/x", "x"},
		{"/home/someone/private/demo-runs/run-b", "run-b"},
		{"/home/someone/private/demo-runs/run-b/", "run-b"},
		{"/", "/"},
	} {
		if got := displayPath(tc.in, wd); got != tc.want {
			t.Errorf("displayPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := displayPath("/a/b/c", ""); got != "c" {
		t.Errorf("no working directory: %q, want the final element", got)
	}
	if got := displayPath("../x", ""); got != "x" {
		t.Errorf("no working directory, relative outside: %q", got)
	}
}

// TestDisplayPathSymlinkedWD: a working directory reached through a
// symlink still contains the run directory named by its real path.
func TestDisplayPathSymlinkedWD(t *testing.T) {
	real := t.TempDir()
	if err := os.MkdirAll(filepath.Join(real, "runs", "r1"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	realRun, err := filepath.EvalSymlinks(filepath.Join(real, "runs", "r1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := displayPath(realRun, link); got != filepath.Join("runs", "r1") {
		t.Errorf("got %q, want runs/r1", got)
	}
	t.Chdir(real)
	if got := DisplayPath(filepath.Join(real, "runs", "r1")); got != filepath.Join("runs", "r1") {
		t.Errorf("DisplayPath from the working directory: %q", got)
	}
}
