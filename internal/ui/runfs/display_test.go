package runfs

import (
	"os"
	"path/filepath"
	"testing"
)

// The working directories every display rule is checked from: the root,
// an ancestor of the run, the run directory itself, and a symlink to it.
// No result may depend on which.
func displayWDs(t *testing.T) (run string, wds []string) {
	t.Helper()
	base := t.TempDir()
	run = filepath.Join(base, "private", "demo-runs", "20261214-063740-2560")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	wds = []string{"/", base, filepath.Join(base, "private"), run}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(run, link); err == nil {
		wds = append(wds, link)
	}
	return run, wds
}

func TestRunDirName(t *testing.T) {
	run, wds := displayWDs(t)
	for _, wd := range wds {
		t.Run(wd, func(t *testing.T) {
			t.Chdir(wd)
			for _, tc := range []struct{ in, want string }{
				{"", ""},
				{"  ", ""},
				{run, "20261214-063740-2560"},
				{run + "/", "20261214-063740-2560"},
				{"runs/20261214-063740-2560", "20261214-063740-2560"},
				{"../elsewhere/runs/x", "x"},
				{"/home/someone/private/demo-runs/run-b", "run-b"},
				{"/", "/"},
			} {
				if got := RunDirName(tc.in); got != tc.want {
					t.Errorf("RunDirName(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})
	}
	// "." is the working directory: only its final element is shown.
	t.Chdir(run)
	if got := RunDirName("."); got != "20261214-063740-2560" {
		t.Errorf(`RunDirName(".") in the run directory = %q`, got)
	}
	if got := RunDirName(".."); got != "demo-runs" {
		t.Errorf(`RunDirName("..") = %q`, got)
	}
}

func TestSettingsPath(t *testing.T) {
	_, wds := displayWDs(t)
	for _, wd := range wds {
		t.Run(wd, func(t *testing.T) {
			t.Chdir(wd)
			for _, tc := range []struct{ in, want string }{
				{"", ""},
				{"testdata/vulnapp", "testdata/vulnapp"},
				{"./testdata/vulnapp/", "testdata/vulnapp"},
				{"testdata/vulnapp/compose.yaml", "testdata/vulnapp/compose.yaml"},
				{"a/../b", "b"},
				{".", "."},
				{"../private/app", "app"},
				{"../..", "../.."},
				{"/home/someone/private/app", "app"},
				{"/home/someone/private/app/compose.yaml", "compose.yaml"},
				{"/home/someone/private/app/zerotrust.yaml", "zerotrust.yaml"},
				{"/", "/"},
			} {
				if got := SettingsPath(tc.in); got != tc.want {
					t.Errorf("SettingsPath(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})
	}
}
