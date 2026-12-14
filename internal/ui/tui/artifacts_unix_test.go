//go:build unix

package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// notesText joins an artifacts' notes for matching.
func notesText(a artifacts) string {
	var b strings.Builder
	for _, n := range a.notes {
		b.WriteString(n.Text + "\n")
	}
	return b.String()
}

// Run-directory files that are FIFOs are refused without blocking, and
// symlinks are not followed out of the run directory; each refusal is a note.
func TestLoadArtifactsRefusesFIFOsAndSymlinks(t *testing.T) {
	t.Run("fifo", func(t *testing.T) {
		dir := runDir(t)
		for _, f := range []string{"run.json", "proxy.jsonl", filepath.Join("pocs", runID+"-003.json")} {
			p := filepath.Join(dir, f)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		}
		evs := fixture(t, "vulnapp-full")
		done := make(chan artifacts, 1)
		go func() { done <- loadArtifacts(dir, evs) }()
		select {
		case a := <-done:
			got := notesText(a)
			for _, want := range []string{"run.json could not be read: not a regular file: it is a FIFO", "proxy.jsonl was skipped: not a regular file: it is a FIFO"} {
				if !strings.Contains(got, want) {
					t.Errorf("missing note %q in:\n%s", want, got)
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatal("loadArtifacts hung on a FIFO in the run directory")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		outside := runDir(t)
		dir := runDir(t)
		for _, f := range []string{"run.json", "proxy.jsonl"} {
			p := filepath.Join(dir, f)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, f), p); err != nil {
				t.Fatal(err)
			}
		}
		a := loadArtifacts(dir, fixture(t, "vulnapp-full"))
		if a.runID != "" || len(a.calls) != 0 {
			t.Errorf("a symlinked file was followed: run id %q, %d proxy exchanges", a.runID, len(a.calls))
		}
		got := notesText(a)
		for _, want := range []string{"run.json could not be read: not a regular file: it is a symlink", "proxy.jsonl was skipped: not a regular file: it is a symlink"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing note %q in:\n%s", want, got)
			}
		}
	})
}

// A pocs/ that is a symlink is not followed out of the run directory, for
// the evidence or for the per-candidate check; a pocs/ that is a file is
// refused the same way. Each is one note.
func TestLoadArtifactsRefusesNonDirectoryPoCs(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(t *testing.T, dir string)
		note string
	}{
		{"symlink", func(t *testing.T, dir string) {
			if err := os.Symlink(filepath.Join(runDir(t), "pocs"), filepath.Join(dir, "pocs")); err != nil {
				t.Fatal(err)
			}
		}, "pocs/ is a symlink (not followed): no oracle evidence was read"},
		{"file", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "pocs"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "pocs/ is a file, not a directory: no oracle evidence was read"},
		// pocs/ that cannot be read: one note for the folder, none for
		// each confirmed candidate's file, which may well be there.
		{"unreadable", func(t *testing.T, dir string) {
			if os.Geteuid() == 0 {
				t.Skip("root reads a mode-000 directory")
			}
			p := filepath.Join(dir, "pocs")
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(p, 0o700) })
		}, "pocs/ could not be read: permission denied"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := runDir(t)
			if err := os.RemoveAll(filepath.Join(dir, "pocs")); err != nil {
				t.Fatal(err)
			}
			c.make(t, dir)
			a := loadArtifacts(dir, fixture(t, "vulnapp-full"))
			if len(a.evidence) != 0 {
				t.Errorf("evidence read through pocs/: %d exchange(s)", len(a.evidence))
			}
			got := notesText(a)
			if strings.Count(got, c.note) != 1 {
				t.Errorf("want the note %q once in:\n%s", c.note, got)
			}
			if strings.Contains(got, ".json is missing") {
				t.Errorf("per-candidate check looked through pocs/:\n%s", got)
			}
			if a.runID == "" {
				t.Error("run.json was not read")
			}
		})
	}
}

// TestNonRegularPoCsParity: a pocs/*.json that is a symlink or a directory
// is noted by the TUI in report.html's words, once, even when it is the
// file a confirmed candidate names.
func TestNonRegularPoCsParity(t *testing.T) {
	dir := t.TempDir()
	confirmedRun(t, dir, "s")
	outside := filepath.Join(t.TempDir(), "s.json")
	writeJSON(t, outside, pocFinding("s", "/outside"))
	if err := os.Symlink(outside, filepath.Join(dir, "pocs", "s.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "pocs", "d.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := loadArtifacts(dir, nil)
	page := reportPage(t, dir)
	for _, want := range []string{"pocs/s.json was skipped: it is a symlink (not followed)", "pocs/d.json was skipped: it is a directory"} {
		bothHave(t, a, page, want)
	}
	if n := strings.Count(noteTexts(a), "pocs/s.json"); n != 1 {
		t.Errorf("%d TUI notes name pocs/s.json, want 1:\n%s", n, noteTexts(a))
	}
	if a.evidence["s"] != nil || strings.Contains(page, "/outside") {
		t.Error("a symlinked pocs file was followed")
	}
}

// TestProxyOpenNoteParity: when proxy.jsonl is there but cannot be opened
// (a directory, a FIFO, a symlink), both views say so in the same words
// (runfs.ProxyOpenNote).
func TestProxyOpenNoteParity(t *testing.T) {
	for _, tc := range []struct {
		name, what string
		make       func(path string) error
	}{
		{"directory", "a directory", func(p string) error { return os.Mkdir(p, 0o700) }},
		{"fifo", "a FIFO", func(p string) error { return syscall.Mkfifo(p, 0o600) }},
		{"symlink", "a symlink (not followed)", func(p string) error { return os.Symlink(filepath.Join(filepath.Dir(p), "run.json"), p) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			confirmedRun(t, dir, "a")
			writeJSON(t, filepath.Join(dir, "pocs", "a.json"), pocFinding("a", "/poc"))
			if err := tc.make(filepath.Join(dir, "proxy.jsonl")); err != nil {
				t.Skipf("%s: %v", tc.name, err)
			}
			want := runfs.ProxyOpenNote(fmt.Errorf("%w: it is %s", runfs.ErrNotRegular, tc.what))
			done := make(chan artifacts, 1)
			go func() { done <- loadArtifacts(dir, nil) }()
			select {
			case a := <-done:
				bothHave(t, a, reportPage(t, dir), want)
			case <-time.After(5 * time.Second):
				t.Fatal("loadArtifacts hung on proxy.jsonl")
			}
		})
	}
}
