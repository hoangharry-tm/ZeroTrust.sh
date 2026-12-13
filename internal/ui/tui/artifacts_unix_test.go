//go:build unix

package tui

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
			for _, want := range []string{"run.json unreadable: not a regular file: it is a FIFO", "proxy.jsonl unreadable: not a regular file: it is a FIFO"} {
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
		if a.runID != "" || len(a.proxy) != 0 {
			t.Errorf("a symlinked file was followed: run id %q, %d proxy exchanges", a.runID, len(a.proxy))
		}
		got := notesText(a)
		for _, want := range []string{"run.json unreadable: not a regular file: it is a symlink", "proxy.jsonl unreadable: not a regular file: it is a symlink"} {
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
			if strings.Contains(got, ".json missing") {
				t.Errorf("per-candidate check looked through pocs/:\n%s", got)
			}
			if a.runID == "" {
				t.Error("run.json was not read")
			}
		})
	}
}
