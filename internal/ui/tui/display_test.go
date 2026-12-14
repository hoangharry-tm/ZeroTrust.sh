package tui

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestTargetPathHidden: a run.json whose target_dir is an absolute path
// outside the working directory shows only its final element, in the TUI
// header and in report.html's title, heading and settings (with the compose
// file and the harness spec), never the folders above.
func TestTargetPathHidden(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "model": "m",
		"settings": map[string]any{"target_dir": "/home/someone/private-folder/vulnapp", "harness_spec": "/home/someone/private-folder/vulnapp/zerotrust.yaml",
			"compose_file": "/home/someone/private-folder/vulnapp/compose.yaml"}})
	writeEvents(t, dir, nil)
	m := replayModel(t, nil, 120, 44, modeNone, true)
	m.title = ""
	m.setArts(loadArtifacts(dir, nil))
	frame := plain(m.render())
	if strings.Contains(frame, "private-folder") || !strings.Contains(frame, " vulnapp   m ") {
		t.Errorf("TUI header shows the target path:\n%s", lines(frame)[0])
	}
	page := reportPage(t, dir)
	if strings.Contains(page, "private-folder") || !strings.Contains(page, "<h1>vulnapp</h1>") || !strings.Contains(page, "<title>ZeroTrust.sh report · vulnapp</title>") ||
		!strings.Contains(page, "<dd>zerotrust.yaml</dd>") || !strings.Contains(page, "<dd>compose.yaml</dd>") {
		t.Errorf("report.html shows the target path: %s", regexp.MustCompile(`<title>.*</title>|<h1>.*</h1>`).FindAllString(page, -1))
	}
}

// TestNotesNameNoAbsolutePath: a run.json or pocs file that cannot be read
// is named in the notes relative to the run directory, with the operating
// system's cause alone (runfs.ErrText): the TUI and report.html word a
// pocs file's note alike, and neither carries the path it was read at.
func TestNotesNameNoAbsolutePath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 file")
	}
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed": []map[string]any{{"id": id, "class": "ssrf"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(dir, "pocs", id+".json")
	writeJSON(t, locked, pocFinding(id, "/fetch"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	writeEvents(t, dir, nil)
	const want = "pocs/" + id + ".json could not be read: permission denied"
	tuiNotes := func() string {
		var b strings.Builder
		for _, n := range loadArtifacts(dir, nil).notes {
			b.WriteString(n.Text + "\n")
		}
		return b.String()
	}
	if got := tuiNotes(); strings.Contains(got, dir) || !strings.Contains(got, want) {
		t.Errorf("TUI notes:\n%s", got)
	}
	if page := reportPage(t, dir); strings.Contains(page, dir) || !strings.Contains(page, want) {
		t.Errorf("report.html notes: %v", regexp.MustCompile(`<li>[^<]*could not be read[^<]*</li>`).FindAllString(page, -1))
	}

	// run.json itself (report.html is not written without it).
	if err := os.Chmod(filepath.Join(dir, "run.json"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "run.json"), 0o600) })
	if got := tuiNotes(); strings.Contains(got, dir) || !strings.Contains(got, "run.json could not be read: permission denied\n") {
		t.Errorf("TUI notes:\n%s", got)
	}
}

// TestFolderAndLogNotesNameNoAbsolutePath: an unreadable pocs/ folder,
// proxy.jsonl or events.jsonl is named relative to the run directory,
// with the cause alone, in the TUI and report.html alike where both read
// the file.
func TestFolderAndLogNotesNameNoAbsolutePath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 file")
	}
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	writeEvents(t, dir, nil)
	for _, p := range []string{"pocs", "proxy.jsonl"} {
		if p == "pocs" {
			if err := os.MkdirAll(filepath.Join(dir, p), 0o700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(filepath.Join(dir, p), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lock := func(p string) {
		if err := os.Chmod(filepath.Join(dir, p), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, p), 0o700) })
	}
	lock("pocs")
	lock("proxy.jsonl")
	var tui strings.Builder
	for _, n := range loadArtifacts(dir, nil).notes {
		tui.WriteString(n.Text + "\n")
	}
	page := reportPage(t, dir)
	for _, want := range []string{"pocs/ could not be read: permission denied", "proxy.jsonl was skipped: permission denied"} {
		if !strings.Contains(tui.String(), want) {
			t.Errorf("TUI notes lack %q:\n%s", want, tui.String())
		}
		if !strings.Contains(page, want) {
			t.Errorf("report.html lacks %q", want)
		}
	}
	lock("events.jsonl")
	page = reportPage(t, dir)
	if !strings.Contains(page, "events.jsonl was skipped: permission denied") {
		t.Error("report.html lacks the events.jsonl note")
	}
	if strings.Contains(tui.String(), dir) || strings.Contains(page, dir) {
		t.Error("a note carries the run directory's path")
	}
}
