package tui

import (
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
