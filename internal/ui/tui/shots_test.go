package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestWriteFrames writes the rendered frames, with their ANSI styling, for a
// visual check against the design board. It runs only when ZT_TUI_FRAMES
// names an output directory.
func TestWriteFrames(t *testing.T) {
	out := os.Getenv("ZT_TUI_FRAMES")
	if out == "" {
		t.Skip("set ZT_TUI_FRAMES to a directory to write frames")
	}
	modes := map[string]colorMode{"truecolor": modeTrue, "ansi16": modeANSI, "nocolor": modeNone}
	for _, fx := range []string{"vulnapp-full", "partial-failed", "adversarial"} {
		for _, sz := range [][2]int{{80, 24}, {100, 30}} {
			for name, mode := range modes {
				m := replayModel(t, fixture(t, fx), sz[0], sz[1], mode, true)
				if fx == "vulnapp-full" {
					m.candSel = "20261212-153000-a1b2-003" // the board's selection: reflected XSS
				}
				p := filepath.Join(out, fmt.Sprintf("%s-%dx%d-%s.ans", fx, sz[0], sz[1], name))
				if err := os.WriteFile(p, []byte(m.render()), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// TestManualReplay runs RunReplay on the real terminal for a recorded
// capture (tmux). It runs only when ZT_TUI_REPLAY names a fixture.
func TestManualReplay(t *testing.T) {
	fx := os.Getenv("ZT_TUI_REPLAY")
	if fx == "" {
		t.Skip("set ZT_TUI_REPLAY to a fixture name to run a replay on this terminal")
	}
	if err := RunReplay(context.Background(), fixture(t, fx), Options{Speed: 20, Title: "testdata/vulnapp  scripted-model"}); err != nil {
		t.Fatal(err)
	}
}
