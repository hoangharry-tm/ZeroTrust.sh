package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/exp/golden"
	"github.com/charmbracelet/x/exp/teatest/v2"
)

// keyMsg turns a key name into the message Bubble Tea delivers for it.
func keyMsg(k string) tea.KeyPressMsg {
	switch k {
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	r := []rune(k)[0]
	return tea.KeyPressMsg{Code: r, Text: k}
}

// drive runs m in a teatest program at w×h with the ASCII profile, sends
// keys, quits, and returns the final frame as plain text.
func drive(t *testing.T, m *model, w, h int, keys []string) string {
	t.Helper()
	tm := teatest.NewTestModel(t, m,
		teatest.WithInitialTermSize(w, h),
		teatest.WithProgramOptions(tea.WithColorProfile(colorprofile.ASCII)))
	tm.Send(tea.ColorProfileMsg{Profile: colorprofile.ASCII}) // ordered before the keys
	for _, k := range keys {
		tm.Send(keyMsg(k))
	}
	if err := tm.Quit(); err != nil {
		t.Fatal(err)
	}
	fm, ok := tm.FinalModel(t, teatest.WithFinalTimeout(10*time.Second)).(*model)
	if !ok {
		t.Fatal("final model has the wrong type")
	}
	if fm.mode != modeNone {
		t.Fatalf("ASCII profile gave colour mode %d, want none", fm.mode)
	}
	return plain(fm.render())
}

// goldenCase is one snapshot: a fixture cut at n events (n < 0: all, and the
// run is over), at a size, after some keys.
type goldenCase struct {
	name    string
	fixture string
	n       int
	keys    []string
}

var goldenCases = []goldenCase{
	{"initial", "vulnapp-full", 0, nil},
	{"midrun", "vulnapp-full", 60, nil},
	{"final", "vulnapp-full", -1, nil},
	// Focus moves to the candidates table, down to #3 (reflected XSS).
	{"focus", "vulnapp-full", -1, []string{"tab", "tab", "down", "down"}},
	// The left pane: down to the agent tree, expand the injection specialist,
	// and select its third tool call.
	{"agents", "vulnapp-full", -1, []string{"j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "enter", "j", "j", "j"}},
	// Short terminals fold the agent tree behind a; wider ones ignore it.
	{"fold", "vulnapp-full", -1, []string{"a", "j", "enter", "j"}},
	{"filter", "vulnapp-full", -1, []string{"/", "x", "s", "s", "enter"}},
	{"help", "vulnapp-full", -1, []string{"?"}},
	{"partial", "partial-failed", -1, nil},
	{"partial-notes", "partial-failed", -1, []string{"j", "j", "j", "j", "j", "j", "j", "j"}},
	{"adversarial", "adversarial", -1, nil},
	{"adversarial-call", "adversarial", -1, []string{"G", "enter", "j", "j", "j"}},
}

func TestGolden(t *testing.T) {
	for _, sz := range [][2]int{{80, 24}, {100, 30}} {
		for _, gc := range goldenCases {
			t.Run(fmt.Sprintf("%s-%dx%d", gc.name, sz[0], sz[1]), func(t *testing.T) {
				evs := fixture(t, gc.fixture)
				done := gc.n < 0
				if !done {
					evs = evs[:gc.n]
				}
				m := replayModel(t, evs, sz[0], sz[1], modeANSI, done)
				m.modeFixed = false // let the program's ASCII profile pick the mode
				out := drive(t, m, sz[0], sz[1], gc.keys)
				checkFrame(t, out, sz[0], sz[1])
				golden.RequireEqual(t, out)
			})
		}
	}
}

// checkFrame asserts the frame is exactly w×h cells.
func checkFrame(t *testing.T, out string, w, h int) {
	t.Helper()
	ls := lines(out)
	if len(ls) != h {
		t.Fatalf("frame has %d rows, want %d", len(ls), h)
	}
	for i, l := range ls {
		if got := width(l); got != w {
			t.Fatalf("row %d is %d cells wide, want %d: %q", i, got, w, l)
		}
	}
}

// TestGoldenSelectionMarker checks the selection survives without colour:
// the marker leads exactly one candidate row.
func TestGoldenSelectionMarker(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeNone, true)
	out := plain(m.render())
	if n := strings.Count(out, "›"); n != 1 {
		t.Fatalf("%d selection markers, want 1", n)
	}
}
