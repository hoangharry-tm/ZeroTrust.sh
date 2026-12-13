package tui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// sgr matches the styling sequences the TUI itself emits (SGR only).
var sgr = regexp.MustCompile(`\x1b\[[0-9;:]*m`)

// assertInert fails if out carries anything but SGR styling and safe text:
// no other escape sequence, no C0 control except newline, no DEL, no C1,
// no bidi or other invisible format character.
func assertInert(t *testing.T, where, out string) {
	t.Helper()
	rest := sgr.ReplaceAllString(out, "")
	for i, r := range rest {
		if r == '\n' {
			continue
		}
		if r == 0x1b || sanitize.IsUnsafe(r) || r == '\t' {
			lo, hi := max(0, i-30), min(len(rest), i+30)
			t.Fatalf("%s: unsafe rune %U at byte %d near %q", where, r, i, rest[lo:hi])
		}
	}
}

// everyView walks every selectable item in both lists (with every agent
// expanded) and every pane focus, rendering each frame.
func everyView(m *model, visit func(where string)) {
	for _, a := range m.st.agents {
		a.Expanded = true
	}
	for _, show := range []bool{false, true} {
		m.showAgents = show
		m.leftActive = true
		for _, r := range m.leftRows() {
			if !r.selectable() {
				continue
			}
			m.leftSel, m.detailSrc, m.focus = r.key(), paneLeft, paneLeft
			visit("left " + r.key())
		}
	}
	m.focus = paneDetail
	visit("detail focus")
	for _, c := range m.st.cands {
		m.candSel, m.detailSrc, m.focus = c.ID, paneCands, paneCands
		visit("candidate " + c.ID)
	}
	m.help = true
	visit("help")
	m.help = false
}

func TestAdversarialOutputIsInert(t *testing.T) {
	for _, fx := range []string{"adversarial", "vulnapp-full", "partial-failed"} {
		sizes := [][2]int{{100, 30}}
		if fx == "adversarial" {
			sizes = [][2]int{{80, 24}, {100, 30}, {200, 60}}
		}
		for _, sz := range sizes {
			for _, mode := range []colorMode{modeTrue, modeANSI, modeNone} {
				m := replayModel(t, fixture(t, fx), sz[0], sz[1], mode, true)
				m.title = sanitize.Line("evil\x1b]0;pwned\x07title\u202e")
				everyView(m, func(where string) {
					out := m.render()
					assertInert(t, fx+" "+where, out)
					checkFrame(t, plain(out), sz[0], sz[1])
				})
			}
		}
	}
}

// TestAdversarialMarkersVisible: an injection attempt shows up as a visible
// placeholder, not as nothing.
func TestAdversarialMarkersVisible(t *testing.T) {
	m := replayModel(t, fixture(t, "adversarial"), 200, 60, modeNone, true)
	var all strings.Builder
	everyView(m, func(string) { all.WriteString(plain(m.render())) })
	for _, want := range []string{"⟦OSC⟧", "␍", "⟦U+202E⟧"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("no %q anywhere in the rendered adversarial run", want)
		}
	}
	// The agent's title claims CONFIRMED; the verdict column must not.
	c := m.st.cands[0]
	if v := c.verdictOf(); v != verdictUnconfirmed {
		t.Fatalf("verdict %q, want unconfirmed", v)
	}
}
