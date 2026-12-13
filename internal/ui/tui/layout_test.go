package tui

import (
	"strings"
	"testing"
)

func TestLayoutMath(t *testing.T) {
	cases := []struct {
		w, h              int
		leftW, topH, botH int
		compact           bool
	}{
		{80, 24, 28, 11, 11, true},
		{100, 30, 38, 18, 10, false},
		{200, 60, 56, 36, 22, false},
	}
	for _, c := range cases {
		l := computeLayout(c.w, c.h)
		if l.TooSmall {
			t.Fatalf("%dx%d: too small", c.w, c.h)
		}
		if l.LeftW != c.leftW || l.TopH != c.topH || l.BotH != c.botH || l.Compact != c.compact {
			t.Errorf("%dx%d: got left %d top %d bot %d compact %v, want %d %d %d %v",
				c.w, c.h, l.LeftW, l.TopH, l.BotH, l.Compact, c.leftW, c.topH, c.botH, c.compact)
		}
		if l.LeftW+l.RightW != c.w {
			t.Errorf("%dx%d: panes %d+%d != width", c.w, c.h, l.LeftW, l.RightW)
		}
		if 1+l.TopH+l.BotH+1 != c.h || l.BarY != c.h-1 {
			t.Errorf("%dx%d: rows do not add up: top %d bot %d bar %d", c.w, c.h, l.TopH, l.BotH, l.BarY)
		}
		// The top pane holds every stage plus the notes row.
		if l.TopH-2 < len(stageOrder)+1 {
			t.Errorf("%dx%d: top pane too short for the stages", c.w, c.h)
		}
	}
	if !computeLayout(minWidth-1, 30).TooSmall || !computeLayout(100, minHeight-1).TooSmall {
		t.Error("below the minimum size the layout should give up")
	}
}

// TestNothingOverflows renders every fixture at the three sizes and many in
// between, in every mode, and checks each row is exactly the terminal width.
func TestNothingOverflows(t *testing.T) {
	sizes := [][2]int{{80, 24}, {100, 30}, {200, 60}, {64, 18}, {90, 28}, {120, 40}, {79, 27}, {140, 35}}
	for _, fx := range []string{"vulnapp-full", "partial-failed", "adversarial"} {
		for _, sz := range sizes {
			for _, mode := range []colorMode{modeTrue, modeANSI, modeNone} {
				m := replayModel(t, fixture(t, fx), sz[0], sz[1], mode, true)
				checkFrame(t, plain(m.render()), sz[0], sz[1])
			}
		}
	}
	m := replayModel(t, fixture(t, "vulnapp-full"), 40, 10, modeNone, true)
	out := plain(m.render())
	checkFrame(t, out, 40, 10)
	if !strings.Contains(out, "too small") {
		t.Fatal("a tiny terminal should say it is too small")
	}
}

func TestFitAndWrap(t *testing.T) {
	if got := fit("abcdef", 4); got != "abc…" {
		t.Errorf("fit cut: %q", got)
	}
	if got := fit("ab", 4); got != "ab  " {
		t.Errorf("fit pad: %q", got)
	}
	if got := fitRight("ab", 4); got != "  ab" {
		t.Errorf("fitRight: %q", got)
	}
	if got := fit("漢字漢字", 5); width(got) != 5 {
		t.Errorf("fit wide runes: %q is %d cells", got, width(got))
	}
	for _, l := range wrap("GET /reflect?q=%3Cimg%20src%3Dx\n\tbody", 10) {
		if width(l) > 10 {
			t.Errorf("wrap overflow: %q", l)
		}
	}
	if l := fitLine(line{{text: "abcdef"}, {text: "ghij"}}, 8); l.width() != 8 {
		t.Errorf("fitLine width %d", l.width())
	}
}

func TestGauge(t *testing.T) {
	cases := []struct {
		frac          float64
		filled, track string
	}{
		{0, "", "────────"},
		{0.25, "━━", "──────"},
		{0.3125, "━━╸", "─────"},
		{1, "━━━━━━━━", ""},
		{2, "━━━━━━━━", ""},
		{-1, "", "────────"},
	}
	for _, c := range cases {
		f, tr := gauge(c.frac, 8)
		if f != c.filled || tr != c.track {
			t.Errorf("gauge(%v) = %q %q, want %q %q", c.frac, f, tr, c.filled, c.track)
		}
	}
}
