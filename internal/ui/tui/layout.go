package tui

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// Minimum terminal size the full layout needs; below it the TUI shows a
// one-line notice instead of a broken frame.
const (
	minWidth  = 64
	minHeight = 18
)

// layout is the frame geometry for one terminal size. Rows: header (1), the
// top panes (left: stages and agents; right: the selected item), the
// candidates table, and the key-hint bar (1).
type layout struct {
	W, H     int
	LeftW    int // left pane width, borders included
	RightW   int
	TopY     int
	TopH     int // top panes height, borders included
	BotY     int
	BotH     int // candidates pane height, borders included
	BarY     int
	Compact  bool // the agent tree folds behind a key (short terminals)
	TooSmall bool
}

func computeLayout(w, h int) layout {
	l := layout{W: w, H: h}
	if w < minWidth || h < minHeight {
		l.TooSmall = true
		return l
	}
	switch {
	case w < 90:
		l.LeftW = 28
	default:
		l.LeftW = clampInt(38+(w-100)/5, 34, 56)
	}
	l.RightW = w - l.LeftW
	avail := h - 2
	l.Compact = h < 28
	if l.Compact {
		l.BotH = avail / 2
	} else {
		l.BotH = clampInt(10+(avail-28)*2/5, 8, avail-12)
	}
	l.TopH = avail - l.BotH
	l.TopY = 1
	l.BotY = l.TopY + l.TopH
	l.BarY = l.BotY + l.BotH
	return l
}

func clampInt(v, lo, hi int) int {
	if hi < lo {
		hi = lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// width is the display width of sanitised plain text.
func width(s string) int { return ansi.StringWidth(s) }

// fit truncates s to w cells (marking a cut with …) and pads it to exactly w.
func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if width(s) > w {
		s = ansi.Truncate(s, w, "…")
	}
	return s + strings.Repeat(" ", w-width(s))
}

// fitRight is fit, aligned right.
func fitRight(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if width(s) > w {
		s = ansi.Truncate(s, w, "…")
	}
	return strings.Repeat(" ", w-width(s)) + s
}

// truncate cuts s to at most w cells without padding.
func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if width(s) > w {
		return ansi.Truncate(s, w, "…")
	}
	return s
}

// wrap hard-wraps sanitised text to w cells per line. Tabs become spaces;
// long tokens are cut, as a terminal would, rather than overflowing.
func wrap(s string, w int) []string {
	if w <= 0 {
		return nil
	}
	s = strings.ReplaceAll(s, "\t", "    ")
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if ln == "" {
			out = append(out, "")
			continue
		}
		for _, part := range strings.Split(ansi.Hardwrap(ln, w, true), "\n") {
			out = append(out, truncate(part, w))
		}
	}
	return out
}

// clip truncates every line of s to w cells (header lines in the response
// well: a long header is cut with …, not wrapped).
func clip(s string, w int) []string {
	s = strings.ReplaceAll(s, "\t", "    ")
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		out = append(out, truncate(ln, w))
	}
	return out
}

// fitLine truncates or pads a line of segments to exactly w cells.
func fitLine(l line, w int) line {
	out := make(line, 0, len(l)+1)
	used := 0
	for _, s := range l {
		if used >= w {
			break
		}
		sw := width(s.text)
		if used+sw > w {
			s.text = ansi.Truncate(s.text, w-used, "…")
			sw = width(s.text)
		}
		out = append(out, s)
		used += sw
	}
	if used < w {
		out = append(out, seg{text: strings.Repeat(" ", w-used)})
	}
	return out
}
