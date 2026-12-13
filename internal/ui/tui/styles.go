package tui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/theme"
)

// colorMode is how the TUI styles text. The 16-colour mode is the baseline
// the design targets; truecolor is an enhancement; none (NO_COLOR, or a
// terminal with no colour) keeps only bold and reverse, so every state is
// still carried by a word or a glyph shape.
type colorMode int

const (
	modeANSI colorMode = iota
	modeTrue
	modeNone
)

func modeFor(p colorprofile.Profile) colorMode {
	switch p {
	case colorprofile.TrueColor, colorprofile.ANSI256:
		return modeTrue
	case colorprofile.ANSI:
		return modeANSI
	default:
		return modeNone
	}
}

// role is a semantic text role from design/tokens.json.
type role int

const (
	rBody role = iota
	rEmph
	rMuted
	rFaint
	rAccent
	rAlarm
	rLine
	rLabel        // table header and pane caption: faint
	rVConfirmed   // the CONFIRMED word
	rVError       // the ERROR word
	rVUnconfirmed // the UNCONFIRMED word
	rVNotEval     // the NOT EVALUATED word
	nRoles
)

// seg is a run of plain, already-sanitised text with one role. sel marks the
// selected row's tint; well marks the response well's surface.
type seg struct {
	text string
	role role
	sel  bool
	well bool
}

type line []seg

func (l line) width() int {
	n := 0
	for _, s := range l {
		n += ansi.StringWidth(s.text)
	}
	return n
}

// painter turns segments into styled strings for one colour mode.
type painter struct {
	mode  colorMode
	pal   theme.Palette
	cache map[[3]int]lipgloss.Style
}

func newPainter(mode colorMode, dark bool) *painter {
	p := &painter{mode: mode, pal: theme.Dark, cache: map[[3]int]lipgloss.Style{}}
	if !dark {
		p.pal = theme.Light
	}
	return p
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (p *painter) style(r role, sel, well bool) lipgloss.Style {
	k := [3]int{int(r), b2i(sel), b2i(well)}
	if st, ok := p.cache[k]; ok {
		return st
	}
	var st lipgloss.Style
	switch p.mode {
	case modeTrue:
		st = p.trueStyle(r, sel, well)
	case modeANSI:
		st = ansiStyle(r, sel)
	default:
		st = noneStyle(r, sel)
	}
	p.cache[k] = st
	return st
}

// keepsColour reports whether a role keeps its own colour inside the
// selection: verdict words and the accent/alarm never turn into the
// selection's text colour, so CONFIRMED stays red text, never a badge.
func keepsColour(r role) bool {
	switch r {
	case rAccent, rAlarm, rVConfirmed, rVError, rVUnconfirmed, rVNotEval:
		return true
	}
	return false
}

func rgb(c color.RGBA) color.Color { return c }

func (p *painter) trueStyle(r role, sel, well bool) lipgloss.Style {
	pl := p.pal
	fg := map[role]color.RGBA{
		rBody: pl.TextBody, rEmph: pl.TextEmph, rMuted: pl.TextMuted, rFaint: pl.TextFaint,
		rAccent: pl.Accent, rAlarm: pl.Alarm, rLine: pl.LineStrong, rLabel: pl.TextFaint,
		rVConfirmed: theme.Verdicts[verdictConfirmed].Dark, rVError: theme.Verdicts[verdictError].Dark,
		rVUnconfirmed: theme.Verdicts[verdictUnconfirmed].Dark, rVNotEval: theme.Verdicts[verdictNotEvaluated].Dark,
	}
	if pl == theme.Light {
		fg[rVConfirmed] = theme.Verdicts[verdictConfirmed].Light
		fg[rVError] = theme.Verdicts[verdictError].Light
		fg[rVUnconfirmed] = theme.Verdicts[verdictUnconfirmed].Light
		fg[rVNotEval] = theme.Verdicts[verdictNotEvaluated].Light
	}
	st := lipgloss.NewStyle().Foreground(rgb(fg[r]))
	if well {
		st = st.Background(rgb(pl.Surface2))
	}
	if sel {
		st = st.Background(rgb(pl.SelectionBackground()))
		if !keepsColour(r) {
			st = st.Foreground(rgb(pl.SelectionForeground()))
		}
	}
	return st
}

func ansiToken(t theme.ANSIStyle) lipgloss.Style {
	st := lipgloss.NewStyle()
	if t.Index >= 0 {
		st = st.Foreground(ansi.BasicColor(uint8(t.Index))) // #nosec G115 -- Index is 0-15 or -1; basic SGR 30-37/90-97
	}
	return st.Faint(t.Faint).Bold(t.Bold).Reverse(t.Reverse)
}

func ansiStyle(r role, sel bool) lipgloss.Style {
	a := theme.ANSI
	var st lipgloss.Style
	switch r {
	case rMuted:
		st = ansiToken(a.Muted)
	case rFaint, rLabel:
		st = ansiToken(a.Faint)
	case rAccent:
		st = ansiToken(a.Accent)
	case rAlarm:
		st = ansiToken(a.Alarm)
	case rVConfirmed:
		st = ansiToken(theme.Verdicts[verdictConfirmed].ANSI)
	case rVError:
		st = ansiToken(theme.Verdicts[verdictError].ANSI)
	case rVUnconfirmed:
		st = ansiToken(theme.Verdicts[verdictUnconfirmed].ANSI)
	case rVNotEval:
		st = ansiToken(theme.Verdicts[verdictNotEvaluated].ANSI)
	default:
		st = ansiToken(a.Fg)
	}
	if sel {
		if !keepsColour(r) {
			st = ansiToken(a.Fg) // muted and faint text reads at full strength when selected
		}
		if r != rVUnconfirmed { // SGR 1 and SGR 2 cancel out; keep the muted word muted
			st = st.Bold(a.Selection.Bold)
		}
	}
	return st
}

func noneStyle(r role, sel bool) lipgloss.Style {
	st := lipgloss.NewStyle()
	if r == rVConfirmed {
		st = st.Bold(true) // the one word that must stand out without colour
	}
	if sel {
		st = st.Reverse(true) // the one place reverse video is used
	}
	return st
}

func (p *painter) paint(l line) string {
	var b strings.Builder
	for _, s := range l {
		if s.text == "" {
			continue
		}
		st := p.style(s.role, s.sel, s.well)
		if p.mode != modeTrue && s.role == rBody && !s.sel {
			b.WriteString(s.text) // plain text needs no SGR at all
			continue
		}
		b.WriteString(st.Render(s.text))
	}
	return b.String()
}

// verdictCell is the verdict word and its role. The word carries the state.
func verdictCell(v string) (string, role) {
	switch v {
	case verdictConfirmed:
		return theme.Verdicts[v].Word, rVConfirmed
	case verdictError:
		return theme.Verdicts[v].Word, rVError
	case verdictUnconfirmed:
		return theme.Verdicts[v].Word, rVUnconfirmed
	case verdictNotEvaluated:
		return theme.Verdicts[v].Word, rVNotEval
	case "":
		return "pending", rFaint
	}
	// verdictUnknown, or anything else: never a known word.
	return "UNKNOWN", rFaint
}
