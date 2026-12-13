package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// selectedRow returns the rendered candidates row carrying the marker.
func selectedRow(t *testing.T, mode colorMode) string {
	t.Helper()
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, mode, true)
	for _, l := range lines(m.render()) {
		if strings.Contains(l, "›") && strings.Contains(l, "CONFIRMED") {
			return l
		}
	}
	t.Fatal("no selected CONFIRMED row")
	return ""
}

func TestSelectionStyling(t *testing.T) {
	// Truecolor: surface-2 background, text-emph foreground, CONFIRMED stays
	// alarm red text inside the tint.
	tc := selectedRow(t, modeTrue)
	if !strings.Contains(tc, "48;2;25;26;28") {
		t.Errorf("truecolor selection lacks the surface-2 background: %q", tc)
	}
	if !strings.Contains(tc, "38;2;236;237;238") {
		t.Errorf("truecolor selection lacks text-emph: %q", tc)
	}
	if !strings.Contains(tc, "38;2;255;93;71;48;2;25;26;28mCONFIRMED") {
		t.Errorf("CONFIRMED is not alarm text on the tint: %q", tc)
	}
	// 16 colours: bold, ANSI red for CONFIRMED, no background, no reverse.
	a := selectedRow(t, modeANSI)
	if !strings.Contains(a, "\x1b[1;") && !strings.Contains(a, ";1m") && !strings.Contains(a, "[1m") {
		t.Errorf("16-colour selection is not bold: %q", a)
	}
	if strings.Contains(a, "48;") || strings.Contains(a, "[7m") || strings.Contains(a, ";7m") {
		t.Errorf("16-colour selection must not use a background or reverse: %q", a)
	}
	if !strings.Contains(a, "31") {
		t.Errorf("16-colour CONFIRMED is not ANSI red: %q", a)
	}
	// NO_COLOR: reverse video, no colour at all.
	n := selectedRow(t, modeNone)
	if !strings.Contains(n, "7m") {
		t.Errorf("NO_COLOR selection is not reverse video: %q", n)
	}
	if strings.Contains(n, "38;") || strings.Contains(n, "48;") || strings.Contains(n, "[31") || strings.Contains(n, "[33") {
		t.Errorf("NO_COLOR output carries colour: %q", n)
	}
}

func TestNoColourAnywhereUnderNoColor(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeNone, true)
	for _, seq := range sgr.FindAllString(m.render(), -1) {
		body := strings.TrimSuffix(strings.TrimPrefix(seq, "\x1b["), "m")
		for _, p := range strings.Split(body, ";") {
			switch p {
			case "", "0", "1", "7", "22", "27":
			default:
				t.Fatalf("NO_COLOR frame has SGR %q", seq)
			}
		}
	}
}

func TestFocusIsAHeavyBorder(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeNone, true)
	for f, want := range map[pane]string{paneLeft: "┏━ STAGES", paneDetail: "┏━ EVIDENCE", paneCands: "┏━ CANDIDATES"} {
		m.focus = f
		out := plain(m.render())
		if !strings.Contains(out, want) || strings.Count(out, "┏") != 1 {
			t.Errorf("focus %d: want exactly one heavy pane, %q", f, want)
		}
	}
}

func TestModeForProfile(t *testing.T) {
	cases := map[colorprofile.Profile]colorMode{
		colorprofile.TrueColor: modeTrue, colorprofile.ANSI256: modeTrue,
		colorprofile.ANSI: modeANSI, colorprofile.ASCII: modeNone, colorprofile.NoTTY: modeNone,
	}
	for p, want := range cases {
		if got := modeFor(p); got != want {
			t.Errorf("modeFor(%v) = %d, want %d", p, got, want)
		}
	}
}

func TestVerdictWordsInFixedColumn(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeNone, true)
	col := -1
	for _, l := range lines(plain(m.render())) {
		for _, w := range []string{"NOT EVALUATED", "UNCONFIRMED", "CONFIRMED", "ERROR"} {
			if i := strings.Index(l, "│"); i >= 0 && strings.Contains(l, " "+w+" ") && strings.Contains(l, "/") {
				c := len([]rune(l[:strings.Index(l, w)]))
				if col < 0 {
					col = c
				} else if c != col {
					t.Fatalf("verdict %s at column %d, others at %d: %q", w, c, col, l)
				}
				break
			}
		}
	}
	if col < 0 {
		t.Fatal("no verdict words found")
	}
}

// hasSGR reports whether out carries an SGR sequence with parameter p.
func hasSGR(out, p string) bool {
	for _, seq := range sgr.FindAllString(out, -1) {
		for _, q := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(seq, "\x1b["), "m"), ";") {
			if q == p {
				return true
			}
		}
	}
	return false
}

// TestNoReverseOrBadgeWithColour: reverse video belongs to NO_COLOR alone,
// and an unselected CONFIRMED is coloured text, never a filled cell.
func TestNoReverseOrBadgeWithColour(t *testing.T) {
	for _, mode := range []colorMode{modeTrue, modeANSI} {
		m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, mode, true)
		everyView(m, func(where string) {
			out := m.render()
			// 38;5;7 or 48;2;…;7 would be colour parameters, not SGR 7; the
			// parser below looks at whole sequences, so check them in turn.
			for _, seq := range sgr.FindAllString(out, -1) {
				ps := strings.Split(strings.TrimSuffix(strings.TrimPrefix(seq, "\x1b["), "m"), ";")
				for i := 0; i < len(ps); i++ {
					switch ps[i] {
					case "38", "48":
						if i+1 < len(ps) && ps[i+1] == "2" {
							i += 4
						} else {
							i += 2
						}
					case "7":
						t.Fatalf("mode %d, %s: reverse video %q", mode, where, seq)
					}
				}
			}
		})
		for _, l := range lines(m.render()) {
			if strings.Contains(l, "›") || !strings.Contains(l, "CONFIRMED") || strings.Contains(l, "UNCONFIRMED") {
				continue
			}
			i := strings.Index(l, "CONFIRMED")
			j := strings.LastIndex(l[:i], "\x1b[")
			if j < 0 {
				t.Fatalf("mode %d: CONFIRMED has no style: %q", mode, l)
			}
			seq := l[j:i]
			if strings.Contains(seq, "48;") || strings.Contains(seq, "[4") || hasSGR(seq, "7") {
				t.Fatalf("mode %d: unselected CONFIRMED has a background: %q", mode, seq)
			}
		}
	}
}

// TestTimesAndCountsAreMuted: durations, agent times and call counts use
// the muted role, the same as the status words, never brighter.
func TestTimesAndCountsAreMuted(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeTrue, true)
	muted := "38;2;166;168;172m"
	for _, l := range lines(m.render()) {
		for _, tok := range []string{"38.4s", " 1:31", "  2 "} {
			if !strings.Contains(l, tok) || strings.Contains(l, "elapsed") {
				continue
			}
			i := strings.Index(l, tok)
			j := strings.LastIndex(l[:i], "\x1b[")
			if j < 0 || !strings.HasPrefix(l[j+2:], muted) {
				t.Errorf("%q is not muted in %q", tok, l)
			}
		}
	}
}

// TestVerdictCellUnknownWord pins the exact word for a verdict the TUI does
// not know: always UNKNOWN, faint, never derived from the value (not
// "?UNKNOWN", not the raw value upper-cased, not a known word).
func TestVerdictCellUnknownWord(t *testing.T) {
	for _, v := range []string{verdictUnknown, "Confirmed", "confirmed ", "\x1b[32mconfirmed", "weird"} {
		if w, r := verdictCell(v); w != "UNKNOWN" || r != rFaint {
			t.Errorf("verdictCell(%q) = %q, %v; want UNKNOWN, faint", v, w, r)
		}
	}
	if w, _ := verdictCell(""); w != "pending" {
		t.Errorf("verdictCell(\"\") = %q, want pending", w)
	}
}

// TestBudgetMeterFillIsNeutral: the header's budget meter fills with
// neutral text (text-emph), never amber, which the design keeps for short
// text and thin strokes. Over the cap, only the value turns amber. Without
// colour the heavy glyph against the light track carries the fill.
func TestBudgetMeterFillIsNeutral(t *testing.T) {
	header := func(mode colorMode, usd float64) string {
		m := replayModel(t, nil, 100, 30, mode, true)
		m.opts.BudgetUSD = 1
		m.st.usage = &events.Usage{USD: usd}
		return lines(m.render())[0]
	}
	const emph, amber = "38;2;236;237;238", "38;2;232;163;61"
	h := header(modeTrue, 0.5)
	if !strings.Contains(h, emph+"m━━━━") {
		t.Errorf("truecolor meter fill is not text-emph: %q", h)
	}
	if strings.Contains(h, amber) {
		t.Errorf("truecolor header under the cap uses amber: %q", h)
	}
	over := header(modeTrue, 2)
	if !strings.Contains(over, emph+"m━━━━━━━━") {
		t.Errorf("truecolor meter fill over the cap is not text-emph: %q", over)
	}
	if !strings.Contains(over, amber+"m$2.00 / $1.00") {
		t.Errorf("truecolor value over the cap is not amber text: %q", over)
	}
	for _, mode := range []colorMode{modeANSI, modeNone} {
		h := header(mode, 0.5)
		if strings.Contains(h, "[33m") || strings.Contains(h, ";33m") || strings.Contains(h, "[93m") {
			t.Errorf("mode %d: meter uses ANSI yellow: %q", mode, h)
		}
		if p := plain(h); !strings.Contains(p, "━━━━────") || !strings.Contains(p, "$0.50 / $1.00") {
			t.Errorf("mode %d: meter glyphs or value missing: %q", mode, p)
		}
	}
}
