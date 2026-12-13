package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"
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
