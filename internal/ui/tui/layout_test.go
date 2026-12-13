package tui

import (
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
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
		{0.001, "╸", "───────"}, // anything spent shows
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

// TestHeaderAt80KeepsTheModel: below 90 columns the elapsed time goes, so
// the target and model are not truncated.
func TestHeaderAt80KeepsTheModel(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 80, 24, modeNone, true)
	h := plain(m.paint.paint(m.header(computeLayout(80, 24))))
	if !strings.Contains(h, "testdata/vulnapp  scripted-model") || strings.Contains(h, "3:31") {
		t.Fatalf("80-column header %q", h)
	}
	m.w, m.h = 100, 30
	if h := plain(m.paint.paint(m.header(computeLayout(100, 30)))); !strings.Contains(h, "elapsed 3:31") {
		t.Fatalf("100-column header %q", h)
	}
}

// TestAgentCallsAreCapped: an agent keeps its last maxAgentCalls calls, its
// count still shows them all, the trim is noted, and stored text is capped.
func TestAgentCallsAreCapped(t *testing.T) {
	m := replayModel(t, nil, 100, 30, modeNone, true)
	big := strings.Repeat("x", 3*maxCallText)
	for i := 0; i < maxAgentCalls+50; i++ {
		m.st.apply(events.Event{Kind: events.EventToolCalled, Agent: "exploit-xss-0", Tool: "http_request", Detail: big})
		m.st.apply(events.Event{Kind: events.EventToolReturned, Agent: "exploit-xss-0", Tool: "http_request", HTTPStatus: 200, Detail: big})
	}
	a := m.st.agentByName["exploit-xss-0"]
	if len(a.Calls) != maxAgentCalls || a.Trimmed != 50 || a.callCount() != maxAgentCalls+50 {
		t.Fatalf("kept %d, trimmed %d", len(a.Calls), a.Trimmed)
	}
	if a.Calls[0].ID != 51 || !a.Calls[len(a.Calls)-1].Done {
		t.Fatalf("oldest kept call id %d", a.Calls[0].ID)
	}
	if k := a.Calls[0]; len(k.Args) > maxCallText || len(k.Result) > maxCallText {
		t.Fatalf("stored call text %d/%d bytes", len(k.Args), len(k.Result))
	}
	found := false
	for _, n := range m.notes() {
		found = found || strings.Contains(n.Text, "50 earlier tool call(s) not shown")
	}
	if !found {
		t.Fatal("no note for the trimmed calls")
	}
}
