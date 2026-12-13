package tui

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestLeftPanePinsAgentHeader: scrolled past the agent tree's column
// header, the left pane keeps the header, the planner and the agent whose
// tool calls start the window pinned at the top, still counts every row
// once, and is titled AGENTS once no stage row is in view.
func TestLeftPanePinsAgentHeader(t *testing.T) {
	more := regexp.MustCompile(`^([↑↓]) (\d+) more$`)
	deep := strings.Fields("j j j j j j j j j j enter j j j j j j j enter j j j j j j j enter j j j j j j")
	for _, tc := range []struct {
		name   string
		w, h   int
		keys   []string
		pinned []string // the rows right under the ↑ line, trimmed
	}{
		{"wide end", 100, 30, deep, []string{"AGENT         TIME           CALLS", "planner       ━━━━━━━━━   1:31   2"}},
		// The window starts at the header itself: nothing pinned, but no
		// stage is in view either.
		{"wide middle", 100, 30, strings.Fields("j j j j j j j j j j enter j j j j j j j enter j j j j"),
			[]string{"AGENT         TIME           CALLS", "planner       ━━━━━━━━━   1:31   2", "├ injection   ━━╸──────   0:24   6"}},
		{"compact calls", 80, 24, strings.Fields("a j j j j j j j j j j enter j j j j j j"),
			[]string{"AGENT      TIME    CALLS", "planner    ━━━  1:31   2", "└ ssti     ╸──  0:10   4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := replayModel(t, fixture(t, "vulnapp-full"), tc.w, tc.h, modeANSI, true)
			m.modeFixed = false
			out := drive(t, m, tc.w, tc.h, tc.keys)
			lay := computeLayout(tc.w, tc.h)
			ls := lines(out)
			if top := ls[1]; !strings.Contains(top, " AGENTS ") || strings.Contains(top, "STAGES") {
				t.Errorf("title row %q, want AGENTS", top)
			}
			var left []string
			for _, l := range ls[2 : 1+lay.TopH-1] {
				left = append(left, strings.TrimSpace(string([]rune(l)[1:lay.LeftW-1])))
			}
			if !strings.HasPrefix(left[0], "↑") || !more.MatchString(left[0]) {
				t.Fatalf("first row %q, want the ↑ count:\n%s", left[0], out)
			}
			for i, want := range tc.pinned {
				if left[1+i] != want {
					t.Errorf("pinned row %d = %q, want %q:\n%s", i, left[1+i], want, out)
				}
			}
			shown, hidden := 0, 0
			for _, s := range left {
				if mm := more.FindStringSubmatch(s); mm != nil {
					n, _ := strconv.Atoi(mm[2])
					hidden += n
					continue
				}
				if s != "" && s != "a  stages" && s != "a  agents" {
					shown++
				}
			}
			if total := len(m.leftRows()); shown+hidden != total {
				t.Errorf("%d shown + %d counted != %d rows:\n%s", shown, hidden, total, out)
			}
			if strings.Count(strings.Join(left, "\n"), "›") != 1 {
				t.Errorf("the selection is not visible:\n%s", out)
			}
		})
	}
}

// TestLeftPaneTitleWithStagesInView: while a stage row is in view the pane
// keeps its STAGES title.
func TestLeftPaneTitleWithStagesInView(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeANSI, true)
	m.modeFixed = false
	out := drive(t, m, 100, 30, strings.Fields("j j j j j j j j j j enter j j j"))
	if top := lines(out)[1]; !strings.Contains(top, " STAGES ") {
		t.Errorf("title row %q, want STAGES", top)
	}
}

// leftPaneText is the left pane's inner rows of a plain frame, trimmed.
func leftPaneText(out string, lay layout) []string {
	var left []string
	for _, l := range lines(out)[2 : 1+lay.TopH-1] {
		left = append(left, strings.TrimSpace(string([]rune(l)[1:lay.LeftW-1])))
	}
	return left
}

// TestLeftPaneSmallestTreeFits: at the smallest compact size with the agent
// tree shown, every scroll position fits the pane: the pinned rows, both
// counting lines and the list never push the "a  stages" hint out of the
// box, and the selection stays visible.
func TestLeftPaneSmallestTreeFits(t *testing.T) {
	const w, h = minWidth, minHeight
	lay := computeLayout(w, h)
	base := strings.Fields("a j enter")
	for down := 0; down <= 14; down++ {
		keys := append([]string(nil), base...)
		for range down {
			keys = append(keys, "j")
		}
		m := replayModel(t, fixture(t, "vulnapp-full"), w, h, modeANSI, true)
		m.modeFixed = false
		out := drive(t, m, w, h, keys)
		left := leftPaneText(out, lay)
		if last := left[len(left)-1]; last != "a  stages" {
			t.Errorf("down %d: last left-pane row %q, want the hint:\n%s", down, last, out)
		}
		if strings.Count(strings.Join(left, "\n"), "›") != 1 {
			t.Errorf("down %d: the selection is not visible:\n%s", down, out)
		}
	}
}

// TestLeftLayoutFitsItsView: for every window start and view height,
// leftLayout's pinned rows, counting lines and list rows fit the view.
func TestLeftLayoutFitsItsView(t *testing.T) {
	planner := &agent{Name: "planner", isPlanner: true}
	rows := []leftRow{{kind: lkStage, stage: &stage{Name: "s"}}, {kind: lkBlank}, {kind: lkHeader}, {kind: lkAgent, agent: planner}}
	for i := range 3 {
		a := &agent{Name: "a" + strconv.Itoa(i)}
		rows = append(rows, leftRow{kind: lkAgent, agent: a, child: true})
		for j := range 4 {
			rows = append(rows, leftRow{kind: lkCall, agent: a, call: &toolCall{ID: j}, child: true})
		}
	}
	for view := 3; view <= 12; view++ {
		for off := range rows {
			pins, n, up, down := leftLayout(rows, off, view)
			used := len(pins) + n
			if up {
				used++
			}
			if down {
				used++
			}
			if used > view {
				t.Errorf("view %d, off %d: %d pins + %d rows + up %v + down %v = %d lines", view, off, len(pins), n, up, down, used)
			}
		}
	}
}
