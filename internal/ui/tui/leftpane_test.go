package tui

import (
	"fmt"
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
		// The window starts at one of injection's calls, so injection, its
		// owner, is pinned under the planner although it is scrolled out.
		{"compact owner", 80, 24, strings.Fields("a j enter j j j j j j"),
			[]string{"AGENT      TIME    CALLS", "planner    ━━━  1:31   2", "├ injecti… ━──  0:24   6", "│ ├ submit_finding     —"}},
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

// synthTree is an expanded agent tree: the column header, a planner if
// asked, and agents of calls tool calls each.
func synthTree(agents, calls int, planner bool) []leftRow {
	rows := []leftRow{{kind: lkHeader}}
	if planner {
		rows = append(rows, leftRow{kind: lkAgent, agent: &agent{Name: "planner", isPlanner: true}})
	}
	for i := range agents {
		a := &agent{Name: "a" + strconv.Itoa(i)}
		rows = append(rows, leftRow{kind: lkAgent, agent: a, child: planner})
		for j := range calls {
			rows = append(rows, leftRow{kind: lkCall, agent: a, call: &toolCall{ID: j}, child: planner})
		}
	}
	return rows
}

// stepWindow is leftWindow as it was before it jumped: it walks off one row
// at a time. leftWindow must place every window exactly where it does.
func stepWindow(rows []leftRow, off, sel, view int) int {
	total := len(rows)
	off = clampInt(off, 0, max(0, total-1))
	if sel >= 0 && sel < off {
		off = sel
	}
	for sel >= 0 && off < sel {
		if _, n, _, _ := leftLayout(rows, off, view); sel < off+n {
			break
		}
		off++
	}
	for off > 0 {
		if _, n, _, _ := leftLayout(rows, off, view); off+n <= total {
			break
		}
		if _, n, _, _ := leftLayout(rows, off-1, view); sel >= off-1+n {
			break
		}
		off--
	}
	return off
}

// TestLeftWindowPlacement: for every tree shape, previous offset, selection
// and view height, the window holds the selection, fits the view, places
// off where the one-row walk does, and ends in no more blank lines than any
// window that holds the selection must (pinned rows can force one).
func TestLeftWindowPlacement(t *testing.T) {
	for _, planner := range []bool{true, false} {
		for agents := 1; agents <= 4; agents++ {
			for calls := 0; calls <= 5; calls++ {
				rows := synthTree(agents, calls, planner)
				total := len(rows)
				blank := func(off, view int) int {
					_, n, _, _ := leftLayout(rows, off, view)
					return max(0, off+n-total)
				}
				for view := 3; view <= 10; view++ {
					least := map[int]int{} // sel -> fewest blank lines of a window holding it
					for o := range total {
						_, n, _, _ := leftLayout(rows, o, view)
						for sel := o; sel < min(total, o+n); sel++ {
							if b, ok := least[sel]; !ok || blank(o, view) < b {
								least[sel] = blank(o, view)
							}
						}
					}
					for off0 := 0; off0 <= total+2; off0++ {
						for sel := -1; sel < total; sel++ {
							name := fmt.Sprintf("planner %v, %d agents x %d calls, view %d, off %d, sel %d", planner, agents, calls, view, off0, sel)
							off, n, pins, up, down := leftWindow(rows, off0, sel, view)
							if want := stepWindow(rows, off0, sel, view); off != want {
								t.Fatalf("%s: off %d, the one-row walk gives %d", name, off, want)
							}
							if used := len(pins) + n + b2i(up) + b2i(down); used > view {
								t.Fatalf("%s: %d lines in a view of %d", name, used, view)
							}
							if sel < 0 {
								continue
							}
							if sel < off || sel >= off+n {
								t.Fatalf("%s: selection outside the window [%d, %d)", name, off, off+n)
							}
							if b := blank(off, view); b > least[sel] {
								t.Fatalf("%s: %d blank lines at the end, a window with %d holds the selection", name, b, least[sel])
							}
						}
					}
				}
			}
		}
	}
}

// TestLeftWindowLargeTree: a jump to the end of a very long tree, and to a
// row in its middle, lands where the selection is visible, the window fits,
// and nothing is hidden below the last row.
func TestLeftWindowLargeTree(t *testing.T) {
	rows := synthTree(160, maxAgentCalls, true)
	total, view := len(rows), 8
	off, n, pins, up, down := leftWindow(rows, 0, total-1, view)
	if off+n != total || down || !up {
		t.Errorf("end: off %d + %d rows of %d, up %v, down %v", off, n, total, up, down)
	}
	if used := len(pins) + n + b2i(up) + b2i(down); used > view {
		t.Errorf("end: %d lines in a view of %d", used, view)
	}
	mid := total / 2
	off, n, _, _, _ = leftWindow(rows, 0, mid, view)
	if mid < off || mid >= off+n || off != stepWindow(rows, 0, mid, view) {
		t.Errorf("middle: row %d outside [%d, %d)", mid, off, off+n)
	}
}

// TestLeftPaneCollapseNearEnd: collapsing an agent's calls at the end of
// the tree pulls the window up, so the pane does not end in blank rows
// while rows above are hidden.
func TestLeftPaneCollapseNearEnd(t *testing.T) {
	const w, h = 80, 24
	lay := computeLayout(w, h)
	// Fold to the tree, expand xss and the last agent (ssti, four calls),
	// go to its last call, back up to it and collapse it. (With injection
	// expanded instead, pinning injection over its calls would cost the line
	// that pulling up frees: TestLeftWindowPlacement covers that case.)
	keys := strings.Fields("a j j enter G enter G k k k k enter")
	m := replayModel(t, fixture(t, "vulnapp-full"), w, h, modeANSI, true)
	m.modeFixed = false
	out := drive(t, m, w, h, keys)
	left := leftPaneText(out, lay)
	if !strings.HasPrefix(left[0], "↑") {
		t.Fatalf("want rows hidden above:\n%s", out)
	}
	for i, s := range left[:len(left)-1] {
		if s == "" {
			t.Errorf("left-pane row %d is blank while rows above are hidden:\n%s", i, out)
			break
		}
	}
}
