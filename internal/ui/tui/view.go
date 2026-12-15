package tui

import (
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/theme"
)

// View renders the whole frame. Every string it lays out is already
// sanitised (state ingest, artifacts, Options.Title), so widths are measured
// on display text and no untrusted byte reaches the terminal raw.
func (m *model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	return v
}

func (m *model) render() string {
	if m.w <= 0 || m.h <= 0 {
		return ""
	}
	lines := m.frame()
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = m.paint.paint(l)
	}
	return strings.Join(out, "\n")
}

// frame lays out every row of the screen, each exactly m.w cells wide.
func (m *model) frame() []line {
	lay := computeLayout(m.w, m.h)
	if lay.TooSmall {
		msg := fmt.Sprintf("terminal too small: %d×%d, need %d×%d", m.w, m.h, minWidth, minHeight)
		out := []line{fitLine(line{{text: " " + msg, role: rMuted}}, m.w)}
		for len(out) < m.h {
			out = append(out, fitLine(nil, m.w))
		}
		return out
	}
	out := []line{fitLine(m.header(lay), m.w)}
	if m.help {
		out = append(out, m.helpPane(lay.W, lay.TopH+lay.BotH)...)
	} else {
		left := m.leftPane(lay)
		right := m.detailPane(lay)
		for i := 0; i < lay.TopH; i++ {
			out = append(out, append(append(line{}, left[i]...), right[i]...))
		}
		out = append(out, m.candPane(lay)...)
	}
	out = append(out, fitLine(m.keybar(lay), m.w))
	return out
}

// ---- header -------------------------------------------------------------

func (m *model) budget() (usd, budget float64, known bool) {
	budget = m.opts.BudgetUSD
	if u := m.st.usage; u != nil {
		usd, known = u.USD, true
		if budget <= 0 {
			budget = u.BudgetUSD
		}
	}
	if budget <= 0 {
		budget = m.arts.budget
	}
	return usd, budget, known
}

// clampFrac clamps a gauge fraction to [0, 1], NaN to 0. math.Max and
// math.Min pass NaN through, and converting NaN to an int is not portable:
// on amd64 it is math.MinInt64, which made strings.Repeat panic.
func clampFrac(frac float64) float64 {
	if !(frac > 0) {
		return 0
	}
	return math.Min(1, frac)
}

// gauge is the budget bar: block characters plus, always, the text value.
func gauge(frac float64, cells int) (filled, track string) {
	frac = clampFrac(frac)
	halves := int(math.Round(frac * float64(cells*2)))
	if frac > 0 && halves == 0 {
		halves = 1 // any budget use shows
	}
	full, half := halves/2, halves%2
	filled = strings.Repeat("━", full)
	if half == 1 {
		filled += "╸"
	}
	return filled, strings.Repeat("─", cells-full-half)
}

// money formats a header dollar figure, or "invalid" for a value no run
// reports (sanitize.ValidUSD). The live and replay header keeps two
// decimals at every size ("$0.08 / $0.25", as the README demo shows it); a
// recorded run, or one with no events, shows its cost and budget with
// sanitize.USDText instead (four decimals under a dollar). The two differ
// on purpose, and the header's format is not to change.
func money(v float64) string {
	if !sanitize.ValidUSD(v) {
		return "invalid"
	}
	return "$" + strconv.FormatFloat(v, 'f', 2, 64)
}

func (m *model) header(lay layout) line {
	wide := lay.W >= 90
	gap := "  "
	if wide {
		gap = "   "
	}
	left := line{{text: " "}, {text: "ZeroTrust.sh", role: rEmph}}
	var right line
	if wide { // below 90 columns the title and model keep the room
		el, er := "—", rFaint // not known: no start or end recorded, or implausibly long
		if d, ok := m.elapsed(); ok {
			el, er = fmtClock(d), rMuted
		}
		right = append(right, seg{text: "elapsed ", role: rFaint}, seg{text: el, role: er}, seg{text: gap + " "})
	}
	usd, budget, _ := m.budget()
	money := money
	if m.recorded() {
		money = sanitize.USDText // run.json's figures, as plain and report.html show them
	}
	right = append(right, seg{text: "budget ", role: rFaint})
	if budget > 0 {
		cells := 6
		if wide {
			cells = 8
		}
		// The filled part is neutral text, never amber: amber is for short
		// text and thin strokes, not fills. In 16 colours and NO_COLOR the
		// heavy glyph against the light track and the value carry it.
		f, t := gauge(usd/budget, cells)
		right = append(right, seg{text: f, role: rEmph}, seg{text: t, role: rFaint})
		val := money(usd) + "/" + money(budget)
		sep := " "
		if wide {
			val, sep = money(usd)+" / "+money(budget), "  "
		}
		vr := rBody
		if usd > budget {
			vr = rAccent // over the cap: the value, short text, turns amber
		}
		right = append(right, seg{text: sep}, seg{text: val, role: vr})
	} else {
		// No cap: the figure alone, which is tokens times the configured
		// prices, an estimate and not what the provider charged.
		right = append(right, seg{text: money(usd) + " est.", role: rBody})
	}
	right = append(right, seg{text: " "})
	title := m.title
	if title == "" {
		title = strings.TrimSpace(m.arts.target + gap + m.arts.model)
	}
	room := lay.W - left.width() - right.width() - len(gap) - 1
	if title != "" && room > 4 {
		left = append(left, seg{text: gap}, seg{text: truncate(title, room)})
	}
	pad := lay.W - left.width() - right.width()
	if pad < 1 {
		return fitLine(append(left, right...), lay.W)
	}
	return append(append(left, seg{text: strings.Repeat(" ", pad)}), right...)
}

// recorded reports whether the view shows run.json's record of a run
// directory with no events.jsonl (runState.useManifest), not a run's events.
func (m *model) recorded() bool { return !m.live && m.opts.NoEvents && m.arts.finalOK }

// elapsed is the run's elapsed time, ok false when it is not known: with
// no events.jsonl, when run.json lacks the run's start or end or they are
// out of order (runfs.Span); and whenever it is implausibly long
// (runfs.MaxSpan), as a corrupt or crafted time makes it.
func (m *model) elapsed() (time.Duration, bool) {
	if m.recorded() {
		return runfs.Span(m.st.first, m.st.last)
	}
	if m.st.first.IsZero() {
		return 0, true
	}
	d := m.clock().Sub(m.st.first)
	if d < 0 {
		return 0, true
	}
	return d, d <= runfs.MaxSpan
}

// fmtClock formats a run duration as m:ss or h:mm:ss.
func fmtClock(d time.Duration) string {
	s := int(d / time.Second)
	if s >= 3600 {
		return fmt.Sprintf("%d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

// fmtStage formats a stage duration: 38.2s under a minute, 6:48.0 under
// an hour, else 1:00:12, as the header's elapsed time: at most seven
// columns below ten hours.
func fmtStage(d time.Duration) string {
	if d < time.Minute {
		return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) + "s"
	}
	if d >= time.Hour {
		return fmtClock(d)
	}
	ds := int(d / (100 * time.Millisecond))
	return fmt.Sprintf("%d:%02d.%d", ds/600, ds/10%60, ds%10)
}

// ---- borders ------------------------------------------------------------

// boxTop is a pane's top border with its title, then faint text after the
// title, if any (see detailView.titleFaint). The focused pane is drawn
// heavy (┏━) with an emphasised title: the shape carries focus.
func boxTop(w int, title, faint string, focused bool) line {
	h, l, r, br := "─", "┌─", "┐", rLine
	tr := rMuted
	if focused {
		h, l, r, br, tr = "━", "┏━", "┓", rAccent, rEmph
	}
	room := max(0, w-6)
	faint = truncate(faint, room)
	t := line{{text: " " + truncate(title, max(0, room-width(faint))), role: tr}}
	if faint != "" {
		t = append(t, seg{text: faint, role: rFaint})
	}
	t = append(t, seg{text: " ", role: tr})
	rest := w - 2 - t.width() - 1
	out := line{{text: l, role: br}}
	out = append(out, t...)
	return append(out, seg{text: strings.Repeat(h, max(0, rest)) + r, role: br})
}

func boxBottom(w int, focused bool) line {
	if focused {
		return line{{text: "┗" + strings.Repeat("━", w-2) + "┛", role: rAccent}}
	}
	return line{{text: "└" + strings.Repeat("─", w-2) + "┘", role: rLine}}
}

func boxSide(focused bool) seg {
	if focused {
		return seg{text: "┃", role: rAccent}
	}
	return seg{text: "│", role: rLine}
}

// box wraps inner rows (each fitted to w-2) in a border of height h.
func box(w, h int, title string, focused bool, inner []line) []line {
	return boxFaint(w, h, title, "", focused, inner)
}

// boxFaint is box with faint text after the title.
func boxFaint(w, h int, title, faint string, focused bool, inner []line) []line {
	out := []line{boxTop(w, title, faint, focused)}
	side := boxSide(focused)
	for i := 0; i < h-2; i++ {
		var row line
		if i < len(inner) {
			row = inner[i]
		}
		out = append(out, append(append(line{side}, fitLine(row, w-2)...), side))
	}
	return append(out, boxBottom(w, focused))
}

// ---- left pane: stages, then the agent tree -----------------------------

type leftKind int

const (
	lkStage leftKind = iota
	lkNotes
	lkAgent
	lkCall
	lkBlank
	lkHeader
)

type leftRow struct {
	kind     leftKind
	stage    *stage
	agent    *agent
	call     *toolCall
	lastKid  bool // the agent is the last child of the planner
	lastCall bool
	child    bool // the agent hangs under the planner
}

func (r leftRow) selectable() bool { return r.kind <= lkCall }

func (r leftRow) key() string {
	switch r.kind {
	case lkStage:
		return "s:" + r.stage.Name
	case lkNotes:
		return "n"
	case lkAgent:
		return "a:" + r.agent.Name
	case lkCall:
		return "c:" + r.agent.Name + ":" + strconv.Itoa(r.call.ID)
	}
	return ""
}

// eachNote visits every note in order: the run's gaps and warnings; the
// run directory's notes, which hold the shared notes (repeat,
// contradiction, orphan, display fields); the display's own; the
// unknown-kinds note; then the capability grants and their "+N more" note.
// The shared notes, the unknown-kinds note and the grants come in this
// order in every view (a plain replay prints them so at Close; report.html
// lists the notes in this order above its Hardening table, which is the
// grants' place). It copies no note, so a frame can count or filter the
// notes without building a list.
func (m *model) eachNote(fn func(note)) {
	for _, n := range m.st.notes {
		fn(n)
	}
	m.eachRunDirNote(fn)
	if m.dropped > 0 {
		fn(note{Kind: "display", Text: strconv.Itoa(m.dropped) + " event(s) dropped by the display queue; the run itself is unaffected"})
	}
	for _, a := range m.st.agents {
		if a.Trimmed > 0 {
			fn(note{Kind: "display", Text: a.Short + ": " + strconv.Itoa(a.Trimmed) + " earlier tool call(s) not shown (the last " + strconv.Itoa(maxAgentCalls) + " are kept)"})
		}
	}
	if m.busDropped != nil {
		if n := m.busDropped(); n > 0 {
			fn(note{Kind: "display", Text: strconv.FormatUint(n, 10) + " event(s) dropped by the event bus before the display saw them; the run itself is unaffected"})
		}
	}
	if m.st.unknown > 0 {
		fn(note{Kind: "display", Text: runfs.UnknownKindsNote(m.st.unknown)})
	}
	// Under a group summary, how many confirmed candidates count on their
	// own because their text is not shown as recorded, as plain and
	// report.html say it under theirs.
	if n := m.grouping().RefusedNote(); n != "" {
		fn(note{Kind: "display", Text: n})
	}
	for _, n := range m.arts.grants {
		fn(n)
	}
}

// eachRunDirNote visits the run directory's notes not held, at most
// maxNotes of them in order, then one closing note that counts the rest
// not held. A held note is neither shown nor counted, so it tells nothing
// before its time. It visits only notes that are not held, through their
// keys, so a frame does not scan the held ones.
func (m *model) eachRunDirNote(fn func(note)) {
	a := &m.arts
	more := 0
	if m.st.settled {
		// Nothing is held: the first maxNotes kept notes, then the rest.
		shown := min(len(a.notes), maxNotes)
		for _, n := range a.notes[:shown] {
			fn(n)
		}
		more = len(a.notes) - shown
		for _, c := range a.notesOver {
			more += c
		}
	} else {
		// Each key's indices are in order: merge the released keys' lists
		// for the first maxNotes notes, and count the rest without
		// visiting them.
		var lists [][]int
		total := 0
		for _, k := range m.releasedKeys() {
			if l := a.keyIdx[k]; len(l) > 0 {
				lists = append(lists, l)
				total += len(l)
			}
			more += a.notesOver[k]
		}
		shown := 0
		for ; shown < maxNotes; shown++ {
			next := -1
			for j, l := range lists {
				if len(l) > 0 && (next < 0 || l[0] < lists[next][0]) {
					next = j
				}
			}
			if next < 0 {
				break
			}
			fn(a.notes[lists[next][0]])
			lists[next] = lists[next][1:]
		}
		more += total - shown
	}
	if more > 0 {
		fn(note{Kind: "display", Text: "+" + strconv.Itoa(more) + " more run-directory notes not shown"})
	}
}

// releasedKeys lists the hold keys whose notes are not held before the
// merge: the zero key and each candidate's whose verdict event has been
// replayed (model.held). Once the run is over no key holds a note.
func (m *model) releasedKeys() []noteKey {
	ks := []noteKey{{}}
	for id := range m.st.candByID {
		if k := (noteKey{id: id}); !m.held(k.note()) {
			ks = append(ks, k)
		}
	}
	return ks
}

// held reports whether a run-directory note is held back: it tells of a
// verdict or of evidence the replay has not reached. A note for one
// candidate shows once that candidate's verdict event has been replayed;
// any other such note, and every note once the run is over (merge), shows
// then. A note about the files alone is never held.
func (m *model) held(n note) bool {
	switch {
	case m.st.settled:
		return false
	case n.holdAll:
		return true
	case n.holdID != "":
		c := m.st.candByID[n.holdID]
		return c == nil || c.awaiting()
	}
	return false
}

// notes lists every note; only the notes pane, which shows them all, needs
// the list.
func (m *model) notes() []note {
	var ns []note
	m.eachNote(func(n note) { ns = append(ns, n) })
	return ns
}

// hasNotes reports whether there is any note, without building them.
func (m *model) hasNotes() bool {
	if len(m.st.notes) > 0 || len(m.arts.grants) > 0 || m.dropped > 0 || m.st.unknown > 0 {
		return true
	}
	if m.grouping().RefusedNote() != "" {
		return true
	}
	// A note only counted has kept notes before it, shown whenever it
	// would be (artifacts.countNote): the kept notes decide.
	if m.st.settled {
		if len(m.arts.notes) > 0 {
			return true
		}
	} else {
		for _, k := range m.releasedKeys() {
			if len(m.arts.keyIdx[k]) > 0 {
				return true
			}
		}
	}
	for _, a := range m.st.agents {
		if a.Trimmed > 0 {
			return true
		}
	}
	return m.busDropped != nil && m.busDropped() > 0
}

// stageTitle is a stage's name as the stage row, its detail title and the
// key bar show it: "—" when the event named no stage, as report.html's
// Stages table shows it. Any other name is already runfs.StageName's.
func stageTitle(st *stage) string {
	if st.Name == "" {
		return "—"
	}
	return st.Name
}

func (m *model) leftRows() []leftRow {
	lay := computeLayout(m.w, m.h)
	var rows []leftRow
	stages := !lay.Compact || !m.showAgents
	agents := !lay.Compact || m.showAgents
	if stages {
		for _, st := range m.st.stages {
			rows = append(rows, leftRow{kind: lkStage, stage: st})
		}
		if m.hasNotes() {
			rows = append(rows, leftRow{kind: lkNotes})
		}
	}
	if agents {
		if stages {
			rows = append(rows, leftRow{kind: lkBlank})
		}
		rows = append(rows, leftRow{kind: lkHeader})
		hasPlanner := len(m.st.agents) > 0 && m.st.agents[0].isPlanner
		for i, a := range m.st.agents {
			r := leftRow{kind: lkAgent, agent: a, child: hasPlanner && i > 0, lastKid: i == len(m.st.agents)-1}
			rows = append(rows, r)
			if a.Expanded {
				for j, k := range a.Calls {
					rows = append(rows, leftRow{kind: lkCall, agent: a, call: k, child: r.child, lastKid: r.lastKid, lastCall: j == len(a.Calls)-1})
				}
			}
		}
	}
	return rows
}

// leftIndex is the selected row's index, or a sensible default: the running
// stage, else the first selectable row. -1 if nothing is selectable.
func (m *model) leftIndex(rows []leftRow) int {
	first, running := -1, -1
	for i, r := range rows {
		if !r.selectable() {
			continue
		}
		if r.key() == m.leftSel && m.leftSel != "" {
			return i
		}
		if first < 0 {
			first = i
		}
		if r.kind == lkStage && r.stage.Status == statusRunning {
			running = i
		}
	}
	if running >= 0 {
		return running
	}
	return first
}

func stepSelectable(rows []leftRow, idx, d int) int {
	if idx < 0 {
		return -1
	}
	step := 1
	if d < 0 {
		step, d = -1, -d
	}
	for ; d > 0; d-- {
		next := -1
		for j := idx + step; j >= 0 && j < len(rows); j += step {
			if rows[j].selectable() {
				next = j
				break
			}
		}
		if next < 0 {
			break
		}
		idx = next
	}
	return idx
}

// stageStatus is stageWord as the view shows it: with no events.jsonl
// (Options.NoEvents) a stage's status is run.json's (runState.useManifest),
// so a stage run.json gives no status, or does not list, is "—", not
// "queued".
func (m *model) stageStatus(st *stage) (string, role) {
	if m.opts.NoEvents && st.Status == statusQueued {
		return "—", rFaint
	}
	return stageWord(st)
}

func stageWord(st *stage) (string, role) {
	switch st.Status {
	case statusQueued:
		return "queued", rFaint
	case statusRunning:
		return "running", rEmph
	case statusComplete:
		return "done", rMuted
	case statusPartial:
		return "partial", rAccent
	case statusFailed:
		return "failed", rAccent
	}
	return st.StatusText, rMuted
}

func (m *model) stageDur(st *stage) time.Duration {
	switch {
	case st.Start.IsZero():
		return -1
	case !st.End.IsZero() || m.recorded():
		// An end before the start, an implausibly long span, or, with
		// no events.jsonl, no end recorded: not known (runfs.Span).
		if d, ok := runfs.Span(st.Start, st.End); ok {
			return d
		}
		return -1
	default:
		d := m.clock().Sub(st.Start)
		switch {
		case d > runfs.MaxSpan:
			return -1
		case d > 0:
			return d
		}
		return 0
	}
}

func (m *model) leftPane(lay layout) []line {
	w, h := lay.LeftW, lay.TopH
	focused := m.focus == paneLeft && !m.help
	tw := w - 4 // text width inside the 1-cell padding
	rows := m.leftRows()
	sel := -1
	if m.leftActive {
		sel = m.leftIndex(rows)
	}
	hint := lay.Compact
	view := leftView(lay)
	off, n, pins, up, down := leftWindow(rows, m.leftOff, sel, view)
	m.leftOff = off
	var inner []line
	if up {
		inner = append(inner, moreLine("↑", off-len(pins)))
	}
	for _, i := range pins {
		inner = append(inner, m.leftRow(rows[i], tw, i == sel))
	}
	stagesShown := false
	for i := off; i < len(rows) && i < off+n; i++ {
		inner = append(inner, m.leftRow(rows[i], tw, i == sel))
		stagesShown = stagesShown || rows[i].kind == lkStage || rows[i].kind == lkNotes
	}
	if down {
		inner = append(inner, moreLine("↓", len(rows)-off-n))
	}
	// The title names what the pane shows: the stages, or only the agent
	// tree (folded to it on a short terminal, or scrolled past the stages).
	title := "STAGES"
	if (lay.Compact && m.showAgents) || (!stagesShown && off > 0) {
		title = "AGENTS"
	}
	if hint {
		for len(inner) < view {
			inner = append(inner, nil)
		}
		inner = append(inner, line{{text: " "}, {text: "a  " + m.toggleWord(), role: rFaint}})
	}
	return box(w, h, title, focused, inner)
}

// toggleWord is what the a key shows next on a short terminal, where the
// left pane holds the stages or the agent tree: the in-pane hint and the
// key bar both say it.
func (m *model) toggleWord() string {
	if m.showAgents {
		return "stages"
	}
	return "agents"
}

// leftView is how many lines of the left pane hold rows: its inner height,
// less the hint line on a compact layout.
func leftView(lay layout) int {
	view := lay.TopH - 2
	if lay.Compact {
		view--
	}
	return view
}

// leftWindow places the left pane's window of view lines over rows: the
// first row shown (off), how many list rows follow (n), the rows pinned
// above them, and whether a counting line sits above or below. It moves
// the window from off only as far as the selection needs, then pulls it up
// while it would end in blank lines.
//
// A window shows at most view list rows, so none that starts before
// sel-view+1 can hold the selection: off jumps there first, and only the
// last few steps, where pins and counting lines decide, are taken one row
// at a time. A jump to the end of a long tree costs a handful of layouts,
// not one per row.
func leftWindow(rows []leftRow, off, sel, view int) (int, int, []int, bool, bool) {
	total := len(rows)
	off = clampInt(off, 0, max(0, total-1))
	if sel >= 0 && sel < off {
		off = sel
	}
	if sel >= 0 && off < sel-view+1 {
		off = sel - view + 1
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
	pins, n, up, down := leftLayout(rows, off, view)
	return off, n, pins, up, down
}

// leftLayout is the window of view lines that starts at row off.
//
// Rows cut off above or below the window are counted on a faint line in
// place of the first or last row, so a long list never just stops. Once
// the list is scrolled past the agent tree's column header, rows above the
// window are pinned at the top, as many as view-3 lines allow (leftPins):
// the header, then the agent whose tool calls start the window, then the
// planner. A view of five or more lines, which every pane of the minimum
// terminal size has, pins at least the first two, so a tool call in view
// always keeps its column names and its agent; only the planner may be
// dropped. A view of four lines pins the header alone, and one of three or
// fewer pins nothing; a view of fewer than three lines has no counting
// lines either.
func leftLayout(rows []leftRow, off, view int) (pins []int, n int, up, down bool) {
	n = view
	if view >= 3 {
		pins = leftPins(rows, off, view-3) // room for ↑, ↓ and one list row
		n -= len(pins)
		if off-len(pins) > 0 {
			up, n = true, n-1
		}
		if off+n < len(rows) {
			down, n = true, n-1
		}
	}
	return pins, max(1, n), up, down
}

// leftPins lists the rows above off that stay pinned, in tree order, at
// most room of them. By rank: the agent column header; the agent whose
// tool calls start the window, the owner of every call in view whose agent
// row is scrolled out (so of a selected call); the planner. Short of room,
// the lowest rank goes first: with room for two, the planner is dropped;
// with one, the owner too.
func leftPins(rows []leftRow, off, room int) []int {
	var owner *agent
	if off < len(rows) && rows[off].kind == lkCall {
		owner = rows[off].agent
	}
	header, own, planner := -1, -1, -1
	for i := 0; i < off && i < len(rows); i++ {
		switch r := rows[i]; {
		case r.kind == lkHeader && header < 0:
			header = i
		case r.kind == lkAgent && r.agent == owner && own < 0:
			own = i
		case r.kind == lkAgent && r.agent.isPlanner && planner < 0:
			planner = i
		}
	}
	var pins []int
	for _, i := range []int{header, own, planner} {
		if i >= 0 && len(pins) < room {
			pins = append(pins, i)
		}
	}
	sort.Ints(pins)
	return pins
}

// moreLine counts the rows a scrolled list hides on one side.
func moreLine(arrow string, n int) line {
	return line{{text: "   "}, {text: arrow + " " + strconv.Itoa(n) + " more", role: rFaint}}
}

// scrollTo keeps row sel visible in a window of n rows over total rows.
func scrollTo(off, sel, n, total int) int {
	if n <= 0 {
		return 0
	}
	if sel >= 0 {
		if sel < off {
			off = sel
		}
		if sel >= off+n {
			off = sel - n + 1
		}
	}
	return clampInt(off, 0, max(0, total-n))
}

// selRow builds a selectable row: marker column, then the tinted cells.
func selRow(selected bool, cells line, w int) line {
	marker := seg{text: " "}
	if selected {
		marker = seg{text: theme.SelectionMarker, role: rAccent}
		for i := range cells {
			cells[i].sel = true
		}
	}
	cells = fitLine(cells, w-2)
	if selected {
		for i := range cells {
			cells[i].sel = true
		}
	}
	return append(line{marker}, append(cells, seg{text: " "})...)
}

func (m *model) leftRow(r leftRow, tw int, selected bool) line {
	switch r.kind {
	case lkBlank:
		return nil
	case lkHeader:
		callsW := 5
		return line{{text: " "}, {text: fit("AGENT", agentNameW(tw)), role: rLabel},
			{text: fit("TIME", tw-agentNameW(tw)-callsW), role: rLabel}, {text: fitRight("TOOLS", callsW), role: rLabel}}
	case lkStage:
		st := r.stage
		nameW := stageNameW(tw)
		word, wr := m.stageStatus(st)
		nr := rBody
		if st.Status == statusRunning {
			nr = rEmph
		}
		dur := m.stageDur(st)
		ds, dr := "—", rFaint
		if dur >= 0 {
			ds, dr = fmtStage(dur), rMuted
		}
		// The duration keeps its full width and a space before it, so a
		// status word never runs into it.
		durW := max(7, width(ds))
		if st.Name == "" {
			nr = rFaint
		}
		return selRow(selected, line{
			{text: fit(stageTitle(st), nameW), role: nr},
			{text: fit(word, tw-nameW-durW-1), role: wr},
			{text: " " + fitRight(ds, durW), role: dr},
		}, tw+2)
	case lkNotes:
		gaps, warns, other := 0, 0, 0
		m.eachNote(func(n note) {
			switch n.Kind {
			case "gap":
				gaps++
			case "warning":
				warns++
			default:
				other++
			}
		})
		var parts []string
		if gaps > 0 {
			parts = append(parts, plural(gaps, "gap"))
		}
		if warns > 0 {
			parts = append(parts, plural(warns, "warning"))
		}
		if other > 0 {
			parts = append(parts, plural(other, "note"))
		}
		nameW := stageNameW(tw)
		return selRow(selected, line{{text: fit("notes", nameW)}, {text: strings.Join(parts, ", "), role: rAccent}}, tw+2)
	case lkAgent:
		return selRow(selected, m.agentCells(r, tw), tw+2)
	case lkCall:
		return selRow(selected, m.callCells(r, tw), tw+2)
	}
	return nil
}

func plural(n int, w string) string {
	if n == 1 {
		return "1 " + w
	}
	return strconv.Itoa(n) + " " + w + "s"
}

// stageNameW is the width of the stage and notes rows' name column. The
// narrow one still fits the longest engine stage name, teardown, and a
// space.
func stageNameW(tw int) int {
	if tw >= 30 {
		return 12
	}
	return 9
}

// agentNameW is the width of the agents rows' name column. The narrow one
// (the 28-column left pane, tw 24) fits a child row's tree mark, the
// longest vulnerability class, injection, and a space, and leaves the TIME
// bar its two-cell minimum. A numbered repeat (injection-2) is still cut.
func agentNameW(tw int) int {
	if tw >= 30 {
		return 14
	}
	return 12
}

func (m *model) attackSpan() time.Duration {
	var longest time.Duration
	now := m.clock()
	for _, a := range m.st.agents {
		if d, ok := m.st.span(a, now); ok {
			longest = max(longest, d)
		}
	}
	return longest
}

func (m *model) agentCells(r leftRow, tw int) line {
	a := r.agent
	prefix := ""
	if r.child {
		prefix = "├ "
		if r.lastKid {
			prefix = "└ "
		}
	}
	nameW := agentNameW(tw)
	timeW, callsW, gap := 5, 3, 2
	if tw < 30 {
		gap = 1
	}
	barW := max(2, tw-nameW-gap-timeW-1-callsW)
	span, known := m.st.span(a, m.clock())
	frac, spanText := float64(span)/math.Max(1, float64(m.attackSpan())), fmtClock(span)
	if !known {
		frac, spanText = 0, "—" // no bar for a span no run could have
	}
	f, t := gauge(frac, barW)
	return line{
		{text: fit(prefix+a.Short, nameW-1) + " "},
		{text: f, role: rMuted}, {text: t, role: rFaint}, {text: strings.Repeat(" ", gap)},
		{text: fitRight(spanText, timeW), role: rMuted}, {text: " "},
		{text: fitRight(strconv.Itoa(a.callCount()), callsW), role: rMuted},
	}
}

func (m *model) callCells(r leftRow, tw int) line {
	k := r.call
	stem := "  "
	if r.child && !r.lastKid {
		stem = "│ "
	}
	branch := "├ "
	if r.lastCall {
		branch = "└ "
	}
	what, w := k.Tool, tw-width(stem+branch)-5
	if method, route := k.shown(); route != "" {
		what = callRoute(method, route, w)
	}
	st, sr := "…", rFaint
	switch {
	case k.Status > 0:
		st, sr = strconv.Itoa(k.Status), rMuted
	case k.Done, k.bounded:
		st, sr = "—", rFaint
	}
	return line{
		{text: stem + branch, role: rFaint},
		{text: fit(what, w)},
		{text: fitRight(st, 5), role: sr},
	}
}

// callMethodCols is the most columns a call row gives the method when it
// cannot show "METHOD route" whole: the route, which tells one call from
// another, keeps the rest of the row. Every standard method (at most
// seven letters) fits, so only a long, odd method is cut further, to
// seven columns and "…"; the call's REQUEST head shows it whole. A mark
// (⟦…⟧) the cut would fall inside is dropped whole, as runfs's caps drop
// it, so the method may show shorter, as "…" alone at the least.
const callMethodCols = 8

// callRoute is a call row's "METHOD route" within w columns, by the rule
// of callMethodCols.
func callRoute(method, route string, w int) string {
	full := displayRoute(method, route)
	if width(full) <= w || width(method) <= callMethodCols {
		return full
	}
	short := strings.TrimSuffix(ansi.Truncate(method, callMethodCols, "…"), "…")
	if i := strings.LastIndex(short, "⟦"); i >= 0 && !strings.Contains(short[i:], "⟧") {
		short = short[:i]
	}
	return displayRoute(short+"…", route)
}

// displayRoute is "METHOD route", both as every view shows them (a
// candidate's routeShown, a call's shown), with the route percent-decoded
// for reading when that hides nothing Unicode marks as invisible: the
// decoded form is used only when it reads the same sanitised and trimmed
// (no control, line break, escape or format character, Hangul filler such
// as U+3164 or U+115F, or whitespace at either end: sanitising marks or
// drops those) and reads as text (readsAsText). Else the route is shown as
// it came. So decoding never adds a character Unicode marks as invisible
// (a control, a default-ignorable, unassigned or private-use code point)
// and never leaves a route with only whitespace and combining marks; a
// symbol a font draws blank (readsAsText) is not ruled out.
//
// Two routes may still read alike, one decoded and one as it came
// ("/a%2520" decodes to the "/a%20" another route shows undecoded): that
// is accepted, since the call's REQUEST line shows each route as it came.
func displayRoute(method, route string) string {
	r := route
	if d, err := url.PathUnescape(route); err == nil && d == strings.TrimSpace(d) && sanitize.Line(d) == d && readsAsText(d) {
		r = d
	}
	return cell(strings.TrimSpace(method + " " + r))
}

// readsAsText reports whether every character of s is a letter, mark,
// number, punctuation, symbol or separator and is not default-ignorable,
// and at least one is neither whitespace nor a combining mark (a lone
// U+0301 prints nothing of its own). So it refuses:
//
//   - a control, a format character or a surrogate (sanitize.Line marks
//     the first two anyway);
//   - a private-use character (U+E000), a noncharacter (U+FDD0, U+FFFF) or
//     any unassigned code point (U+0378, U+2065, U+E0080): none is in those
//     categories;
//   - every Default_Ignorable_Code_Point (UAX #44): besides format
//     characters, that is Other_Default_Ignorable_Code_Point (U+034F,
//     U+115F, U+17B4, U+17B5, U+3164) and Variation_Selector
//     (U+180B-U+180F, U+FE00-U+FE0F, U+E0100-U+E01EF);
//   - U+2800, a braille pattern that prints blank.
//
// No Unicode property names the other symbols some fonts draw blank (U+1D159
// MUSICAL SYMBOL NULL NOTEHEAD, say), so those are let through.
func readsAsText(s string) bool {
	text := false
	for _, r := range s {
		switch {
		case r == '\u2800', unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector),
			!unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z):
			return false
		case !unicode.IsSpace(r) && !unicode.In(r, unicode.Mn, unicode.Me):
			text = true
		}
	}
	return text
}

// ---- candidates table ---------------------------------------------------

// confirmedLegend explains the CONFIRMED verdict. Every confirming oracle
// replays the PoC against a reset target, so a replay count could only ever
// read 1/1; the table has no replay column and says this once instead.
const confirmedLegend = "confirmed = reproduced against a freshly reset target"

// provenMeaning is the help pane's gloss on provenLabel.
const provenMeaning = "the oracle that confirmed the exploit, or — if none is named"

// faintRouteMeaning is the help pane's gloss on a faint ROUTE: one taken
// from the PoC request (runfs.RouteFromPoC). report.html says the same to
// a screen reader in the route cell.
const faintRouteMeaning = "faint: from the PoC request; the candidate gave no route"

// provenW is the width of the PROVEN BY column: its header; the longest
// oracle name, browser, is shorter.
const provenW = len(provenLabel)

// provenLabel heads the column and the evidence pane's field that name the
// confirming oracle (runfs.ConfirmingOracle). They show "—" when none is
// named: for any verdict but confirmed, and for a confirmed candidate whose
// pocs file and verdict event name none. Under this label that reads as
// nothing proven, where under ORACLE it read as no oracle having run.
const provenLabel = "PROVEN BY"

type candCols struct {
	numW, clsGap, routeW, agentW, titleW int
}

func candColumns(iw, maxNum int) candCols {
	c := candCols{numW: max(1, len(strconv.Itoa(maxNum))), clsGap: 1}
	wide := iw >= 90
	if wide {
		c.clsGap, c.agentW = 2, 13
	}
	fixed := 3 + c.numW + 1 + theme.VerdictWidth + 2 + 9 + c.clsGap + 2 + provenW + 1
	if wide {
		fixed += 3 + c.agentW
	}
	flex := iw - fixed
	if iw >= 140 {
		c.titleW = flex / 2
		flex -= c.titleW + 2
	}
	c.routeW = max(8, flex)
	return c
}

func (m *model) candPane(lay layout) []line {
	w, h := lay.W, lay.BotH
	iw := w - 2
	focused := m.focus == paneCands && !m.help
	cs := m.visibleCands()
	items, gr := m.candItems()
	maxNum := 1
	for _, c := range m.st.cands {
		maxNum = max(maxNum, c.Num)
	}
	cols := candColumns(iw, maxNum)
	title := "CANDIDATES  " + strconv.Itoa(len(m.st.cands))
	if m.filter != "" || m.filtering {
		title = fmt.Sprintf("CANDIDATES  %d of %d  /%s", len(cs), len(m.st.cands), m.filter)
	}
	hdr := line{{text: "   "}, {text: fitRight("#", cols.numW), role: rLabel}, {text: " "},
		{text: fit("VERDICT", theme.VerdictWidth), role: rLabel}, {text: "  "},
		{text: fit("CLASS", 9), role: rLabel}, {text: strings.Repeat(" ", cols.clsGap)},
		{text: fit("ROUTE", cols.routeW), role: rLabel}, {text: "  "}}
	if cols.titleW > 0 {
		hdr = append(hdr, seg{text: fit("TITLE", cols.titleW), role: rLabel}, seg{text: "  "})
	}
	hdr = append(hdr, seg{text: fit(provenLabel, provenW), role: rLabel})
	if cols.agentW > 0 {
		hdr = append(hdr, seg{text: "   "}, seg{text: fit("AGENT", cols.agentW), role: rLabel})
	}
	inner := []line{hdr}
	view := h - 3
	sel := -1
	if len(items) > 0 {
		sel = m.itemIndex(items, gr)
	}
	m.candOff = scrollTo(m.candOff, sel, view, len(items))
	for i := m.candOff; i < len(items) && len(inner) <= view; i++ {
		it := items[i]
		if it.header() {
			inner = append(inner, m.groupRow(gr.Groups[it.g], cols, iw, i == sel))
			continue
		}
		inner = append(inner, m.memberRow(it.c, it.branch, cols, iw, i == sel))
	}
	// The legend says what CONFIRMED means, where a spare row allows.
	if !lay.Compact && len(inner) < view+1 && len(cs) > 0 {
		for len(inner) < view {
			inner = append(inner, nil)
		}
		inner = append(inner, line{{text: "   "}, {text: confirmedLegend, role: rFaint}})
	}
	if len(cs) == 0 {
		msg := "no candidates yet"
		if m.filter != "" {
			msg = "no candidate matches the filter"
		} else if m.done {
			msg = "no candidates"
		}
		inner = append(inner, line{{text: "   "}, {text: msg, role: rFaint}})
	}
	// When some candidates group, the title says how many are confirmed
	// and how many of them are distinct (runfs.Grouping.Summary), after
	// the title, which it never pushes out.
	if s := gr.Summary(); s != "" {
		return boxFaint(w, h, title, truncate("  "+s, max(0, w-6-width(title))), focused, inner)
	}
	return box(w, h, title, focused, inner)
}

func dash(s string) (string, role) {
	if s == "" {
		return "—", rFaint
	}
	return s, rBody
}

func (m *model) candRow(c *candidate, cols candCols, iw int, selected bool) line {
	return m.memberRow(c, "", cols, iw, selected)
}

// memberRow is candRow for a member of an open group: branch is its tree
// mark, which leads its ROUTE cell, that cell that much narrower. With no
// branch it is candRow.
func (m *model) memberRow(c *candidate, branch string, cols candCols, iw int, selected bool) line {
	v := c.verdictOf()
	rule := seg{text: " "}
	if v == verdictConfirmed {
		rule = seg{text: "▌", role: rAlarm}
	}
	marker := seg{text: " "}
	if selected {
		marker = seg{text: theme.SelectionMarker, role: rAccent}
	}
	word, wr := verdictCell(v)
	// Taken from the PoC request: the path alone, the column's shape for
	// every row, faint; the evidence pane gives the method and says so.
	route, rr := dash(displayRoute(c.routeShown(&m.arts)))
	if _, _, from := c.route(&m.arts); from == runfs.RouteFromPoC {
		rr = rFaint
	}
	orc, or := dash(c.oracleName(&m.arts))
	cls, cr := dash(c.Class)
	cells := line{{text: " "}, {text: fitRight(strconv.Itoa(c.Num), cols.numW), role: rMuted}, {text: " "},
		{text: fit(word, theme.VerdictWidth), role: wr}, {text: "  "},
		{text: fit(cls, 9), role: cr}, {text: strings.Repeat(" ", cols.clsGap)}}
	routeW := cols.routeW
	if branch != "" {
		// The tree mark leads the ROUTE cell, so every column before it
		// stays under its header.
		cells = append(cells, seg{text: branch, role: rFaint})
		routeW = max(1, routeW-width(branch))
	}
	cells = append(cells, seg{text: fit(route, routeW), role: rr}, seg{text: "  "})
	if cols.titleW > 0 {
		t, tr := dash(c.Title)
		if tr == rBody {
			tr = rMuted
		}
		cells = append(cells, seg{text: fit(t, cols.titleW), role: tr}, seg{text: "  "})
	}
	cells = append(cells, seg{text: fit(orc, provenW), role: or})
	if cols.agentW > 0 {
		ag := c.Agent
		if a := m.st.agentByName[c.Agent]; a != nil {
			ag = a.Short
		}
		a, ar := dash(ag)
		if ar == rBody {
			ar = rMuted
		}
		cells = append(cells, seg{text: "   "}, seg{text: fit(a, cols.agentW), role: ar})
	}
	cells = fitLine(cells, iw-3)
	if selected {
		for i := range cells {
			cells[i].sel = true
		}
	}
	return append(line{rule, marker}, append(cells, seg{text: " "})...)
}

// ---- key-hint bar -------------------------------------------------------

// hint is one key hint. drop orders what goes first when the bar is too
// narrow: the highest drop goes first; 0 never goes.
type hint struct {
	k, d string
	drop int
}

// modeRole is the key bar's role for modeWord: faint for the "—" of a
// running stage with no name, so it never reads as a stage's name.
func (m *model) modeRole() role {
	if m.modeWord() == "—" {
		if st := m.st.running(); st != nil && st.Name == "" {
			return rFaint
		}
	}
	return rEmph
}

// modeWords are the key bar's fixed mode words; with the engine's stage
// names, uppercased, they set its width (modeWidth).
var modeWords = []string{"HELP", "FILTER", "CANCELLING", "PAUSED", "DONE", "REPLAY", "RESULTS", "STARTING", "RUN"}

// modeWidth is the width the key bar gives modeWord: the widest word it
// can show for the engine, so the hints after it do not move sideways
// when it changes. A longer stage name from the events is cut to it.
var modeWidth = func() int {
	w := 0
	for _, s := range modeWords {
		w = max(w, width(s))
	}
	for _, s := range runfs.EngineStages {
		w = max(w, width(strings.ToUpper(s)))
	}
	return w
}()

func (m *model) modeWord() string {
	switch {
	case m.help:
		return "HELP"
	case m.filtering:
		return "FILTER"
	case m.cancelled && !m.done:
		return "CANCELLING"
	}
	if m.ctl != nil && !m.done {
		if _, paused := m.ctl.get(); paused {
			return "PAUSED"
		}
	}
	if st := m.st.running(); st != nil {
		// Only the engine's own stage names are uppercased; any other is
		// shown quoted and lowercased (runfs.StageName), so a stage named
		// "confirmed" cannot put CONFIRMED in the key bar.
		if runfs.IsEngineStage(st.Name) {
			return strings.ToUpper(st.Name)
		}
		return stageTitle(st)
	}
	switch {
	case m.done && m.live:
		return "DONE"
	case !m.live && m.opts.NoEvents:
		return "RESULTS"
	case !m.live:
		return "REPLAY"
	case m.st.first.IsZero():
		return "STARTING"
	}
	return "RUN"
}

func (m *model) hints() []hint {
	switch {
	case m.help:
		return []hint{{"?", "close", 0}, {"q", "quit", 0}}
	case m.filtering:
		return []hint{{"⏎", "apply", 0}, {"esc", "clear", 0}}
	case m.cancelled && !m.done:
		return []hint{{"", "waiting for the engine to stop", 1}, {"q", "leave view (teardown continues)", 0}}
	}
	hs := []hint{{"tab", "pane", 4}}
	lay := computeLayout(m.w, m.h)
	switch m.focus {
	case paneLeft:
		hs = append(hs, hint{"↑↓", "select", 5}, hint{"⏎", "expand", 6})
		if lay.Compact {
			hs = append(hs, hint{"a", m.toggleWord(), 3})
		}
	case paneDetail:
		hs = append(hs, hint{"↑↓", "scroll", 5})
	case paneCands:
		hs = append(hs, hint{"↑↓", "select", 5})
		// A group's own row opens and closes; a member's row opens its
		// evidence, and ← closes its group.
		it, gr, ok := m.selectedItem()
		switch {
		case ok && it.header() && m.groupOpen[gr.Groups[it.g].Key]:
			hs = append(hs, hint{"⏎ ←", "collapse", 6})
		case ok && it.header():
			hs = append(hs, hint{"⏎ →", "expand", 6})
		case ok && it.g >= 0:
			hs = append(hs, hint{"⏎", "evidence", 6}, hint{"←", "collapse", 6})
		default:
			hs = append(hs, hint{"⏎", "evidence", 6})
		}
	}
	if m.ctl != nil && !m.done {
		speed, paused := m.ctl.get()
		word := "pause"
		if paused {
			word = "resume"
		}
		hs = append(hs, hint{"space", word, 2}, hint{"< >", "speed " + fmtSpeed(speed), 2})
	}
	if !m.live && m.opts.NoEvents {
		// A run with no events.jsonl: what is shown is run.json's results,
		// not a replay. Dropped after the moves and the agents toggle,
		// before help and quit.
		hs = append(hs, hint{"", runfs.NoEventsShort, 2})
	}
	hs = append(hs, hint{"/", "filter", 7}, hint{"?", "help", 1})
	q := "quit"
	if m.live && !m.done {
		q = "cancel run"
	}
	return append(hs, hint{"q", q, 0})
}

// fmtSpeed formats a replay speed: 2×, 0.5×, 0.0625×.
func fmtSpeed(v float64) string { return strconv.FormatFloat(v, 'g', 4, 64) + "×" }

func (m *model) keybar(lay layout) line {
	left := line{{text: " "}, {text: fit(m.modeWord(), modeWidth), role: m.modeRole()}}
	var keys line
	hs := m.hints()
	if m.filtering {
		keys = append(keys, seg{text: "   "}, seg{text: "/", role: rEmph}, seg{text: m.filterIn}, seg{text: "▏", role: rAccent})
	}
	build := func(hs []hint) line {
		var l line
		for _, h := range hs {
			l = append(l, seg{text: "   "})
			if h.k != "" {
				l = append(l, seg{text: h.k, role: rEmph}, seg{text: " "})
			}
			l = append(l, seg{text: h.d, role: rMuted})
		}
		return l
	}
	var right line
	if id := m.runID(); id != "" {
		role := rMuted
		if id == runfs.BlankRunID {
			role = rFaint
		}
		right = line{{text: "run ", role: rFaint}, {text: id, role: role}, {text: " "}}
	}
	// The run id keeps three spaces from the last hint, as the hints keep
	// from each other, so "q quit" never reads on into "run …".
	avail := func(r line) int {
		gap := 1
		if len(r) > 0 {
			gap = 3
		}
		return lay.W - left.width() - keys.width() - r.width() - gap
	}
	ks := build(hs)
	// When the hints do not fit, the run id goes first (as on the board at
	// 80 columns), then hints by priority: filter, then expand, then the
	// moves, and so on; replay controls, help and quit stay longest.
	if ks.width() > avail(right) {
		right = nil
	}
	for ks.width() > avail(right) {
		worst := -1
		for i, h := range hs {
			if h.drop > 0 && (worst < 0 || h.drop >= hs[worst].drop) {
				worst = i
			}
		}
		if worst < 0 {
			break
		}
		hs = append(hs[:worst:worst], hs[worst+1:]...)
		ks = build(hs)
	}
	out := append(append(left, keys...), ks...)
	pad := lay.W - out.width() - right.width()
	if pad < 0 {
		return fitLine(out, lay.W)
	}
	return append(append(out, seg{text: strings.Repeat(" ", pad)}), right...)
}

// ---- help ---------------------------------------------------------------

func (m *model) helpPane(w, h int) []line {
	type row struct{ k, d string }
	keys := []row{
		{"j k  ↑ ↓", "move the selection (scroll in the detail pane)"},
		{"tab  shift+tab", "cycle panes"},
		{"enter", "expand an agent's tool calls, or open the selection"},
		{"a", "switch stages and agents (short terminals)"},
		{"/", "filter candidates; esc clears"},
		{"g G", "first, last"},
		{"?", "close this help"},
		{"q  ctrl+c", "quit; while a live run goes, cancel it, then leave the view"},
	}
	// The group keys are listed only when some candidates group, so a
	// run with no group shows the help it always did.
	if len(m.grouping().Groups) > 0 {
		keys = append(keys[:3:3], append([]row{{"→ ←", "open or close a candidate group; enter does too"}}, keys[3:]...)...)
	}
	if m.ctl != nil {
		keys = append(keys[:len(keys)-1:len(keys)-1], row{"space", "pause or resume the replay"},
			row{"< >", "halve or double the replay speed"}, keys[len(keys)-1])
	}
	verdicts := []string{verdictConfirmed, verdictUnconfirmed, verdictError, verdictNotEvaluated}
	meaning := map[string]string{
		verdictConfirmed:    "an oracle confirmed the exploit",
		verdictUnconfirmed:  "an applicable oracle ran; none confirmed",
		verdictError:        "confirmation could not be completed",
		verdictNotEvaluated: "no applicable oracle could run",
	}
	inner := []line{{{text: " "}, {text: "KEYS", role: rLabel}}}
	for _, r := range keys {
		inner = append(inner, line{{text: " "}, {text: fit(r.k, 16), role: rEmph}, {text: r.d, role: rBody}})
	}
	// The two blank rows are dropped when the pane is short (a replay's
	// two extra keys at 24 rows): the one before the last line first, then
	// the one between the sections, so every gloss and the last line stay.
	// Each section has its heading, so neither runs into the other.
	const glosses = 3                       // PROVEN BY, ROUTE, the CONFIRMED legend
	rest := 1 + len(verdicts) + glosses + 1 // heading, verdicts, glosses, last line
	if len(inner)+1+rest <= h-2 {
		inner = append(inner, nil)
	}
	inner = append(inner, line{{text: " "}, {text: "VERDICTS", role: rLabel}})
	for _, v := range verdicts {
		word, wr := verdictCell(v)
		inner = append(inner, line{{text: " "}, {text: fit(word, 16), role: wr}, {text: meaning[v], role: rBody}})
	}
	inner = append(inner, line{{text: " "}, {text: fit(provenLabel, 16), role: rLabel}, {text: provenMeaning, role: rBody}},
		line{{text: " "}, {text: fit("ROUTE", 16), role: rLabel}, {text: faintRouteMeaning, role: rBody}},
		line{{text: " "}, {text: confirmedLegend, role: rFaint}})
	if len(inner)+2 <= h-2 {
		inner = append(inner, nil)
	}
	inner = append(inner, line{{text: " "}, {text: "Read-only: the only thing this screen can send the engine is cancel.", role: rFaint}})
	return box(w, h, "HELP", true, inner)
}
