package tui

import (
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// frameInterval is the batching period: queued events are folded into the
// state, and the frame redrawn, at most this often (about 10 fps).
const frameInterval = 100 * time.Millisecond

// liveQueueCap bounds the events waiting for the next frame in live mode.
// Past it, budget ticks coalesce and other events are dropped and counted.
const liveQueueCap = 1 << 16

// inbox is the only state shared between the event producers (the Bus
// subscriber, the replay goroutine, the done and context watchers) and the
// Bubble Tea loop. Producers only append under a mutex and return; the loop
// drains it once per frame. Nothing here ever blocks a producer.
type inbox struct {
	mu      sync.Mutex
	evs     []events.Event
	max     int
	dropped int
	done    bool
	ctxDone bool

	doneTaken bool // a drain has handed done to the loop
}

func newInbox(max int) *inbox { return &inbox{max: max} }

func (q *inbox) push(e events.Event) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.evs) >= q.max {
		if n := len(q.evs); e.Kind == events.EventBudgetTick && q.evs[n-1].Kind == events.EventBudgetTick {
			q.evs[n-1] = e // coalesce: only the latest counters matter
			return
		}
		q.dropped++
		return
	}
	q.evs = append(q.evs, e)
}

func (q *inbox) markDone() {
	q.mu.Lock()
	q.done = true
	q.mu.Unlock()
}

func (q *inbox) markCtxDone() {
	q.mu.Lock()
	q.ctxDone = true
	q.mu.Unlock()
}

// pendingDrops is the drop count not yet drained into the model.
func (q *inbox) pendingDrops() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}

type drained struct {
	evs     []events.Event
	dropped int
	done    bool
	ctxDone bool
}

func (q *inbox) drain() drained {
	q.mu.Lock()
	defer q.mu.Unlock()
	d := drained{evs: q.evs, dropped: q.dropped, done: q.done, ctxDone: q.ctxDone}
	q.evs, q.dropped = nil, 0
	q.doneTaken = q.done
	return d
}

// doneDrained reports whether the loop has drained the end of the run: the
// model has then folded every event and, in a replay, merged the run
// directory. Tests wait on it.
func (q *inbox) doneDrained() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.doneTaken
}

type pane int

const (
	paneLeft pane = iota
	paneDetail
	paneCands
)

type tickMsg struct{}

// interruptMsg is SIGINT or SIGTERM, mapped by signalFilter so it behaves
// like ctrl+c rather than ending the program at once.
type interruptMsg struct{}

// artifactsMsg carries a run directory read off the update loop.
type artifactsMsg struct{ a artifacts }

func tick() tea.Cmd { return tea.Tick(frameInterval, func(time.Time) tea.Msg { return tickMsg{} }) }

type model struct {
	st    *runState
	arts  artifacts
	opts  Options
	title string
	live  bool
	in    *inbox

	cancel func()
	ctl    *replayCtl // replay pause and speed; nil live
	// busDropped reports the Bus subscription's own drops (live only).
	busDropped func() uint64
	done       bool   // the run ended (live) or the replay finished
	cancelled  bool   // the run was cancelled (by a quit press or ctx) before it ended
	pressed    bool   // a quit press (q, ctrl+c, SIGINT, SIGTERM) already cancelled
	shownSeq   uint64 // highest event Seq folded into the view (Options.Shown)
	quitting   bool
	dropped    int

	w, h      int
	mode      colorMode
	dark      bool
	modeFixed bool
	paint     *painter

	focus      pane
	detailSrc  pane
	leftSel    string
	leftActive bool
	leftOff    int
	candSel    string
	candOff    int
	// candGroup is the key of the group whose own row is selected
	// (runfs.Group.Key), "" when the selection is a candidate (candSel);
	// groupOpen holds the keys of the open groups (group.go).
	candGroup  string
	groupOpen  map[string]bool
	detailOff  int
	showAgents bool
	help       bool
	filtering  bool
	filterIn   string
	filter     string

	now func() time.Time
}

func newModel(opts Options, live bool, in *inbox) *model {
	m := &model{
		st: newRunState(), opts: opts, live: live, in: in,
		title: sanitize.LineLimit(opts.Title, maxCell),
		mode:  modeANSI, dark: true, now: time.Now,
		focus: paneLeft, detailSrc: paneCands,
		arts: artifacts{final: map[string]finalVerdict{}, evidence: map[string]*exchange{}, calls: map[*toolCall]*callMatch{}},
	}
	m.paint = newPainter(m.mode, m.dark)
	return m
}

// setMode fixes the colour mode (tests and the visual harness); a fixed
// mode ignores the terminal's reported profile.
func (m *model) setMode(mode colorMode, dark bool) {
	m.mode, m.dark, m.modeFixed = mode, dark, true
	m.paint = newPainter(mode, dark)
}

func (m *model) Init() tea.Cmd {
	return tea.Batch(tick(), tea.RequestBackgroundColor)
}

// absorb folds a drained batch into the state.
func (m *model) absorb(d drained) tea.Cmd {
	seq := m.shownSeq
	for _, e := range d.evs {
		m.st.apply(e)
		seq = max(seq, e.Seq)
	}
	if seq > m.shownSeq {
		m.shownSeq = seq
		if m.opts.Shown != nil {
			m.opts.Shown(seq)
		}
	}
	if d.dropped > 0 {
		m.dropped += d.dropped
	}
	var cmd tea.Cmd
	if d.done && !m.done {
		m.done = true
		if !m.live {
			m.st.merge(&m.arts)
		} else if m.opts.RunDir != "" && !m.cancelled {
			dir := m.opts.RunDir
			cmd = func() tea.Msg { return artifactsMsg{loadArtifacts(dir, nil)} }
		}
		if m.live && m.cancelled {
			m.quitting = true
			return tea.Quit
		}
	}
	if d.ctxDone {
		if m.done {
			m.quitting = true
			return tea.Quit
		}
		if m.live && !m.cancelled {
			m.cancelled = true
			m.cancel()
		}
		if !m.live {
			m.quitting = true
			return tea.Quit
		}
	}
	return cmd
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tickMsg:
		var cmd tea.Cmd
		if m.in != nil {
			cmd = m.absorb(m.in.drain())
		}
		if m.quitting {
			return m, cmd
		}
		return m, tea.Batch(cmd, tick())
	case artifactsMsg:
		m.setArts(msg.a)
		m.st.merge(&m.arts)
		return m, nil
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case tea.ColorProfileMsg:
		if !m.modeFixed {
			m.mode = modeFor(msg.Profile)
			m.paint = newPainter(m.mode, m.dark)
		}
		return m, nil
	case tea.BackgroundColorMsg:
		if !m.modeFixed {
			m.dark = msg.IsDark()
			m.paint = newPainter(m.mode, m.dark)
		}
		return m, nil
	case interruptMsg:
		return m, m.quitKey(false)
	case tea.KeyPressMsg:
		return m, m.key(msg)
	}
	return m, nil
}

// quitKey handles q and ctrl+c (key true) and SIGINT or SIGTERM (key
// false). Before a live run ends it asks the engine to stop through
// cancel(), the only input-to-engine path, and keeps showing the run until
// done; a second press leaves at once.
//
// A signal both cancels ctx (through the caller's handler) and reaches the
// TUI as a quit press, in either order; only presses count toward the
// second one, so one signal never reads as two. A key is never the echo of
// a signal, so once the run is cancelled, however that happened, a key
// leaves at once, as the key bar says. (Bubble Tea's signal channel holds
// one signal, so a signal's press can be lost after its cancel got through.)
func (m *model) quitKey(key bool) tea.Cmd {
	if m.live && !m.done && !m.pressed && (!key || !m.cancelled) {
		m.pressed = true
		if !m.cancelled {
			m.cancelled = true
			m.cancel()
		}
		return nil
	}
	m.quitting = true
	return tea.Quit
}

func (m *model) key(k tea.KeyPressMsg) tea.Cmd {
	s := k.String()
	if s == "ctrl+c" {
		return m.quitKey(true)
	}
	if m.filtering {
		switch s {
		case "enter":
			m.filter, m.filtering = m.filterIn, false
		case "esc":
			m.filter, m.filterIn, m.filtering = "", "", false
		case "backspace":
			if r := []rune(m.filterIn); len(r) > 0 {
				m.filterIn = string(r[:len(r)-1])
			}
			m.filter = m.filterIn
		default:
			if k.Text != "" && len(m.filterIn) < 64 {
				m.filterIn += sanitize.Line(k.Text)
				m.filter = m.filterIn
			}
		}
		m.candOff = 0
		return nil
	}
	if m.help {
		switch s {
		case "q":
			return m.quitKey(true)
		case "?", "esc", "enter":
			m.help = false
		}
		return nil
	}
	switch s {
	case "q":
		return m.quitKey(true)
	case "?":
		m.help = true
	case "space", " ":
		if m.ctl != nil && !m.done {
			m.ctl.togglePause()
		}
	case "<", ">":
		if m.ctl != nil && !m.done {
			f := 2.0
			if s == "<" {
				f = 0.5
			}
			m.ctl.scale(f)
		}
	case "tab":
		m.focus = (m.focus + 1) % 3
		m.noteFocus()
	case "shift+tab":
		m.focus = (m.focus + 2) % 3
		m.noteFocus()
	case "/":
		m.filtering, m.filterIn = true, m.filter
		m.focus, m.detailSrc = paneCands, paneCands
	case "esc":
		m.filter, m.filterIn = "", ""
	case "a":
		if computeLayout(m.w, m.h).Compact {
			m.showAgents = !m.showAgents
			m.focus, m.leftActive, m.leftSel = paneLeft, true, ""
			m.detailSrc = paneLeft
		}
	case "j", "down":
		m.move(1)
	case "k", "up":
		m.move(-1)
	case "pgdown", "ctrl+d":
		m.move(5)
	case "pgup", "ctrl+u":
		m.move(-5)
	case "g", "home":
		m.move(-1 << 20)
	case "G", "end":
		m.move(1 << 20)
	case "enter":
		m.enter()
	case "right", "l":
		if m.focus == paneCands {
			if it, _, ok := m.selectedItem(); ok && it.header() {
				m.openGroup(true)
			}
		}
	case "left", "h":
		if m.focus == paneCands {
			m.openGroup(false)
		}
	}
	return nil
}

func (m *model) noteFocus() {
	switch m.focus {
	case paneLeft:
		if m.leftActive {
			m.detailSrc = paneLeft
		}
	case paneCands:
		m.detailSrc = paneCands
	}
}

func (m *model) move(d int) {
	switch m.focus {
	case paneLeft:
		rows := m.leftRows()
		idx := m.leftIndex(rows)
		if !m.leftActive {
			m.leftActive = true
			if d > 0 {
				d-- // the first press lands on the current row
			}
		}
		idx = stepSelectable(rows, idx, d)
		if idx >= 0 {
			m.leftSel = rows[idx].key()
		}
		m.detailSrc, m.detailOff = paneLeft, 0
	case paneCands:
		items, gr := m.candItems()
		if len(items) == 0 {
			return
		}
		i := clampInt(m.itemIndex(items, gr)+d, 0, len(items)-1)
		m.selectItem(items[i], gr)
		m.detailSrc, m.detailOff = paneCands, 0
	case paneDetail:
		m.detailOff = max(0, m.detailOff+d)
	}
}

func (m *model) enter() {
	switch m.focus {
	case paneLeft:
		rows := m.leftRows()
		idx := m.leftIndex(rows)
		m.leftActive = true
		if idx >= 0 && rows[idx].kind == lkAgent {
			a := rows[idx].agent
			a.Expanded = !a.Expanded
			m.leftSel = rows[idx].key()
		} else {
			m.focus = paneDetail
		}
		m.detailSrc = paneLeft
	case paneCands:
		// A group's own row opens or closes the group; any other row
		// opens its evidence.
		if it, gr, ok := m.selectedItem(); ok && it.header() {
			m.openGroup(!m.groupOpen[gr.Groups[it.g].Key])
			m.detailSrc, m.detailOff = paneCands, 0
			return
		}
		m.detailSrc, m.focus, m.detailOff = paneCands, paneDetail, 0
	}
}

// visibleCands is the candidates table after the filter.
func (m *model) visibleCands() []*candidate {
	if m.filter == "" {
		return m.st.cands
	}
	f := strings.ToLower(m.filter)
	var out []*candidate
	for _, c := range m.st.cands {
		w, _ := verdictCell(c.verdictOf())
		hay := strings.ToLower(strings.Join([]string{
			strconv.Itoa(c.Num), w, c.Class, routeWords(c, &m.arts), displayRoute(c.routeShown(&m.arts)), c.Title, c.Agent, c.oracleName(&m.arts),
		}, "\x00"))
		if strings.Contains(hay, f) {
			out = append(out, c)
		}
	}
	return out
}

// selectedCand is the candidate of the selected row, nil when the table
// is empty or the selection is a group's own row.
func (m *model) selectedCand() *candidate {
	it, _, ok := m.selectedItem()
	if !ok {
		return nil
	}
	return it.c
}

// runID is the run's ID from whatever source has it.
func (m *model) runID() string {
	switch {
	case m.st.runID != "":
		return m.st.runID
	case m.arts.runID != "":
		return m.arts.runID
	case m.opts.RunDir != "":
		return cell(filepath.Base(m.opts.RunDir))
	}
	return ""
}

// clock is "now" for durations: wall time while a live run is going, else
// run time: the last event's time, or, while a replay waits for its next
// event, how far it has got towards it.
func (m *model) clock() time.Time {
	if m.live && !m.done {
		return m.now()
	}
	// A replay's clock runs on between events, at the replay's speed, as
	// a live run's does, up to the next event's time and never past it
	// (replayCtl.position); it stands still while paused.
	if m.ctl != nil && !m.done {
		if p, ok := m.ctl.position(); ok && p.After(m.st.last) {
			return p
		}
	}
	return m.st.last
}

// setArts installs what the run directory adds. A decoded run.json then
// decides every verdict shown, from the next frame on (runState.useFinal).
func (m *model) setArts(a artifacts) {
	m.arts = a
	m.arts.ownNotes()
	m.st.useFinal(&m.arts)
	if m.opts.NoEvents && !m.live && m.arts.finalOK {
		m.st.useManifest(m.arts.manifest, m.arts.usage)
	}
}
