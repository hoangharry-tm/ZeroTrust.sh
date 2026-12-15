// Package plain renders a run's events as plain, line-oriented text: one line
// per stage start and end, submitted candidate, oracle verdict, gap and
// warning, plus a rate-limited budget line. It is the renderer for a pipe, a
// CI log or a terminal without the TUI. It draws no spinners, dots or pills:
// every line is final once written, and a verdict is an upper-case word in a
// fixed-width column, so the meaning never depends on colour.
//
// A replay of a finished run hands it the run's decoded run.json
// (UseRunJSON), which then decides every verdict printed, as in the TUI and
// report.html; a live run, which has no run.json yet, prints the events'.
//
// Every field of an event is passed through internal/ui/sanitize before it is
// written; colour, when enabled, uses the 16-colour mapping of
// internal/ui/theme.
package plain

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/theme"
)

// Field caps, in bytes of sanitised output. A plain log line stays readable
// and a near-2 KiB detail cannot flood it; run.json, report.md and
// events.jsonl keep the full text.
const (
	maxTitle  = 120
	maxRoute  = 160
	maxDetail = 240
	maxShort  = 40 // candidate ID, a raw unknown verdict
)

// Fixed column widths. A value that does not fit is cut, so a crafted
// events.jsonl cannot shift the columns.
const (
	classWidth  = 10 // "injection"
	oracleWidth = 7  // "browser"
)

// BudgetInterval is how far into a stage (by event time) a budget tick must
// be before the stage's one budget line is printed. A stage shorter than
// this prints no budget line of its own; the final line on Close covers it.
const BudgetInterval = time.Minute

// stageWidth fits the longest stage name, "teardown".
const stageWidth = 8

// Renderer writes one line per notable event. It is safe for concurrent use;
// Handle is meant to be subscribed to an events.Bus.
type Renderer struct {
	mu     sync.Mutex
	w      io.Writer
	color  bool
	closed bool

	incomplete bool // the caller knows the stream was cut short

	start time.Time // first non-zero event time: the origin of elapsed times

	stage      string    // stage of the latest stage_started
	stageStart time.Time // its event time
	budgetDone bool      // this stage already printed its budget line

	usage   *events.Usage     // latest budget tick
	titles  map[string]string // candidate ID -> sanitised title
	unknown int               // events of a kind the contract does not define

	// final is a valid run.json (UseRunJSON), nil for a live run or a
	// replay without one; orphans is every candidate_submitted ID it does
	// not list, in full, for the shared orphan note; printed is every ID it
	// lists that already has a verdict line.
	final   *RunJSON
	orphans map[string]bool
	printed map[string]bool
	// kinds is the pocs kind of each finding (UsePoCKinds): the
	// confirming oracle every view prefers (runfs.ConfirmingOracle).
	kinds map[string]string
	// order is every ID with a verdict line, in the order they were
	// written, and oracles the oracle each one named: what Close groups
	// candidates on (groups).
	order   []string
	oracles map[string]string
}

// New returns a Renderer writing to w. color enables ANSI SGR colour; pass
// false under NO_COLOR, for a non-terminal, or for TERM=dumb.
func New(w io.Writer, color bool) *Renderer {
	return &Renderer{w: w, color: color, titles: map[string]string{}, orphans: map[string]bool{}, printed: map[string]bool{},
		oracles: map[string]string{}}
}

// UseRunJSON makes a decoded run.json decide every verdict this Renderer
// prints, as it does in the TUI and report.html: a verdict line for a
// candidate run.json lists carries run.json's verdict, so no line says
// CONFIRMED for an ID run.json does not confirm; a candidate it does not
// list gets no verdict line, and Close names it on the shared orphan note
// with the other shared notes and run.json's confirmed count. Close also
// prints a verdict line for each candidate run.json lists that no verdict
// event named, so every finding it counts has one. Call it
// before the first event. Without it (a live run, which has no run.json
// yet) the events' verdicts are printed.
func (r *Renderer) UseRunJSON(j *RunJSON) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.final = j
}

// UsePoCKinds gives the Renderer the run directory's pocs kinds
// (LoadPoCKinds), with or without run.json. Call it before the first event.
func (r *Renderer) UsePoCKinds(kinds map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = kinds
}

// oracle is the confirming oracle for id (runfs.ConfirmingOracle): confirmed
// is the verdict shown, ev its verdict event or nil.
func (r *Renderer) oracle(id string, confirmed bool, ev *runfs.VerdictEvent) string {
	o, _ := runfs.ConfirmingOracle(confirmed, r.kinds[id], ev)
	return o
}

// Handle renders e. Kinds it does not show (agent and tool calls, unknown
// kinds from a newer engine) are skipped; budget ticks only update the
// figures for the rate-limited budget line. After Close, Handle does nothing.
func (r *Renderer) Handle(e events.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if r.start.IsZero() && !e.Time.IsZero() {
		r.start = e.Time
	}
	switch e.Kind {
	case events.EventStageStarted:
		r.stage, r.stageStart, r.budgetDone = e.Stage, e.Time, false
		r.stageLine(e.Time, e.Stage, r.paint(theme.ANSI.Fg, pad("started", theme.VerdictWidth)), "")
	case events.EventStageEnded:
		r.stageEnded(e)
	case events.EventCandidateSubmitted:
		r.candidate(e)
	case events.EventOracleVerdict:
		r.verdict(e)
	case events.EventGap:
		r.line(e.Time, e.Stage, r.paint(theme.ANSI.Accent, pad("gap", theme.VerdictWidth)), sanitize.LineLimit(e.Detail, maxDetail))
	case events.EventWarning:
		r.line(e.Time, e.Stage, r.paint(theme.ANSI.Accent, pad("warning", theme.VerdictWidth)), sanitize.LineLimit(e.Detail, maxDetail))
	case events.EventBudgetTick:
		r.budgetTick(e)
	default:
		if !events.KnownKind(e.Kind) {
			r.unknown++ // counted on a note at Close, as the TUI and report.html count them
		}
	}
}

// note writes a shared note at Close, on one line.
func (r *Renderer) note(text string) {
	r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("note", theme.VerdictWidth)), sanitize.LineLimit(text, runfs.MaxNoteBytes))
}

// hardening writes a capability grant at Close; text is already one line.
func (r *Renderer) hardening(text string) {
	r.line(time.Time{}, "", r.paint(theme.ANSI.Accent, pad("hardening", theme.VerdictWidth)), sanitize.LineLimit(text, runfs.MaxGrantBytes))
}

// Notice writes one line from the caller itself, not from the run: word in
// the verdict column (muted, cut to the column) and text after it, with no
// time or stage. Both are sanitised. After Close, Notice does nothing.
func (r *Renderer) Notice(word, text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, fit(word, theme.VerdictWidth)), sanitize.LineLimit(text, maxDetail))
}

// Recorded writes, for a run directory with no events.jsonl, what run.json
// records of the run's course, as report.html shows it: the run's duration,
// then one line per manifest stage with its status, duration and detail,
// timed from the manifest's start; and it takes run.json's usage and budget
// for the closing budget line. No event is made up and nothing is
// replayed. A value run.json lacks is left out, or shown as "—" where a
// column needs a word. It needs UseRunJSON first; after Close it does
// nothing.
func (r *Renderer) Recorded() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.final == nil {
		return
	}
	f := &r.final.j.File
	if mf := f.Manifest; mf != nil {
		d := "—"
		if span, ok := runfs.Span(mf.Started, mf.Ended); ok {
			d = fmtDuration(span)
		}
		r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("duration", theme.VerdictWidth)), d)
		r.start = mf.Started
		for _, s := range mf.Stages {
			r.recordedStage(string(s.Stage), string(s.Status), s.Detail, s.Started, s.Ended)
		}
	}
	u := events.Usage{
		PromptTokens: f.Usage.PromptTokens, OutputTokens: f.Usage.OutputTokens,
		LLMCalls: int64(f.Usage.LLMCalls), USD: f.Usage.USD, BudgetUSD: f.Settings.BudgetUSD,
	}
	r.usage = &u
}

// recordedStage is one manifest stage's line: at its end, if run.json
// records one not before the run's start; its status as report.html shows
// it ("pending" for a stage that never ran, "—" for none); its duration when
// both times are recorded, in order; then its detail.
func (r *Renderer) recordedStage(stage, status, detail string, started, ended time.Time) {
	col := r.paint(theme.ANSI.Faint, pad("—", theme.VerdictWidth))
	switch {
	case status == "complete":
		col = r.paint(theme.ANSI.Fg, fit(status, theme.VerdictWidth))
	case status != "":
		col = r.paint(theme.ANSI.Accent, fit(runfs.StatusName(status), theme.VerdictWidth))
	}
	var rest []string
	if span, ok := runfs.Span(started, ended); ok {
		rest = append(rest, r.paint(theme.ANSI.Faint, pad(fmtDuration(span), 7)))
	}
	if d := sanitize.LineLimit(detail, maxDetail); d != "" {
		rest = append(rest, d)
	}
	t := ended
	if r.start.IsZero() || t.Before(r.start) {
		t = time.Time{}
	}
	r.stageLine(t, stage, col, strings.Join(rest, "  "))
}

// Incomplete tells the Renderer that the events it was given are not the
// whole run (a truncated events.jsonl, a replay stopped early, events lost
// in delivery), so Close labels its budget line "last", not "final".
func (r *Renderer) Incomplete() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.incomplete = true
}

// Close writes the closing budget line, when the run reported any usage, and
// stops the Renderer. The line says "final" only if Incomplete was not
// called. It is idempotent.
func (r *Renderer) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	if j := r.final; j != nil {
		// What run.json lists that has no verdict line yet (no verdict
		// event named it), in its own order: confirmed, then unconfirmed,
		// as report.html lists them.
		for _, c := range j.j.File.Confirmed {
			if !r.printed[c.ID] {
				o := r.oracle(c.ID, true, nil)
				r.verdictLine(time.Time{}, "", c.ID, "confirmed", false, c.Class, o, sanitize.LineLimit(c.Title, maxTitle), "")
				r.printed[c.ID], r.oracles[c.ID] = true, o
				r.order = append(r.order, c.ID)
			}
		}
		for _, c := range j.j.File.Unconfirmed {
			if !r.printed[c.ID] {
				r.verdictLine(time.Time{}, "", c.ID, c.Verdict, true, c.Class, "", sanitize.LineLimit(c.Title, maxTitle), "")
				r.printed[c.ID] = true
				r.order = append(r.order, c.ID)
			}
		}
		// The shared notes, in every view's order: repeat, contradiction,
		// orphan, display fields.
		notes := append([]string(nil), j.j.Notes...)
		var orphans []string
		for id := range r.orphans {
			orphans = append(orphans, id)
		}
		if len(orphans) > 0 {
			notes = append(notes, runfs.OrphanNote(orphans))
		}
		if n := j.j.DisplayNote(); n != "" {
			notes = append(notes, n)
		}
		for _, n := range notes {
			r.note(n)
		}
	}
	// Then the unknown-kinds note, then the capability grants: the order
	// of every view (the TUI's notes; report.html's notes, above its
	// Hardening table).
	if r.unknown > 0 {
		r.note(runfs.UnknownKindsNote(r.unknown))
	}
	if j := r.final; j != nil {
		// Every capability grant that relaxed a service's default
		// hardening, up to runfs.MaxGrants, then one "+N more" line, as
		// the TUI and report.html show them.
		grants, more := runfs.CapGrants(j.j.File.CapabilityOptIns)
		for _, g := range grants {
			r.hardening(g.Text)
		}
		if more > 0 {
			r.hardening(runfs.MoreGrantsNote(more))
		}
	}
	if j := r.final; j != nil {
		r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("run.json", theme.VerdictWidth)),
			fmt.Sprintf("%d confirmed of %d candidates", j.j.ConfirmedCount(), j.j.CandidateCount()))
		r.groups(j)
	}
	if r.usage != nil {
		label := "final  "
		if r.incomplete {
			label = "last   "
		}
		r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("budget", theme.VerdictWidth)), label+usageText(*r.usage))
	}
}

func (r *Renderer) stageEnded(e events.Event) {
	status := fit(statusText(e.Status), theme.VerdictWidth)
	style := theme.ANSI.Fg
	if e.Status != "complete" {
		// partial, failed, or a status this renderer does not know: never
		// the alarm red, which belongs to CONFIRMED alone.
		style = theme.ANSI.Accent
	}
	var rest []string
	if span, ok := runfs.Span(r.stageStart, e.Time); ok && e.Stage == r.stage {
		rest = append(rest, r.paint(theme.ANSI.Faint, pad(fmtDuration(span), 7)))
	}
	if d := sanitize.LineLimit(e.Detail, maxDetail); d != "" {
		rest = append(rest, d)
	}
	r.stageLine(e.Time, e.Stage, r.paint(style, status), strings.Join(rest, "  "))
	if e.Stage == r.stage {
		r.stage, r.stageStart = "", time.Time{}
	}
}

func (r *Renderer) candidate(e events.Event) {
	title := sanitize.LineLimit(e.Title, maxTitle)
	if e.CandidateID != "" {
		r.titles[e.CandidateID] = title
		if _, ok := r.final.lookup(e.CandidateID); r.final != nil && !ok {
			r.orphans[e.CandidateID] = true // in full: the note's cap cuts it
		}
	}
	parts := []string{fit(e.Class, classWidth)}
	if title != "" {
		parts = append(parts, title)
	}
	// The event's route by the rule every view shares (runfs.CandidateRoute
	// on the raw fields): a route or method of whitespace, controls,
	// escapes or format characters alone is none.
	if m, t, from := runfs.CandidateRoute(e.Method, e.Route, "", false, "", ""); from == runfs.RouteFromEvent {
		route := sanitize.LineLimit(t, maxRoute)
		if m != "" {
			route = m + " " + route // within runfs.MaxMethodBytes
		}
		parts = append(parts, r.paint(theme.ANSI.Muted, route))
	}
	r.line(e.Time, e.Stage, r.paint(theme.ANSI.Fg, pad("submitted", theme.VerdictWidth)), strings.Join(parts, "  "))
}

func (r *Renderer) verdict(e events.Event) {
	// With run.json, its entry decides the word; the event's detail stays,
	// as the TUI keeps it beside run.json's verdict, and its oracle shows
	// only on a CONFIRMED line (verdictLine).
	v, unconfirmed := e.Verdict, false
	ev := &runfs.VerdictEvent{Verdict: e.Verdict, Oracle: e.Oracle}
	oracle := r.oracle(e.CandidateID, e.Verdict == "confirmed", ev)
	if r.final != nil {
		l, ok := r.final.lookup(e.CandidateID)
		if !ok {
			return // not a finding: Close names it on the orphan note
		}
		v, unconfirmed = l.Verdict, !l.Confirmed
		if l.Confirmed {
			v = "confirmed"
		}
		oracle = r.oracle(e.CandidateID, l.Confirmed, ev)
		if !r.printed[e.CandidateID] {
			r.order = append(r.order, e.CandidateID)
		}
		r.printed[e.CandidateID] = true
		r.oracles[e.CandidateID] = oracle
	}
	r.verdictLine(e.Time, e.Stage, e.CandidateID, v, unconfirmed, e.Class, oracle, r.titles[e.CandidateID], e.Detail)
}

// verdictLine writes one verdict line for the raw verdict v. unconfirmed
// marks an entry of run.json's unconfirmed list: one whose verdict reads
// "confirmed" is shown as UNKNOWN, never CONFIRMED. title is already
// sanitised; every other field is raw.
func (r *Renderer) verdictLine(t time.Time, stage, id, v string, unconfirmed bool, class, oracle, title, detail string) {
	word, style, known := verdictWord(v)
	if unconfirmed && v == "confirmed" {
		word, style, known = "UNKNOWN", theme.ANSI.Faint, false
	}
	var parts []string
	if !known {
		// The raw value, quoted as every view quotes it, after the
		// column: never in it.
		parts = append(parts, r.paint(theme.ANSI.Faint, "verdict="+sanitize.Quoted(v)))
	}
	// The oracle column names the confirming oracle only, as every view's
	// "proven by" does: the caller decides it (runfs.ConfirmingOracle),
	// blank on any line not CONFIRMED.
	parts = append(parts, fit(class, classWidth), fit(oracle, oracleWidth))
	if title != "" {
		parts = append(parts, title)
	} else if s := sanitize.LineLimit(id, maxShort); s != "" {
		parts = append(parts, s)
	}
	if d := sanitize.LineLimit(detail, maxDetail); d != "" {
		parts = append(parts, r.paint(theme.ANSI.Muted, d))
	}
	r.line(t, stage, r.paint(style, pad(word, theme.VerdictWidth)), strings.Join(parts, "  "))
}

// budgetTick records the latest usage and prints the stage's one budget
// line once the stage has run for BudgetInterval.
func (r *Renderer) budgetTick(e events.Event) {
	if e.Usage == nil {
		return
	}
	u := *e.Usage
	r.usage = &u
	if r.budgetDone || r.stage == "" || r.stageStart.IsZero() || e.Time.IsZero() {
		return
	}
	if e.Time.Sub(r.stageStart) < BudgetInterval {
		return
	}
	r.budgetDone = true
	r.line(e.Time, e.Stage, r.paint(theme.ANSI.Muted, pad("budget", theme.VerdictWidth)), usageText(u))
}

// statusText is a stage_ended status as shown: one of the engine's three
// words as is, anything else quoted with its escapes visible and
// lowercased (sanitize.QuotedName), so "complete\x1b[0m" or "complete " can
// never read as complete, nor "CONFIRMED" as a verdict.
func statusText(s string) string {
	switch s {
	case "complete", "partial", "failed":
		return s
	}
	return sanitize.QuotedName(s)
}

// verdictWord maps a run.json verdict to its word and style. Only the four
// exact lowercase values are known; anything else ("Confirmed", "confirmed ",
// a value with escape codes) is UNKNOWN, drawn faint, so a crafted verdict
// can never print as CONFIRMED.
func verdictWord(v string) (word string, style theme.ANSIStyle, known bool) {
	if s, ok := theme.Verdicts[v]; ok {
		return s.Word, s.ANSI, true
	}
	return "UNKNOWN", theme.ANSI.Faint, false
}

// count formats a call or token count, or "invalid" if negative.
func count(n int64) string {
	if n < 0 {
		return "invalid"
	}
	return strconv.FormatInt(n, 10)
}

// usageText is a budget line's figures. The dollar amount is tokens times
// the configured prices, an estimate and not what the provider charged, and
// the line says so.
func usageText(u events.Usage) string {
	cost := sanitize.USDText(u.USD)
	if u.BudgetUSD != 0 { // 0 means no cap was reported
		cost += " of " + sanitize.USDText(u.BudgetUSD)
	}
	return fmt.Sprintf("%s (estimated from configured prices)  LLM calls %s  tokens %s in, %s out", cost, count(u.LLMCalls), count(u.PromptTokens), count(u.OutputTokens))
}

// line writes one line: elapsed time, stage, the fixed-width word column
// (already padded and painted) and the rest. An event with no stage (a
// stageless warning, say) leaves the stage column blank.
func (r *Renderer) line(t time.Time, stage, word, rest string) {
	stageCol := r.paint(theme.ANSI.Muted, strings.Repeat(" ", stageWidth))
	if stage != "" {
		// A stage the engine does not have is quoted and lowercased
		// (runfs.StageName), as in the TUI and report.html.
		stageCol = r.paint(theme.ANSI.Muted, fit(runfs.StageName(stage), stageWidth))
	}
	r.write(t, stageCol, word, rest)
}

// stageLine is line for a stage_started or stage_ended event: a stage
// event that names no stage shows a faint "—" in the stage column, as the
// TUI and report.html show it.
func (r *Renderer) stageLine(t time.Time, stage, word, rest string) {
	if stage != "" {
		r.line(t, stage, word, rest)
		return
	}
	r.write(t, r.paint(theme.ANSI.Faint, pad("—", stageWidth)), word, rest)
}

// write writes one line from its stage column, already fitted and painted.
func (r *Renderer) write(t time.Time, stageCol, word, rest string) {
	var b strings.Builder
	el := "       "
	if span, ok := runfs.Span(r.start, t); ok {
		el = fmt.Sprintf("%7s", fmtElapsed(span))
	} else if !t.IsZero() && !r.start.IsZero() && !t.After(r.start) {
		el = fmt.Sprintf("%7s", fmtElapsed(0)) // before the first event's time: 0:00, as before
	}
	b.WriteString(r.paint(theme.ANSI.Faint, el))
	b.WriteString("  ")
	b.WriteString(stageCol)
	b.WriteString("  ")
	b.WriteString(word)
	if rest != "" {
		b.WriteString("  ")
		b.WriteString(rest)
	}
	// A plain log has nowhere to report a write error; the run goes on.
	_, _ = io.WriteString(r.w, strings.TrimRight(b.String(), " ")+"\n")
}

// paint wraps s in the SGR codes of style when colour is on. Padding is
// applied before painting, so column widths do not count escape bytes.
func (r *Renderer) paint(style theme.ANSIStyle, s string) string {
	if !r.color || s == "" {
		return s
	}
	codes := sgr(style)
	if codes == "" {
		return s
	}
	return "\x1b[" + codes + "m" + s + "\x1b[0m"
}

// sgr returns the SGR parameters of style, or "" for the plain default.
func sgr(style theme.ANSIStyle) string {
	var p []string
	if style.Bold {
		p = append(p, "1")
	}
	if style.Faint {
		p = append(p, "2")
	}
	if style.Reverse {
		p = append(p, "7")
	}
	switch {
	case style.Index >= 0 && style.Index <= 7:
		p = append(p, fmt.Sprint(30+style.Index))
	case style.Index >= 8 && style.Index <= 15:
		p = append(p, fmt.Sprint(90+style.Index-8))
	}
	return strings.Join(p, ";")
}

// fit makes an engine enum (stage, status, class, oracle) exactly width
// columns wide: sanitised, any rune outside printable ASCII shown as '?'
// (the engine only writes ASCII here, and a wide rune would shift the
// columns), cut with "~" when too long, "-" when empty, then padded. The
// one documented exception does not go through fit: stageLine's "—"
// (U+2014) for a stage line that names no stage, kept for parity with the
// TUI and report.html. It is East Asian ambiguous width, so a terminal
// that draws such runes wide shifts that one line by a column.
func fit(s string, width int) string {
	clean := []rune(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, sanitize.LineLimit(s, 256)))
	if len(clean) == 0 {
		clean = []rune("-")
	}
	if len(clean) > width {
		clean = append(clean[:width-1], '~')
	}
	return pad(string(clean), width)
}

// pad right-pads s with spaces to width runes.
func pad(s string, width int) string {
	if n := utf8.RuneCountInString(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

// fmtElapsed formats d as m:ss, or h:mm:ss from an hour on.
func fmtElapsed(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int64(d / time.Second)
	if s >= 3600 {
		return fmt.Sprintf("%d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

// fmtDuration formats a stage duration: tenths of a second under a minute,
// whole seconds from a minute on.
func fmtDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return d.Round(time.Second).String()
}
