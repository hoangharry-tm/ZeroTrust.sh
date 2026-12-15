package htmlreport

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// Display caps, in bytes of sanitised text.
const (
	paneBodyCap = 16 << 10 // one request or response body in a pane
	cellCap     = 512      // a single-line table cell
	textCap     = 4 << 10  // a paragraph: a note, a description, a title
	traceCap    = 400      // one trace event's text
)

// The view model. Every string in it has already been through sanitize; the
// template adds the HTML escaping. Nothing here is ever marked as trusted
// HTML.

type page struct {
	Heading       string
	Subheading    string
	Summary       []kv
	Usage         []kv
	Notes         []string
	Findings      []findingView
	AnyConfirmed  bool
	Stages        []stageView
	Hardening     []capView // run.json's capability_opt_ins, up to runfs.MaxGrants
	HardeningMore string    // runfs.MoreGrantsNote for the rest, or ""
	Env           []kv
	HasTrace      bool
	Trace         []traceView
	TraceNote     string
	Gaps          []gapGroup
	Version       string

	// GroupSummary follows Subheading when some confirmed candidates
	// group (runfs.Grouping.Summary); "" when none does.
	GroupSummary string
	// GroupRefused follows GroupSummary when some confirmed candidates
	// count on their own because their text is not shown as recorded
	// (runfs.Grouping.RefusedNote).
	GroupRefused string
}

// kv is one labelled value. An empty Value renders as a faint em dash.
type kv struct {
	Label string
	Value string
	Class string // extra class on the value, e.g. a status colour
	// Raw marks a label taken from the run directory: it is shown as it
	// is, never uppercased by the label style.
	Raw bool
}

type findingView struct {
	Verdict string // css key: confirmed, error, unconfirmed, not_evaluated, unknown
	Word    string // CONFIRMED, ERROR, ...
	Short   string // the candidate number within the run
	Class   string
	Route   string // method and path only, from one source for every row
	// RouteFromPoC marks a confirmed finding's Route as taken from its
	// PoC request (runfs.PoCRoute), shown faint, as no source named one.
	RouteFromPoC bool
	Oracle       string // the confirming oracle, shown under "Proven by"; "" for any other verdict
	Why          string

	Title    string
	Callout  string
	Meta     []kv
	Evidence []evidenceView
	EvCap    string // that only the first evidence items are shown, if so
	Panes    []paneGroup
	PoC      []pocItem // in request order, then the victim request
	Expect   []string
	PoCNotes string
	Notes    []string
	// NoExchange says why an unconfirmed entry shows no request or
	// response (runfs.NoExchangeText), where a confirmed finding shows its
	// evidence exchanges.
	NoExchange string

	// Group, when set, makes this entry a group of confirmed findings
	// (groupFindings) and every other field is unused.
	Group *groupView
	// gid is what grouping reads of the finding (runfs.CandidateGroupID),
	// id its raw candidate ID.
	gid runfs.GroupID
	id  string
}

// groupView is a group of confirmed findings that share the scorer's key
// (runfs.Groups): its own row, then, inside, every member's full ID with
// the class and route it recorded, and every member's own row, in the
// order the findings table has them.
type groupView struct {
	N            int    // members
	Count        string // runfs.GroupCountText
	Class, Route string // the key's, sanitised; grouping takes only parts sanitising leaves as they are
	Brief        string // the count, or how many it names of how many, then the first members' short IDs
	Title        string
	Note         string
	KeyNote      string // runfs.GroupKeyNote
	Meta         []kv
	IDs          []memberLine
	Members      []findingView
}

// memberLine is one member of a group as its body lists it: its full ID
// and the class and route it recorded (runfs.MemberText), sanitised.
type memberLine struct{ ID, Class, Route string }

// briefIDs is how many members' short IDs a group's row names; the
// group's body lists every one.
const briefIDs = 5

// pocItem is one PoC request: its pane, or, when it is byte-identical to an
// evidence request already shown, a one-line note in its place.
type pocItem struct {
	Pane pane
	Dup  string
}

type evidenceView struct {
	Kind        string
	Description string
	Ref         string
	Anchor      string // in-page id of this evidence's panes; "" when it has none
}

// paneGroup is one evidence exchange: two equal panes, request and response.
type paneGroup struct {
	ID      string // in-page anchor target, ev-<candidate>-<n>
	Caption string
	Note    string
	Req     pane
	Resp    pane
}

type pane struct {
	Label     string // REQUEST, RESPONSE, POC REQUEST 1 OF 2 ...
	Aside     string // right-hand caption: where it came from, or UNTRUSTED
	Untrusted bool   // a target response: captioned UNTRUSTED
	Agent     bool   // written by the agent (a PoC request): captioned AGENT-WRITTEN
	Text      string
	Empty     string // shown instead of Text when there is nothing to show
	Truncated int    // body bytes not shown
}

type stageView struct {
	Stage    string
	Status   string
	StatusCl string
	// StageKnown and StatusKnown mark an engine name: the cell keeps it
	// whole, while a name from the run directory alone may wrap anywhere.
	StageKnown, StatusKnown bool
	Started                 string
	Ended                   string
	Duration                string
	Detail                  string
}

// capView is one capability grant that relaxed a service's default
// hardening, sanitised.
type capView struct {
	Service string // "service db"; empty when the entry is not in the engine's wording
	Caps    string // the capabilities added, as recorded
	Text    string // the entry as recorded, on one line (runfs.CapGrant.Text)
}

type traceView struct {
	Time       string
	Stage      string
	StageKnown bool // an engine stage name (see stageView)
	NewStage   bool
	Lead       string
	LeadClass  string
	Text       string
}

type gapGroup struct {
	Title string
	Items []string
}

// Helpers that sanitise as they convert.

func line(s string) string { return sanitize.LineLimit(s, cellCap) }
func text(s string) string { return sanitize.TextLimit(s, textCap) }

var verdictRank = map[string]int{"confirmed": 0, "error": 1, "unconfirmed": 2, "not_evaluated": 3}

// verdictView maps a raw verdict to its css key and word by exact match. Any
// other value is UNKNOWN: the word is never derived from the value, because
// sanitising drops colour codes and "\x1b[32mconfirmed" would read as
// CONFIRMED.
func verdictView(v string) (key, word string) {
	switch v {
	case string(core.VerdictConfirmed):
		return "confirmed", "CONFIRMED"
	case report.VerdictError:
		return "error", "ERROR"
	case report.VerdictUnconfirmed:
		return "unconfirmed", "UNCONFIRMED"
	case report.VerdictNotEvaluated:
		return "not_evaluated", "NOT EVALUATED"
	}
	return "unknown", "UNKNOWN" // an empty verdict too; its raw value shows as ""
}

// rawVerdict is an unknown verdict as shown: quoted, escapes visible, as
// every view quotes it (sanitize.Quoted).
func rawVerdict(v string) string { return sanitize.Quoted(v) }

// listedView is the css key and word for what run.json says about a
// candidate: CONFIRMED only for an entry of its confirmed list (after the
// shared rules); an unconfirmed entry whose verdict reads "confirmed" is
// UNKNOWN.
func listedView(l runfs.Listing) (key, word string) {
	if l.Confirmed {
		return verdictView(string(core.VerdictConfirmed))
	}
	key, word = verdictView(l.Verdict)
	if key == "confirmed" {
		return "unknown", "UNKNOWN"
	}
	return key, word
}

// blankClass is the value class for a run_id shown as runfs.BlankRunID.
func blankClass(runID string) string {
	if runfs.RunIDText(runID) == runfs.BlankRunID {
		return "faint"
	}
	return ""
}

// statusText is a run.json status as shown: one of the engine's words as
// is, anything else quoted with its escapes visible and lowercased
// (runfs.StatusName), so "complete\x1b[0m" can never read as complete, nor
// "CONFIRMED" as a verdict.
func statusText(s string) string { return runfs.StatusName(s) }

func statusClass(s string) string {
	switch s {
	case string(core.StatusComplete):
		return "st-complete"
	case string(core.StatusPartial), string(core.StatusFailed):
		return "st-warn"
	}
	return "st-pending"
}

func clock(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("15:04:05.000")
}

func duration(a, b time.Time) string {
	d, ok := runfs.Span(a, b) // unset, out of order or implausibly long: unknown
	if !ok {
		return ""
	}
	switch {
	case d < time.Second:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1f s", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%dm %02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh %02dm", int(d.Hours()), int(d.Minutes())%60)
}

// thousands formats n with comma separators.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// money formats a dollar value, or "invalid" for a value no run reports
// (sanitize.ValidUSD): run.json is pipeline-written, but a corrupt value
// must not pass for a real cost or print 300 digits.
func money(v float64, format func(float64) string) string {
	if !sanitize.ValidUSD(v) {
		return "invalid"
	}
	return "$" + format(v)
}

// usd formats an estimated cost or a budget (sanitize.USDText), as every
// view shows them.
func usd(v float64) string { return sanitize.USDText(v) }

// priceUSD shows a configured price with at least two decimals and none of
// the caller's precision rounded away.
func priceUSD(v float64) string {
	return money(v, func(a float64) string {
		s := strconv.FormatFloat(a, 'f', -1, 64)
		if two := fmt.Sprintf("%.2f", a); len(two) >= len(s) {
			s = two
		}
		return s
	})
}

// shortID strips the run-ID prefix from a candidate ID ("<run>-007" -> "007").
func shortID(runID, id string) string { return runfs.ShortID(runID, id) }

// eventIndex is what events.jsonl adds about a candidate.
type eventIndex struct {
	submitted map[string]events.Event // candidate_submitted by candidate ID
	verdict   map[string]events.Event // last oracle_verdict by candidate ID
}

func newEventIndex() eventIndex {
	return eventIndex{submitted: map[string]events.Event{}, verdict: map[string]events.Event{}}
}

// add records what e says about a candidate.
func (ix eventIndex) add(e events.Event) {
	if e.CandidateID == "" {
		return
	}
	switch e.Kind {
	case events.EventCandidateSubmitted:
		if _, ok := ix.submitted[e.CandidateID]; !ok {
			ix.submitted[e.CandidateID] = e
		}
	case events.EventOracleVerdict:
		ix.verdict[e.CandidateID] = e
	}
}

// pathOnly reduces a route target or URL to its path: no scheme, host,
// query or fragment.
func pathOnly(target string) string {
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			if p := u.EscapedPath(); p != "" {
				return p
			}
			return "/"
		}
	}
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	return target
}

func methodPath(method, target string) string {
	p := pathOnly(target)
	if p == "" {
		return ""
	}
	return strings.TrimSpace(method + " " + p)
}

// safeSlug keeps only [A-Za-z0-9_-] so a candidate ID can name an anchor.
func safeSlug(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 128 && (r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// eventRoute is an event's "METHOD route" for a trace row, as every view
// shows a candidate's (runfs.CandidateRoute) and a tool call's: the
// method within runfs.MaxMethodBytes (runfs.MethodField), so a long one
// cannot push the route out of the row, and the route by
// runfs.RouteField; "" when the event names no route a view can show.
func eventRoute(e events.Event) string {
	m, t, from := runfs.CandidateRoute(e.Method, e.Route, "", false, "", "")
	if from != runfs.RouteFromEvent {
		return ""
	}
	return strings.TrimSpace(m + " " + t)
}

// build turns the loaded inputs into the page.
func build(in *inputs) page {
	r := in.run
	p := page{Version: line(r.ZeroTrustVersion)}

	// Shown as every view shows a settings path (runfs.SettingsPath),
	// never relative to the working directory: the heading and title end
	// up in screenshots and shared files, and an absolute path names the
	// folders of the machine the run was on.
	p.Heading = line(runfs.SettingsPath(r.Settings.TargetDir))
	if r.Settings.TargetDir == "" {
		p.Heading = runfs.RunIDText(r.RunID)
	}
	p.Subheading = fmt.Sprintf("%d confirmed of %d candidates", len(r.Confirmed), len(r.Confirmed)+len(r.Unconfirmed))

	var started, ended time.Time
	if r.Manifest != nil {
		started, ended = r.Manifest.Started, r.Manifest.Ended
	}
	startedStr := ""
	if !started.IsZero() {
		startedStr = started.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	entry := ""
	if r.Entry.Service != "" {
		entry = r.Entry.Service
		if r.Entry.Port != 0 {
			entry += ":" + strconv.Itoa(r.Entry.Port)
		}
	}
	p.Summary = []kv{
		{Label: "Run", Value: runfs.RunIDText(r.RunID), Class: blankClass(r.RunID)},
		{Label: "Overall status", Value: statusText(r.Overall), Class: statusClass(r.Overall)},
		{Label: "Stop reason", Value: line(r.StopReason)},
		{Label: "Context mode", Value: line(r.ContextMode)},
		{Label: "Provider", Value: line(r.Provider)},
		{Label: "Model", Value: line(r.Model)},
		{Label: "Started", Value: startedStr},
		{Label: "Duration", Value: duration(started, ended)},
		{Label: "Target", Value: line(runfs.SettingsPath(r.Settings.TargetDir))},
		{Label: "Compose file", Value: line(runfs.SettingsPath(r.Settings.ComposeFile))},
		{Label: "Harness spec", Value: line(runfs.SettingsPath(r.Settings.HarnessSpec))},
		{Label: "Entry", Value: line(entry)},
	}

	u, s := r.Usage, r.Settings
	// The call cap bounds each agent invocation (the planner, or one exploit
	// agent), not the run, so it is its own field: "22 of 200" would read as
	// a run-wide limit.
	callCap := "agent framework default"
	switch {
	case s.MaxLLMCalls > 0:
		callCap = thousands(int64(s.MaxLLMCalls)) + " per agent invocation"
	case s.MaxLLMCalls < 0:
		callCap = "none"
	}
	// run.json's usd is tokens times the configured prices: an estimate,
	// not what the provider charged.
	cost := usd(u.USD)
	if s.BudgetUSD > 0 {
		cost += " of " + usd(s.BudgetUSD)
	}
	price := ""
	if s.PriceInputPerMTok != 0 || s.PriceOutputPerMTok != 0 {
		price = fmt.Sprintf("%s in / %s out", priceUSD(s.PriceInputPerMTok), priceUSD(s.PriceOutputPerMTok))
	}
	p.Usage = []kv{
		{Label: "LLM calls", Value: thousands(int64(u.LLMCalls))},
		{Label: "Call cap", Value: callCap},
		{Label: "Prompt tokens", Value: thousands(u.PromptTokens)},
		{Label: "Output tokens", Value: thousands(u.OutputTokens)},
		{Label: "Total tokens", Value: thousands(u.TotalTokens)},
		{Label: "Estimated cost (USD, from configured prices)", Value: cost},
		{Label: "Price per 1M tokens", Value: price},
		{Label: "Attack timeout", Value: line(s.AttackTimeout)},
	}

	ix := in.ix
	p.Findings, p.GroupSummary, p.GroupRefused = groupFindings(buildFindings(in, ix), r.RunID)
	p.AnyConfirmed = len(r.Confirmed) > 0
	p.Stages = buildStages(r)
	p.Env = buildEnv(r)
	grants, more := runfs.CapGrants(r.CapabilityOptIns)
	for _, g := range grants {
		cv := capView{Caps: line(g.Caps), Text: g.Text}
		if g.Kind != "" {
			cv.Service = line(g.Kind + " " + g.Name)
		}
		p.Hardening = append(p.Hardening, cv)
	}
	if more > 0 {
		p.HardeningMore = runfs.MoreGrantsNote(more)
	}
	p.HasTrace = in.hasEvents
	if in.hasEvents {
		p.Trace, p.TraceNote = buildTrace(in.events, in.evTotal, in.final)
	}
	p.Gaps = []gapGroup{
		{Title: "Recon gaps", Items: texts(r.ReconGaps)},
		{Title: "Oracle notes", Items: texts(r.OracleNotes)},
		{Title: "Attack gaps", Items: texts(r.AttackGaps)},
		{Title: "Safety rewrite changes", Items: texts(r.SafetyChanges)},
	}

	known := map[string]bool{}
	for _, c := range r.Confirmed {
		known[c.ID] = true
	}
	for _, c := range r.Unconfirmed {
		known[c.ID] = true
	}
	var orphans []string
	for id := range ix.submitted {
		if !known[id] {
			orphans = append(orphans, id)
		}
	}
	sort.Strings(orphans)
	// The shared notes, in every view's order: repeat and contradiction
	// (load), orphan, display fields.
	if len(orphans) > 0 {
		in.notes = append(in.notes, runfs.OrphanNote(orphans))
	}
	if n := in.final.DisplayNote(); n != "" {
		in.notes = append(in.notes, n)
	}
	// Each event of an unknown kind has its own Trace row (when it is
	// among the rows kept); the count is a note, as in the TUI and a plain
	// replay. Every view orders them so: the shared notes, the
	// unknown-kinds note, then the capability grants. Here the grants'
	// place is the Hardening table (p.Hardening, p.HardeningMore), which
	// comes after these notes in the page.
	if in.unknown > 0 {
		in.notes = append(in.notes, runfs.UnknownKindsNote(in.unknown))
	}
	var extra []string
	for id := range in.pocs {
		if !known[id] {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		in.notef("pocs/ holds finding(s) that run.json does not list as confirmed: %s", strings.Join(extra, ", "))
	}
	// One line each, capped as the TUI and a plain replay cap a note, so
	// an untrusted value in a note never starts a line of its own.
	p.Notes = make([]string, 0, len(in.notes))
	for _, n := range in.notes {
		p.Notes = append(p.Notes, sanitize.LineLimit(n, runfs.MaxNoteBytes))
	}
	return p
}

func texts(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, text(s))
	}
	return out
}

func buildFindings(in *inputs, ix eventIndex) []findingView {
	r := in.run
	var out []findingView
	used := map[string]bool{}
	slug := func(id string, n int) string {
		s := safeSlug(shortID(r.RunID, id))
		if s == "" || used[s] {
			s = fmt.Sprintf("c%d", n)
		}
		used[s] = true
		return s
	}
	for n, c := range r.Confirmed {
		fv := findingView{Short: line(shortID(r.RunID, c.ID)), Class: line(c.Class)}
		fv.Verdict, fv.Word = verdictView(string(core.VerdictConfirmed))
		f, havePoC := in.pocs[c.ID]
		// The route, by the order every view shares
		// (runfs.CandidateRoute, which takes the raw fields and
		// sanitises them): the candidate_submitted event's, else
		// run.json's, else the PoC request's. One from the PoC is its
		// path alone in the table, marked; its detail row gives the
		// method.
		sub := ix.submitted[c.ID]
		pocM, pocP := "", ""
		if havePoC {
			pocM, pocP = runfs.PoCRoute(f)
		}
		rm, rt, from := runfs.CandidateRoute(sub.Method, sub.Route, c.Route, true, pocM, pocP)
		fv.gid = runfs.CandidateGroupID(true, c.Class, c.Route, c.Title, c.PoCRoute)
		fv.id = c.ID
		if from == runfs.RouteFromPoC {
			fv.Route, fv.RouteFromPoC = line(rt), true
		} else {
			fv.Route = line(methodPath(rm, rt))
		}
		fv.Title = text(c.Title)
		loc := c.File
		if loc != "" && c.Line > 0 {
			loc += ":" + strconv.Itoa(c.Line)
		}
		fv.Meta = []kv{
			{Label: "Candidate", Value: line(c.ID)},
			{Label: "Severity", Value: line(c.Severity)},
			{Label: "CWE", Value: line(c.CWE)},
			{Label: "Source location", Value: line(loc)},
			{Label: "Specialist", Value: line(c.Specialist)},
			{Label: "PoC file", Value: line(c.PoCPath)},
		}
		// The event's route is the finding's location, as for an
		// unconfirmed entry: "Submitted route". run.json's: the PoC's
		// first request beside it, a request, under its own label. The
		// PoC's: one Route row, which says so; the request itself is in
		// the PoC panes below.
		switch from {
		case runfs.RouteFromEvent:
			fv.Meta = append(fv.Meta, kv{Label: "Submitted route", Value: line(strings.TrimSpace(rm + " " + rt))})
		case runfs.RouteFromPoC:
			fv.Meta = append(fv.Meta, kv{Label: "Route", Value: line(runfs.PoCRouteText(rm, rt))})
		default:
			if havePoC && len(f.PoC.Requests) > 0 {
				r := f.PoC.Requests[0]
				fv.Meta = append(fv.Meta, kv{Label: "PoC request", Value: line(strings.TrimSpace(runfs.MethodField(r.Method) + " " + r.URL))})
			}
		}
		// run.json's route, when it names one (runfs.SplitRoute) and the
		// table shows another.
		if m, t := runfs.SplitRoute(c.Route); t != "" && line(methodPath(m, t)) != fv.Route {
			fv.Meta = append(fv.Meta, kv{Label: "Route template", Value: line(strings.TrimSpace(m + " " + t))})
		}
		// Proven by: the shared rule (runfs.ConfirmingOracle), for an
		// ID run.json confirms: the pocs file's kind, else the last
		// verdict event's oracle, if that event is confirmed.
		kind := ""
		var ev *runfs.VerdictEvent
		if v, ok := ix.verdict[c.ID]; ok {
			ev = &runfs.VerdictEvent{Verdict: v.Verdict, Oracle: v.Oracle}
		}
		// Why: the shared rule (runfs.ConfirmingDetail), the description
		// of the evidence item named under Proven by, else the verdict
		// event's detail.
		detail := ""
		if v, ok := ix.verdict[c.ID]; ok {
			detail = v.Detail
		}
		var evidence []core.Evidence
		if !havePoC {
			fv.Callout = "pocs/" + line(c.ID) + ".json was not readable, so this finding's PoC and oracle evidence cannot be shown. See the report notes."
		} else {
			evidence = f.Confirmation.Evidence
			kind = runfs.PoCOracleKind(evidence)
			fillConfirmed(&fv, f, in, slug(c.ID, n))
		}
		fv.Why = line(runfs.ConfirmingDetail(evidence, detail))
		o, _ := runfs.ConfirmingOracle(true, kind, ev)
		fv.Oracle = line(o)
		out = append(out, fv)
	}
	for _, c := range r.Unconfirmed {
		fv := findingView{Short: line(shortID(r.RunID, c.ID)), Class: line(string(c.Class)), Title: text(c.Title)}
		// An entry in the unconfirmed list never shows as confirmed.
		fv.Verdict, fv.Word = listedView(runfs.Listing{Verdict: c.Verdict})
		// The route by the shared order (runfs.CandidateRoute): run.json
		// records none for an unconfirmed entry, and only a confirmed one
		// has a PoC.
		sub := ix.submitted[c.ID]
		full := ""
		if rm, rt, from := runfs.CandidateRoute(sub.Method, sub.Route, "", false, "", ""); from == runfs.RouteFromEvent {
			fv.Route = line(methodPath(rm, rt))
			full = strings.TrimSpace(rm + " " + rt)
		}
		fv.Notes = texts(c.Notes)
		why := strings.Join(c.Notes, "; ")
		// No oracle is shown under "Proven by" for an unconfirmed entry
		// (runfs.ConfirmingOracle), whatever its verdict event names.
		if v, ok := ix.verdict[c.ID]; ok {
			if why == "" {
				why = v.Detail
				if v.Detail != "" {
					fv.Notes = []string{text(v.Detail)}
				}
			}
		}
		fv.Why = line(why)
		fv.Meta = []kv{{Label: "Candidate", Value: line(c.ID)}, {Label: "Verdict", Value: fv.Word, Class: "v-" + fv.Verdict}}
		fv.NoExchange = runfs.NoExchangeText
		if fv.Verdict == "unknown" {
			fv.Meta = append(fv.Meta, kv{Label: "Raw verdict", Value: rawVerdict(c.Verdict)})
		}
		// The route the candidate_submitted event names, which is the
		// finding's location, not a request: an unconfirmed entry has
		// none recorded (NoExchange).
		if full != "" {
			fv.Meta = append(fv.Meta, kv{Label: "Submitted route", Value: line(full)})
		}
		switch fv.Verdict {
		case "error":
			fv.Callout = "Error: confirmation could not be completed. This is not evidence that the candidate is a false positive."
		case "not_evaluated":
			fv.Callout = "Not evaluated: no applicable oracle could run. Not evaluated is not a refutation."
		case "unconfirmed":
			fv.Callout = "Unconfirmed: at least one applicable oracle ran and none observed the exploit. Any applicable oracle that did not run is named in the notes."
		}
		out = append(out, fv)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, oki := verdictRank[out[i].Verdict]
		rj, okj := verdictRank[out[j].Verdict]
		if !oki {
			ri = len(verdictRank)
		}
		if !okj {
			rj = len(verdictRank)
		}
		if ri != rj {
			return ri < rj
		}
		return out[i].Short < out[j].Short
	})
	return out
}

func fillConfirmed(fv *findingView, f core.Finding, in *inputs, slug string) {
	if n := in.evCount[f.ID]; n > 0 {
		fv.EvCap = runfs.EvidenceCapLine(n) // numbers and fixed words only
	}
	evidenceReqs := map[string]int{} // request pane text -> evidence number
	for i, e := range f.Confirmation.Evidence {
		ev := evidenceView{Kind: line(string(e.Kind)), Description: text(e.Description), Ref: line(e.ProxyLogRef)}
		g := paneGroup{ID: fmt.Sprintf("ev-%s-%d", slug, i+1), Caption: fmt.Sprintf("Evidence %d · %s", i+1, line(string(e.Kind)))}
		req, resp := e.Request, e.Response
		reqAside := "sent by the oracle"
		if e.ProxyLogRef != "" {
			if pe, ok := in.proxy[e.ProxyLogRef]; ok {
				if req == nil {
					r := pe.Request
					req = &r
					reqAside = "proxy.jsonl " + line(pe.ID) + " · " + line(pe.Src) + " → " + line(pe.Dst)
				}
				if resp == nil && pe.Response != nil {
					resp = pe.Response
					g.Caption += " · response from proxy.jsonl " + line(pe.ID)
				}
			} else if in.hasProxy {
				g.Note = "proxy_log_ref " + line(e.ProxyLogRef) + " was not found in proxy.jsonl."
			} else {
				g.Note = "proxy_log_ref " + line(e.ProxyLogRef) + " cites proxy.jsonl, which is not present."
			}
		}
		if req != nil || resp != nil {
			g.Req = requestPane("Request", reqAside, req)
			g.Resp = responsePane(resp, "")
			if resp == nil {
				// What the evidence is instead, when its kind says
				// (runfs.NoResponseText); the description is in the
				// evidence list.
				if t := runfs.NoResponseText(e.Kind); t != "" {
					g.Resp.Empty = t
				}
			}
			if req != nil {
				if _, seen := evidenceReqs[g.Req.Text]; !seen {
					evidenceReqs[g.Req.Text] = i + 1
				}
			}
			ev.Anchor = g.ID
		}
		if req != nil || resp != nil || g.Note != "" {
			fv.Panes = append(fv.Panes, g)
		}
		fv.Evidence = append(fv.Evidence, ev)
	}
	n := len(f.PoC.Requests)
	for i := range f.PoC.Requests {
		label := fmt.Sprintf("PoC request %d of %d", i+1, n)
		p := requestPane(label, "", &f.PoC.Requests[i])
		p.Agent = true
		if k, dup := evidenceReqs[p.Text]; dup {
			fv.PoC = append(fv.PoC, pocItem{Dup: fmt.Sprintf("%s is byte-identical to the Evidence %d request above and is not repeated.", label, k)})
			continue
		}
		fv.PoC = append(fv.PoC, pocItem{Pane: p})
	}
	if f.PoC.Victim != nil {
		p := requestPane("Victim request", "", f.PoC.Victim)
		p.Agent = true
		fv.PoC = append(fv.PoC, pocItem{Pane: p})
	}
	for _, x := range f.PoC.Expect {
		fv.Expect = append(fv.Expect, line(x))
	}
	fv.PoCNotes = text(f.PoC.Notes)
}

// sortedHeaders renders headers one per line, names sorted for determinism.
func sortedHeaders(b *strings.Builder, h map[string][]string) {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range h[k] {
			b.WriteString(sanitize.Line(k))
			b.WriteString(": ")
			b.WriteString(sanitize.LineLimit(v, textCap))
			b.WriteByte('\n')
		}
	}
}

// body sanitises at most paneBodyCap bytes of a body and reports how many
// bytes were left out.
func body(b []byte) (string, int) {
	cut := 0
	if len(b) > paneBodyCap {
		cut = len(b) - paneBodyCap
		b = b[:paneBodyCap]
	}
	return sanitize.Text(string(b)), cut
}

func requestPane(label, aside string, r *core.HTTPRequest) pane {
	p := pane{Label: label, Aside: aside}
	if r == nil {
		p.Empty = "no request recorded"
		return p
	}
	var b strings.Builder
	b.WriteString(runfs.MethodField(r.Method))
	b.WriteByte(' ')
	b.WriteString(sanitize.LineLimit(r.URL, textCap))
	b.WriteByte('\n')
	sortedHeaders(&b, r.Headers)
	if len(r.Body) > 0 {
		s, cut := body(r.Body)
		b.WriteByte('\n')
		b.WriteString(s)
		p.Truncated = cut
	}
	p.Text = strings.TrimRight(b.String(), "\n")
	return p
}

func responsePane(r *core.HTTPResponse, aside string) pane {
	p := pane{Label: "Response", Aside: aside, Untrusted: true}
	if r == nil {
		p.Empty = "no response recorded"
		return p
	}
	var b strings.Builder
	b.WriteString("HTTP ")
	b.WriteString(strconv.Itoa(r.Status))
	if t := http.StatusText(r.Status); t != "" {
		b.WriteString(" " + t)
	}
	b.WriteByte('\n')
	sortedHeaders(&b, r.Headers)
	if len(r.Body) > 0 {
		s, cut := body(r.Body)
		b.WriteByte('\n')
		b.WriteString(s)
		p.Truncated = cut
	}
	p.Text = strings.TrimRight(b.String(), "\n")
	return p
}

func buildStages(r runfs.RunFile) []stageView {
	if r.Manifest == nil {
		return nil
	}
	out := make([]stageView, 0, len(r.Manifest.Stages))
	for _, s := range r.Manifest.Stages {
		out = append(out, stageView{
			Stage:       runfs.StageName(string(s.Stage)),
			Status:      statusText(string(s.Status)),
			StatusCl:    statusClass(string(s.Status)),
			StageKnown:  runfs.IsEngineStage(string(s.Stage)),
			StatusKnown: runfs.IsEngineStatus(string(s.Status)),
			Started:     clock(s.Started),
			Ended:       clock(s.Ended),
			Duration:    duration(s.Started, s.Ended),
			Detail:      text(s.Detail),
		})
	}
	return out
}

func buildEnv(r runfs.RunFile) []kv {
	env := []kv{
		{Label: "Docker", Value: line(r.Environment.DockerVersion)},
		{Label: "Compose", Value: line(r.Environment.ComposeVersion)},
	}
	names := make([]string, 0, len(r.Environment.Scanners))
	for k := range r.Environment.Scanners {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		// A scanner the engine does not pin is quoted and lowercased, and
		// its label is not uppercased (Raw), so it cannot spell CONFIRMED.
		env = append(env, kv{Label: runfs.ScannerName(k), Value: line(r.Environment.Scanners[k].Version), Raw: !slices.Contains(runfs.EngineScanners, k)})
	}
	return env
}

// buildTrace is the Trace section. run.json, which is canonical, decides
// the word of every oracle_verdict row (describe).
func buildTrace(evs []events.Event, total int, final *runfs.RunJSON) ([]traceView, string) {
	note := ""
	if len(evs) > maxTraceRows {
		evs = evs[:maxTraceRows]
	}
	if total > len(evs) {
		note = fmt.Sprintf("Showing the first %d events; %d more events in events.jsonl.", len(evs), total-len(evs))
	}
	out := make([]traceView, 0, len(evs))
	prev := "\x00"
	for _, e := range evs {
		tv := traceView{Time: clock(e.Time), Stage: runfs.StageName(e.Stage), StageKnown: runfs.IsEngineStage(e.Stage)}
		tv.NewStage = e.Stage != prev
		prev = e.Stage
		tv.Lead, tv.LeadClass, tv.Text = describe(e, final)
		tv.Lead = sanitize.LineLimit(tv.Lead, 64)
		tv.Text = sanitize.LineLimit(tv.Text, traceCap)
		out = append(out, tv)
	}
	return out, note
}

// describe renders one event as a short lead word and a line of text. The
// result is sanitised by the caller.
//
// An oracle_verdict row takes run.json's word for a candidate it lists, so
// the trace never says CONFIRMED for an ID run.json does not confirm; a
// candidate it does not list gets a faint "unlisted" lead with the event's
// own verdict quoted, as no view lists it as a finding (runfs.OrphanNote).
func describe(e events.Event, final *runfs.RunJSON) (lead, class, txt string) {
	join := func(parts ...string) string {
		var keep []string
		for _, p := range parts {
			if p != "" {
				keep = append(keep, p)
			}
		}
		return strings.Join(keep, " · ")
	}
	switch e.Kind {
	case events.EventStageStarted:
		return "started", "lead-faint", "stage started"
	case events.EventStageEnded:
		switch e.Status {
		case string(core.StatusPartial), string(core.StatusFailed):
			return e.Status, "lead-warn", join("stage ended", e.Detail)
		case string(core.StatusComplete), "":
			return e.Status, "lead-faint", join("stage ended", e.Detail)
		}
		// Not a known status: a fixed lead, since the lead is uppercased,
		// and the status quoted and lowercased in the text.
		return "ended", "lead-warn", join("stage ended", "status="+runfs.StatusName(e.Status), e.Detail)
	case events.EventAgentInvoked:
		return "agent", "lead-faint", join(e.Agent, "invoked")
	case events.EventToolCalled:
		return "tool", "lead-faint", join(e.Agent+" → "+e.Tool, eventRoute(e), e.Detail)
	case events.EventToolReturned:
		st := ""
		if e.HTTPStatus != 0 {
			st = "HTTP " + strconv.Itoa(e.HTTPStatus)
		}
		return "returned", "lead-faint", join(e.Tool, st, e.Detail)
	case events.EventCandidateSubmitted:
		return "candidate", "lead-faint", join(e.CandidateID, e.Class, eventRoute(e), e.Title)
	case events.EventOracleVerdict:
		l, ok := final.Lookup(e.CandidateID)
		if !ok {
			return "unlisted", "lead-faint", join(e.CandidateID, e.Oracle, "verdict="+sanitize.Quoted(e.Verdict), "not in run.json", e.Detail)
		}
		key, word := listedView(l)
		if key == "unknown" {
			return word, "v-" + key, join(e.CandidateID, e.Oracle, "verdict="+sanitize.Quoted(l.Verdict), e.Detail)
		}
		return word, "v-" + key, join(e.CandidateID, e.Oracle, e.Detail)
	case events.EventBudgetTick:
		if e.Usage == nil {
			return "usage", "lead-faint", e.Agent
		}
		u := e.Usage
		cost := "estimated cost " + usd(u.USD)
		if u.BudgetUSD > 0 {
			cost += " of " + usd(u.BudgetUSD)
		}
		return "usage", "lead-faint", join(fmt.Sprintf("%s LLM calls", thousands(u.LLMCalls)),
			fmt.Sprintf("%s prompt + %s output tokens", thousands(u.PromptTokens), thousands(u.OutputTokens)), cost+" (from configured prices)")
	case events.EventGap:
		return "gap", "lead-warn", e.Detail
	case events.EventWarning:
		return "warning", "lead-warn", e.Detail
	}
	// A kind this view does not know (the TUI and a plain replay skip it):
	// a fixed lead, since the lead is uppercased, and the kind quoted and
	// lowercased in the text, so a kind "confirmed" cannot read CONFIRMED.
	return "event", "lead-faint", join("kind="+sanitize.QuotedName(string(e.Kind)), e.Agent, e.Tool, e.Detail)
}

// groupFindings folds the findings table's confirmed findings into groups
// by the rule every view shares (runfs.Groups), in the table's order: a
// group's row where its first member was, its members inside it in their
// order, every other finding as it was. It returns the table, the
// summary line for the masthead and the refused-candidates line under it,
// each "" when nothing groups.
func groupFindings(fs []findingView, runID string) ([]findingView, string, string) {
	ids := make([]runfs.GroupID, len(fs))
	for i, f := range fs {
		ids[i] = f.gid
	}
	g := runfs.Groups(ids)
	if len(g.Groups) == 0 {
		return fs, "", ""
	}
	out := make([]findingView, 0, len(fs))
	for i, f := range fs {
		gi := g.Of[i]
		if gi < 0 {
			out = append(out, f)
			continue
		}
		grp := g.Groups[gi]
		if grp.Members[0] != i {
			continue
		}
		gv := &groupView{N: len(grp.Members), Count: runfs.GroupCountText(len(grp.Members)),
			Class: line(grp.ClassText()), Route: line(grp.RouteText()), Note: runfs.GroupNote, KeyNote: runfs.GroupKeyNote}
		gv.Title = gv.Count + ", each confirmed, share this class and route"
		gv.Meta = []kv{{Label: "Class", Value: gv.Class}, {Label: "Route", Value: gv.Route}, {Label: "Candidates", Value: strconv.Itoa(gv.N)}}
		var short []string
		for k, m := range grp.Members {
			gv.Members = append(gv.Members, fs[m])
			cls, route := runfs.MemberText(fs[m].gid)
			gv.IDs = append(gv.IDs, memberLine{ID: line(fs[m].id), Class: line(cls), Route: line(route)})
			if k < briefIDs {
				short = append(short, line(runfs.ShortID(runID, fs[m].id)))
			}
		}
		// The cell is cut at its end when narrow. When it cannot name every
		// member it starts with how many it names of how many, a few
		// characters that come before the IDs, which give way first.
		gv.Brief = gv.Count + " · " + strings.Join(short, ", ")
		if len(short) < gv.N {
			gv.Brief = "first " + strconv.Itoa(len(short)) + " of " + strconv.Itoa(gv.N) + ": " + strings.Join(short, ", ")
		}
		out = append(out, findingView{Group: gv})
	}
	return out, g.Summary(), g.RefusedNote()
}
