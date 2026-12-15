package tui

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// stageOrder is the engine's canonical stage order (runfs.EngineStages,
// held to core's). A stage the engine reports that is not listed here is
// appended after it.
var stageOrder = runfs.EngineStages

// Byte caps for sanitised text kept in the state. Every string an event or a
// run-directory file supplies is sanitised once, on ingest, through one of
// cell or body, so nothing downstream ever styles or measures raw text.
const (
	maxCell = 512      // a one-line field: route, title, tool, agent, class
	maxBody = 16 << 10 // a pane body: response, oracle detail, stage detail

	// maxCallText caps a tool call's arguments and output as stored, and
	// maxAgentCalls the calls kept per agent (the oldest go first, counted),
	// so a long run cannot grow the TUI without bound.
	maxCallText   = 4 << 10
	maxAgentCalls = 200
)

// callText sanitises a tool call's arguments or output for storage.
func callText(s string) string { return sanitize.TextLimit(s, maxCallText) }

// cell sanitises an untrusted one-line field for a table cell.
func cell(s string) string { return sanitize.LineLimit(s, maxCell) }

// body sanitises untrusted multi-line text for a pane.
func body(s string) string { return sanitize.TextLimit(s, maxBody) }

// key is the identity of an engine-supplied name (stage, agent, candidate
// ID): the raw bytes, bounded so a hostile name cannot grow the state. Names
// are matched and classified on their key, never on sanitised text, because
// sanitising drops colour codes: "\x1b[1mplanner" must not become "planner".
//
// A name longer than maxCell keeps its first maxCell bytes plus a digest of
// the whole name, so two names that share a long prefix stay apart, as they
// do in report.html, while the key stays bounded. Such a key is longer than
// maxCell, so it never equals a short name's key. A key is never displayed.
func key(s string) string {
	if len(s) > maxCell {
		sum := sha256.Sum256([]byte(s))
		return s[:maxCell] + "#" + hex.EncodeToString(sum[:])
	}
	return s
}

// word is how a name is displayed: sanitised, and quoted with its escapes
// visible when sanitising changed it, so a name that differs from a known
// one only by hidden bytes never looks like it.
func word(s string) string {
	if c := cell(s); c == s {
		return c
	}
	return cell(strconv.QuoteToASCII(s))
}

// Stage statuses as the TUI tracks them. The engine reports complete,
// partial or failed on stage_ended; anything else it sends is kept as a
// sanitised word.
const (
	statusQueued   = ""
	statusRunning  = "running"
	statusComplete = "complete"
	statusPartial  = "partial"
	statusFailed   = "failed"
	statusOther    = "?other" // a stage_ended status that is not one of the three
)

// stageStatus classifies a stage_ended status on its raw value. An empty
// status means complete; anything but the exact three words is statusOther,
// shown as runfs.StatusName shows it (quoted, lowercased) and never styled
// as a known status.
func stageStatus(raw string) (status, text string) {
	switch raw {
	case "":
		return statusComplete, ""
	case statusComplete, statusPartial, statusFailed:
		return raw, ""
	}
	return statusOther, runfs.StatusName(raw)
}

// Verdicts as written by the engine.
const (
	verdictConfirmed    = "confirmed"
	verdictUnconfirmed  = "unconfirmed"
	verdictError        = "error"
	verdictNotEvaluated = "not_evaluated"

	// verdictUnknown is what any other value becomes. It is not an engine
	// word, so no raw value can collide with it.
	verdictUnknown = "?unknown"
)

// classifyVerdict maps a raw verdict to one of the known verdicts by exact
// match, else verdictUnknown. It runs on the raw string: sanitising first
// would strip colour codes and let "\x1b[32mconfirmed" read as confirmed.
func classifyVerdict(raw string) string {
	switch raw {
	case verdictConfirmed, verdictUnconfirmed, verdictError, verdictNotEvaluated:
		return raw
	}
	return verdictUnknown
}

// rawVerdict is an unknown verdict as shown: quoted, escapes visible, as
// every view quotes it (sanitize.Quoted).
func rawVerdict(raw string) string { return sanitize.Quoted(raw) }

type stage struct {
	key        string // raw name, the stage's identity
	Name       string // display name
	Status     string // one of the status constants
	StatusText string // display text when Status is statusOther
	Start, End time.Time
	Detail     string
}

// note is a gap, a warning, or a problem the TUI itself hit (an unreadable
// run-directory file, dropped events). Notes are never hidden.
type note struct {
	Stage string
	Kind  string // gap | warning | display
	Text  string
	// A run-directory note that tells of a verdict or of evidence is held
	// back while a replay has not got there (model.held): holdID until
	// that candidate's verdict event (its key), holdAll until the merge.
	holdID  string
	holdAll bool
}

// shown is the call's method and route as every view shows them:
// runfs.MethodField and runfs.RouteField on the raw fields, as
// report.html's trace row shows them. route is "" when the call names
// no route a view can show.
func (k *toolCall) shown() (method, route string) {
	return runfs.MethodField(k.Method), runfs.RouteField(k.Route)
}

// routed reports whether the call names a route a view can show: one
// whose shown form is empty (whitespace, controls or marks alone) is no
// route, so it is never matched to a proxy.jsonl entry either.
func (k *toolCall) routed() bool {
	_, r := k.shown()
	return r != ""
}

// cutRaw reports whether a raw method or route is longer than
// runfs.RawRoute keeps: such a call keeps only a prefix of it, so it is
// never matched.
func cutRaw(method, route string) bool {
	return len(method) > runfs.MaxRouteRawBytes || len(route) > runfs.MaxRouteRawBytes
}

// keyFrom sets the call's keys from the full raw tool, method and route an
// event carried, before runfs.RawRoute cuts them: raw, which a return is
// paired on, and the request sentRequest works out, which matching counts
// it under.
func (k *toolCall) keyFrom(tool, method, route string) {
	k.raw = rawKey(method, route)
	r := sentRequest(tool, method, route)
	k.key, k.why, k.pfx, k.unknown = "", r.why, nil, sendsUnknown(tool, r)
	switch {
	case r.prefix:
		k.pfx = &r
	case r.why == whyNone:
		k.key = sentKey(r.method, r.target)
	}
}

// mayEnd reports whether an event at t can end k's window: it has a time
// and is not stamped before k began (an execute_tool with no time began it
// at no known moment, so any time will do). It is the one rule every
// judgment of a call's window goes through: a bound must pass it
// (runState.bound), and a return that does not leaves the call's end
// unknown, so it may still have been running, it is not certain, and it
// is not matchable (endAt, whole).
func (k *toolCall) mayEnd(t time.Time) bool {
	return !t.IsZero() && !t.Before(k.Called)
}

// begun numbers the event that began k (calledN), and, if keyFrom found
// it may send requests this view cannot work out, unknownN.
func (k *toolCall) begun(n int) {
	k.calledN = n
	if k.unknown {
		k.unknownN = n
	}
}

// callRef names a tool call across two states folded from the same
// events: its agent's key and its per-agent ID.
type callRef struct {
	agent string
	id    int
}

type toolCall struct {
	ID          int // per agent, increasing; stable across trimming
	ref         callRef
	Agent, Tool string
	// Method and Route are raw (runfs.RawRoute), as the events carry
	// them: a view shows them through shown, the shared rule.
	Method, Route    string
	Args             string // execute_tool detail (agent-supplied)
	Status           int    // HTTP status on tool_returned, 0 if none
	Result           string // tool_returned detail (untrusted)
	Called, Returned time.Time
	Done             bool
	// orphan marks a call made up from a tool_returned event that no open
	// execute_tool matched: its Called is the return's time, not when the
	// call began, so it has no window to match proxy.jsonl in.
	orphan bool
	// cut marks a call whose raw method or route was longer than
	// runfs.RawRoute keeps (cutRaw): the view holds only a prefix of it,
	// so it is never matched. Its keys are taken from the full fields
	// (keyFrom), so it still counts in the plan's overlap and order.
	cut bool
	// raw is rawKey of the full method and route its tool_called event
	// carried (its tool_returned's, for an orphan); a return is paired
	// with the call whose raw is its own.
	raw string
	// key is sentKey of the request the engine sends for the call
	// (sentRequest), "" when that cannot be worked out with certainty.
	key string
	// why, when set, is why the call is never matched: sentRequest's
	// reason, or its return naming another method or route.
	why unmatched
	// pfx is set for a call whose route events.jsonl may have cut
	// (sentReq.prefix): the method and the start of the target it was
	// sent with.
	pfx *sentReq
	// alt is the request a return that disagrees with the call names
	// (sentRequest's, whole or a prefix), which the call may have sent
	// instead.
	alt *sentReq
	// unknown marks a call that may send requests through the proxy that
	// this view cannot work out (sendsUnknown), under either event's
	// method and route.
	unknown bool
	// errored marks a call whose tool_returned event carried a detail: the
	// engine's events seam sets one only when the tool returned an error
	// (internal/agent/events.go:58-60).
	errored bool
	// bound, set when bounded, is the time of an event that shows a call
	// with no tool_returned event had finished by then (runState.bound),
	// and boundBy the kind of that event.
	bound   time.Time
	bounded bool
	boundBy boundKind
	// calledN, returnedN, boundN and unknownN number the events (runState.n)
	// that began the call (its return, for an orphan), returned it,
	// bounded it and showed it may send requests this view cannot work
	// out: 0 for none yet. The plan (callPlan.at) reads them to judge a
	// replayed frame from the events replayed so far only.
	calledN, returnedN, boundN, unknownN int
}

// boundKind is the kind of event that bounded an open call
// (runState.bound).
type boundKind int

const (
	boundTick  boundKind = iota + 1 // a budget_tick of its own agent
	boundOther                      // an event of another agent
	boundEnd                        // the end of the attack stage
)

type agent struct {
	key       string // key of the raw name, as agentByName holds it
	Name      string // display name; agentByName is keyed by the raw name
	Short     string
	First     time.Time
	Last      time.Time
	Calls     []*toolCall
	Trimmed   int // earlier calls dropped to stay under maxAgentCalls
	nextCall  int
	Expanded  bool
	isPlanner bool
	keepAll   bool // never trim Calls (runState.keepAllCalls)
}

type verdict struct {
	Oracle  string
	Verdict string // classified: a known verdict or verdictUnknown
	Raw     string // rawVerdict of the value, shown when Verdict is unknown
	Detail  string
	Time    time.Time
}

type candidate struct {
	ID    string // key of the raw candidate ID; never displayed as is
	Num   int
	Class string
	Title string
	// Method and Route are the first candidate_submitted event's, raw
	// (runfs.RawRoute): runfs.CandidateRoute sanitises them, from the
	// same raw values report.html gives it. Never displayed as is.
	Method string
	Route  string
	// finalRoute is run.json's route for a confirmed candidate, which
	// carries its own method; route decides which one is shown.
	finalRoute string
	Agent      string
	Submitted  time.Time
	Verdicts   []verdict
	Final      string   // classified final verdict from run.json, "" to derive from Verdicts
	FinalRaw   string   // rawVerdict of run.json's value when Final is unknown
	Notes      []string // run.json notes for an unconfirmed candidate
	// submitted is set by the first candidate_submitted event, with rawID
	// its raw ID, cut to maxNoteText bytes: a note names it if run.json
	// does not list it (merge). Never displayed otherwise. fields is set
	// by the first such event, whose class, title, method, route, agent
	// and time the candidate keeps, as report.html keeps the first.
	fields    bool
	submitted bool
	rawID     string
	// settled is set by merge, once the last event is in: from then on
	// the candidate may show what run.json and pocs/ hold for it whether
	// or not a verdict event for it arrived (awaiting).
	settled bool
	// unlisted is set once a verdict event arrives for a candidate a
	// decoded run.json does not list: it shows as pending, never with the
	// events' verdict, until merge drops it (useFinal).
	unlisted bool
	// rawClass and rawTitle are the first candidate_submitted event's
	// class and title, raw, cut one byte past the cap grouping takes
	// (groupCut): grouping reads them (runfs.CandidateGroupID). Never
	// displayed.
	rawClass, rawTitle string
}

// runState is everything the TUI knows about a run, folded from events (and,
// in replay, from the run directory). It is owned by the Bubble Tea update
// loop and never touched from another goroutine.
type runState struct {
	// settled is set by merge: the run is over and every run-directory
	// note may show (model.held).
	settled bool
	// keepAllCalls keeps every tool call of every agent, past
	// maxAgentCalls: the state callWindows folds needs every call to
	// number the calls on a route.
	keepAllCalls bool
	stages       []*stage
	agents       []*agent
	agentByName  map[string]*agent
	cands        []*candidate
	candByID     map[string]*candidate
	usage        *events.Usage
	notes        []note
	first, last  time.Time
	runID        string
	unknown      int
	nextNum      int
	// lastInvoked is the agent of the latest invoke_agent event: the one
	// the engine is running, or was when the attack stage ended (heldUntil).
	lastInvoked *agent
	// final is run.json's verdicts once it has decoded (useFinal), nil
	// before: a live run before run.json is written, or no run directory.
	final map[string]finalVerdict
	// open holds the calls with neither a tool_returned event nor a bound
	// yet (bound), oldest first; Done ones are dropped as it is walked.
	open []*toolCall
	// n counts the events applied: in a replay, the frame's place in
	// events.jsonl.
	n int
}

// maxOpenCalls bounds runState.open in a view's state: past it the oldest
// open call is bounded there only by the end of the attack stage (bound
// walks the calls the view keeps then), so until that end its pane calls
// it running.
const maxOpenCalls = 4 * maxAgentCalls

// bound ends the window of each open call that e shows had finished: no
// tool_returned event came for it (ADK v2.9.2 sends none for a tool the
// agent does not have: internal/llminternal/base_flow.go:1628-1650 runs
// only the before-tool callbacks, which send execute_tool), so without a
// bound it would be taken to run until the end of the run. It ends at:
//
//   - a budget_tick of its own agent (boundTick): ADK makes the agent's
//     next model call only once every tool call of the turn has returned
//     (base_flow.go:984 and :1025; the barrier is platform.RunTasks,
//     platform/exec.go:68-95, waited on at base_flow.go:1796), and the
//     events seam sends a tick after a model call that returned a
//     response (internal/agent/events.go:35, an after-model callback). No
//     tick follows a model call that did not: a model error, the
//     contentless-response sentinel (on the chat-completions API the engine
//     uses, v2 366ac38 internal/agent/provider.go:136 and :144:
//     model/openaimodel/internal/completions/response.go:55), whose error
//     path skips the after-model callbacks (base_flow.go:1201-1209), a
//     call a plugin refused, as the budget does (:1163-1166), or one past
//     MaxLLMCalls (:1195). A missing tick only makes the bound later: the
//     next bound below, or none;
//   - any event of another agent (boundOther): the engine runs its agents
//     one at a time, each to its end (v2 366ac38 internal/agent/engine.go:243
//     the planner, then :259-287 each specialist, runAgent ranging over
//     r.Run at :385);
//   - the end of the attack stage (boundEnd), sent once the engine has
//     returned (internal/pipeline/run.go:228-236).
//
// An event with no time, or stamped before the call began, bounds nothing
// (toolCall.mayEnd).
func (s *runState) bound(e events.Event, a *agent, t time.Time) {
	if t.IsZero() {
		return
	}
	end := e.Kind == events.EventStageEnded && key(e.Stage) == key("attack")
	if len(s.open) == 0 && !end {
		return
	}
	kept := s.open[:0]
	for _, k := range s.open {
		if k.Done {
			continue
		}
		by := boundKind(0)
		switch {
		case end:
			by = boundEnd
		case a == nil:
		case k.ref.agent != a.key:
			by = boundOther
		case e.Kind == events.EventBudgetTick:
			by = boundTick
		}
		if by != 0 && k.mayEnd(t) {
			k.bound, k.bounded, k.boundBy, k.boundN = t, true, by, s.n
			continue
		}
		kept = append(kept, k)
	}
	clear(s.open[len(kept):])
	s.open = kept
	if end && !s.keepAllCalls {
		// A call dropped from open past maxOpenCalls: the stage's end
		// bounds it too.
		for _, ag := range s.agents {
			for _, k := range ag.Calls {
				if !k.Done && !k.bounded && k.mayEnd(t) {
					k.bound, k.bounded, k.boundBy, k.boundN = t, true, boundEnd, s.n
				}
			}
		}
	}
}

func newRunState() *runState {
	s := &runState{agentByName: map[string]*agent{}, candByID: map[string]*candidate{}}
	for _, n := range stageOrder {
		s.stages = append(s.stages, &stage{key: n, Name: n})
	}
	return s
}

func (s *runState) stageFor(name string) *stage {
	k := key(name)
	for _, st := range s.stages {
		if st.key == k {
			return st
		}
	}
	// A stage the engine does not have is shown as runfs.StageName shows
	// it, quoted and lowercased, so "CONFIRMED" cannot pass for a verdict.
	st := &stage{key: k, Name: runfs.StageName(name)}
	s.stages = append(s.stages, st)
	return st
}

// findStage returns the stage with the raw name name, or nil; unlike
// stageFor it never adds one.
func (s *runState) findStage(name string) *stage {
	k := key(name)
	for _, st := range s.stages {
		if st.key == k {
			return st
		}
	}
	return nil
}

// running returns the stage currently running, or nil.
func (s *runState) running() *stage {
	var cur *stage
	for _, st := range s.stages {
		if st.Status == statusRunning {
			cur = st
		}
	}
	return cur
}

func (s *runState) agentFor(name string, t time.Time) *agent {
	k := key(name)
	if a, ok := s.agentByName[k]; ok {
		return a
	}
	a := &agent{key: k, Name: word(name), First: t, Last: t, isPlanner: name == "planner", keepAll: s.keepAllCalls}
	s.agentByName[k] = a
	if a.isPlanner {
		s.agents = append([]*agent{a}, s.agents...)
	} else {
		s.agents = append(s.agents, a)
	}
	s.shortenAgents()
	return a
}

// shortenAgents derives display names: "exploit-injection-0" shows as
// "injection" unless another agent would show the same.
func (s *runState) shortenAgents() {
	count := map[string]int{}
	base := make([]string, len(s.agents))
	for i, a := range s.agents {
		b := strings.TrimPrefix(a.Name, "exploit-")
		if j := strings.LastIndexByte(b, '-'); j > 0 {
			if _, err := strconv.Atoi(b[j+1:]); err == nil {
				b = b[:j]
			}
		}
		base[i] = b
		count[b]++
	}
	for i, a := range s.agents {
		if count[base[i]] == 1 {
			a.Short = base[i]
		} else {
			a.Short = strings.TrimPrefix(a.Name, "exploit-")
		}
	}
}

// candidateFor is the candidate with the raw ID id, added if new.
func (s *runState) candidateFor(id string) *candidate {
	return s.candidateForKey(key(id))
}

// candidateForKey is the candidate whose key (key of its raw ID) is id,
// added if new. A key is not keyed again: for a long ID that would give a
// second, different key, and the artifacts, keyed once, would not match.
func (s *runState) candidateForKey(id string) *candidate {
	if c, ok := s.candByID[id]; ok {
		return c
	}
	s.nextNum++
	c := &candidate{ID: id, Num: s.nextNum}
	if j := strings.LastIndexByte(id, '-'); j > 0 {
		if n, err := strconv.Atoi(id[j+1:]); err == nil && n > 0 {
			c.Num = n
			if s.runID == "" {
				s.runID = cell(id[:j])
			}
		}
	}
	s.candByID[id] = c
	s.cands = append(s.cands, c)
	return c
}

// apply folds one event into the state. Every free-text field is sanitised
// here, before it is stored.
func (s *runState) apply(e events.Event) {
	s.n++
	t := e.Time
	if !t.IsZero() {
		if s.first.IsZero() || t.Before(s.first) {
			s.first = t
		}
		if t.After(s.last) {
			s.last = t
		}
	}
	var a *agent
	if e.Agent != "" {
		a = s.agentFor(e.Agent, t)
		if t.After(a.Last) {
			a.Last = t
		}
	}
	s.bound(e, a, t)
	switch e.Kind {
	case events.EventStageStarted:
		st := s.stageFor(e.Stage)
		st.Status, st.Start, st.End = statusRunning, t, time.Time{}
	case events.EventStageEnded:
		st := s.stageFor(e.Stage)
		st.Status, st.StatusText = stageStatus(e.Status)
		st.End = t
		if st.Start.IsZero() {
			st.Start = t
		}
		st.Detail = body(e.Detail)
	case events.EventAgentInvoked:
		// agentFor above registered it.
		if a != nil {
			s.lastInvoked = a
		}
	case events.EventToolCalled:
		if a == nil {
			a = s.agentFor("(unnamed)", t)
		}
		k := &toolCall{
			Agent: a.Name, Tool: cell(e.Tool), Method: runfs.RawRoute(e.Method), Route: runfs.RawRoute(e.Route),
			Args: callText(e.Detail), Called: t, cut: cutRaw(e.Method, e.Route),
		}
		k.keyFrom(e.Tool, e.Method, e.Route)
		k.begun(s.n)
		a.addCall(k)
		s.open = append(s.open, k)
		if over := len(s.open) - maxOpenCalls; over > 0 && !s.keepAllCalls {
			// The view only words such a call; matching (keepAllCalls)
			// keeps them all.
			s.open = append(s.open[:0], s.open[over:]...)
		}
	case events.EventToolReturned:
		if a == nil {
			a = s.agentFor("(unnamed)", t)
		}
		tool := cell(e.Tool)
		// An agent may run several calls of one turn at once and the
		// events carry no call ID: the return ends the latest open call
		// of its tool with its full method and route, else the latest
		// open call of its tool, which then is never matched.
		method, route := runfs.RawRoute(e.Method), runfs.RawRoute(e.Route)
		raw := rawKey(e.Method, e.Route)
		var call, byTool *toolCall
		for i := len(a.Calls) - 1; i >= 0 && call == nil; i-- {
			c := a.Calls[i]
			if c.Done || c.Tool != tool {
				continue
			}
			if byTool == nil {
				byTool = c
			}
			if c.raw == raw {
				call = c
			}
		}
		if call == nil {
			call = byTool
		}
		if call == nil {
			call = &toolCall{Agent: a.Name, Tool: tool, Method: method, Route: route, Called: t, orphan: true, cut: cutRaw(e.Method, e.Route)}
			call.keyFrom(e.Tool, e.Method, e.Route)
			call.begun(s.n)
			a.addCall(call)
		}
		if call.raw != raw {
			if call.why == whyNone {
				call.why = whyMismatch
			}
			// Either event may name the request that was sent: the plan
			// counts the call under the return's too.
			r := sentRequest(e.Tool, e.Method, e.Route)
			if r.why == whyNone || r.prefix {
				call.alt = &r
			}
			if !call.unknown && sendsUnknown(e.Tool, r) {
				call.unknown, call.unknownN = true, s.n
			}
		}
		call.Done, call.Returned, call.Status, call.Result = true, t, e.HTTPStatus, callText(e.Detail)
		call.returnedN = s.n
		call.errored = e.Detail != ""
		if call.Route == "" {
			call.Route = route
			call.cut = call.cut || cutRaw("", e.Route)
		}
		if call.Method == "" {
			call.Method = method
			call.cut = call.cut || cutRaw(e.Method, "")
		}
	case events.EventCandidateSubmitted:
		c := s.candidateFor(e.CandidateID)
		if !c.submitted && e.CandidateID != "" {
			c.submitted, c.rawID = true, e.CandidateID[:min(len(e.CandidateID), maxNoteText)]
		}
		// The first event's fields; a repeat does not replace them.
		if !c.fields {
			c.fields = true
			c.Class, c.Title, c.rawClass, c.rawTitle = cell(e.Class), cell(e.Title), groupCut(e.Class), groupCut(e.Title)
			c.Method, c.Route, c.Submitted = runfs.RawRoute(e.Method), runfs.RawRoute(e.Route), t
			if a != nil {
				c.Agent = a.Name
			}
		}
	case events.EventOracleVerdict:
		c := s.candidateFor(e.CandidateID)
		if c.Class == "" {
			c.Class = cell(e.Class)
		}
		c.Verdicts = append(c.Verdicts, verdict{
			Oracle: cell(e.Oracle), Verdict: classifyVerdict(e.Verdict), Raw: rawVerdict(e.Verdict),
			Detail: body(e.Detail), Time: t,
		})
		s.applyFinal(c)
	case events.EventBudgetTick:
		if e.Usage != nil {
			u := *e.Usage
			s.usage = &u
		}
	case events.EventGap, events.EventWarning:
		s.notes = append(s.notes, note{Stage: runfs.StageName(e.Stage), Kind: string(e.Kind), Text: body(e.Detail)})
	default:
		s.unknown++
	}
}

// useFinal makes a decoded run.json the source of every verdict shown from
// now on, also before merge: a replay calls it before its first event. A
// candidate shows a verdict only once one of its verdict events has
// arrived, as before, but that verdict is run.json's (applyFinal), so no
// frame shows CONFIRMED for an ID run.json does not confirm. Without a
// decoded run.json (missing, corrupt, or a live run that has not written
// it yet) it does nothing and the events' verdicts are shown.
func (s *runState) useFinal(a *artifacts) {
	if !a.finalOK {
		return
	}
	s.final = a.final
	for _, c := range s.cands {
		s.applyFinal(c)
	}
}

// applyFinal gives c, once any verdict event for it has arrived, its
// run.json verdict, or marks it unlisted (pending) when run.json does not
// list it. It does nothing before useFinal.
// useManifest shows, for a run directory with no events.jsonl, what
// run.json records of the run's course, as report.html shows it: the run's
// start and end (the header's elapsed time), each stage's status, start,
// end and detail, and the usage and budget. No event is made up and nothing
// is replayed. A value run.json lacks stays unset, so the view shows "—"
// for it: a zero time, or a stage with no status.
func (s *runState) useManifest(mf *runfs.RunManifest, u *events.Usage) {
	if u != nil {
		c := *u
		s.usage = &c
	}
	if mf == nil {
		return
	}
	s.first, s.last = mf.Started, mf.Ended
	// Each manifest entry is a row of its own, in the manifest's order, as
	// report.html and a plain view list them: a stage the manifest lists
	// twice, which the engine never writes, shows twice, never merged into
	// one. An engine stage it does not list follows them, as "—".
	seen := map[*stage]bool{}
	var rows []*stage
	for _, r := range mf.Stages {
		st := s.stageFor(string(r.Stage))
		if seen[st] {
			st = &stage{key: st.key, Name: st.Name}
		}
		seen[st] = true
		rows = append(rows, st)
		st.Start, st.End, st.Detail = r.Started, r.Ended, body(r.Detail)
		switch raw := string(r.Status); raw {
		case "":
			st.Status, st.StatusText = statusQueued, ""
		case statusComplete, statusPartial, statusFailed:
			st.Status, st.StatusText = raw, ""
		default:
			// "pending", the engine's word for a stage that never ran, as
			// report.html shows it; anything else quoted (runfs.StatusName).
			st.Status, st.StatusText = statusOther, runfs.StatusName(raw)
		}
	}
	for _, st := range s.stages {
		if !seen[st] {
			rows = append(rows, st)
		}
	}
	s.stages = rows
}

func (s *runState) applyFinal(c *candidate) {
	if s.final == nil || len(c.Verdicts) == 0 {
		return
	}
	if f, ok := s.final[c.ID]; ok {
		c.Final, c.FinalRaw, c.Notes = f.Verdict, f.Raw, f.Notes
		return
	}
	c.unlisted = true
}

// awaiting reports whether c waits for its verdict: no oracle_verdict
// event for it has arrived and the run is not over (settled). A replay
// reads run.json and pocs/ before its first event, and they were written
// after the confirm stage; until the replay reaches c's verdict event,
// nothing from them is shown for c (pocsShown), so no frame shows what
// the run had not yet done.
func (c *candidate) awaiting() bool { return !c.settled && len(c.Verdicts) == 0 }

// verdictOf is a candidate's verdict: run.json's when known, otherwise the
// strongest the oracle_verdict events carry (confirmed, then error, then
// not_evaluated, then unconfirmed, matching how the engine settles them;
// verdictUnknown only when no event carried a known verdict). "" means no
// oracle has reported yet, or (unlisted) that a decoded run.json does not
// list the candidate, which never shows the events' verdict. Every value
// it returns was classified on the raw string.
func (c *candidate) verdictOf() string {
	if c.Final != "" {
		return c.Final
	}
	if c.unlisted {
		return ""
	}
	rank := map[string]int{verdictConfirmed: 4, verdictError: 3, verdictNotEvaluated: 2, verdictUnconfirmed: 1}
	best, br := "", 0
	for _, v := range c.Verdicts {
		if r := rank[v.Verdict]; r > br {
			best, br = v.Verdict, r
		} else if r == 0 && br == 0 {
			best = verdictUnknown
		}
	}
	return best
}

// rawOf is the raw value behind an unknown verdict, quoted, or "".
func (c *candidate) rawOf() string {
	if c.verdictOf() != verdictUnknown {
		return ""
	}
	if c.Final == verdictUnknown {
		return c.FinalRaw
	}
	if d := c.deciding(); d != nil {
		return d.Raw
	}
	return ""
}

// oracleOf is the confirming oracle shown under PROVEN BY, by the rule
// every view shares (runfs.ConfirmingOracle): for a candidate whose shown
// verdict is confirmed (run.json's, once decoded), the kind its pocs file
// names, else the oracle of its last verdict event, if that event is
// itself confirmed, as report.html reads the last. why says which case
// left it "". The pocs kind needs no pocsShown check: it is used only for
// a shown verdict of confirmed, which is when pocsShown allows the file.
func (c *candidate) oracleOf(a *artifacts) (string, runfs.NoOracle) {
	kind := a.pocKind[c.ID]
	var ev *runfs.VerdictEvent
	if n := len(c.Verdicts); n > 0 {
		ev = &runfs.VerdictEvent{Verdict: c.Verdicts[n-1].Verdict, Oracle: c.Verdicts[n-1].Oracle}
	}
	return runfs.ConfirmingOracle(c.verdictOf() == verdictConfirmed, kind, ev)
}

// detailOf is the candidate's DETAIL, by the rule report.html's "Why"
// shares (runfs.ConfirmingDetail): for a confirmed candidate whose pocs file
// the pane may use (pocsShown), the description of the evidence item its
// PROVEN BY names, which the oracle wrote; else the detail of the verdict
// event that explains its verdict (deciding). pocsShown needs no test of
// the verdict beside it: it holds only for a shown verdict of confirmed
// (run.json's, once decoded: useFinal).
// It is one field, as "Why" is: a line break in the text shows as ␤ in
// both (sanitize.Line), never as a break or a space.
func (c *candidate) detailOf(a *artifacts) string {
	if a.pocsShown(c) {
		if d := a.pocDetail[c.ID]; d != "" {
			return sanitize.Line(d)
		}
	}
	if d := c.deciding(); d != nil {
		return sanitize.Line(d.Detail)
	}
	return ""
}

// route is the candidate's route and its source, by the order report.html
// shares (runfs.CandidateRoute): its candidate_submitted event's, else
// run.json's, else, for a candidate whose pocs file the pane may use
// (pocsShown, which only a confirmed one's is), its PoC request's. The
// table shows one from the PoC as its path alone, faint; the evidence pane
// gives its method and says where it came from.
func (c *candidate) route(a *artifacts) (method, target string, from runfs.RouteFrom) {
	p := a.pocRoute[c.ID]
	return runfs.CandidateRoute(c.Method, c.Route, c.finalRoute, a.pocsShown(c), p[0], p[1])
}

// routeShown is the method and target the table lays out (displayRoute):
// a route from the PoC request without its method.
func (c *candidate) routeShown(a *artifacts) (method, target string) {
	m, t, from := c.route(a)
	if from == runfs.RouteFromPoC {
		m = ""
	}
	return m, t
}

// routeWords is the route as the filter matches it: method and target,
// whatever its source.
func routeWords(c *candidate, a *artifacts) string {
	m, t, _ := c.route(a)
	return strings.TrimSpace(m + " " + t)
}

// oracleName is oracleOf's oracle alone.
func (c *candidate) oracleName(a *artifacts) string {
	o, _ := c.oracleOf(a)
	return o
}

// deciding returns the verdict event that explains the candidate's verdict.
func (c *candidate) deciding() *verdict {
	want := c.verdictOf()
	for i := len(c.Verdicts) - 1; i >= 0; i-- {
		if c.Verdicts[i].Verdict == want {
			return &c.Verdicts[i]
		}
	}
	if n := len(c.Verdicts); n > 0 {
		return &c.Verdicts[n-1]
	}
	return nil
}

// addCall appends a call, dropping the oldest past maxAgentCalls.
func (a *agent) addCall(k *toolCall) {
	a.nextCall++
	k.ID = a.nextCall
	k.ref = callRef{a.key, k.ID}
	a.Calls = append(a.Calls, k)
	if over := len(a.Calls) - maxAgentCalls; over > 0 && !a.keepAll {
		clear(a.Calls[:over])
		a.Calls = append(a.Calls[:0], a.Calls[over:]...)
		a.Trimmed += over
	}
}

// callCount is every tool call the agent made, including trimmed ones. It
// counts execute_tool events, not model calls: the TOOLS column and the
// TOOL CALLS row say so.
func (a *agent) callCount() int { return a.Trimmed + len(a.Calls) }

// heldUntil is when the agent invoked last stopped working, or the zero
// time if no attack stage is on record. The engine runs its agents one
// at a time and sends no event when one finishes, so the agent it invoked
// last was at work until the attack stage ended or, while that stage runs,
// still is (now). An agent waiting on its first model reply sends nothing
// at all: without this its span would read 0:00 however long it ran.
func (s *runState) heldUntil(now time.Time) time.Time {
	a := s.lastInvoked
	st := s.findStage("attack")
	if a == nil || st == nil || st.Start.IsZero() {
		return time.Time{}
	}
	end := st.End
	if end.IsZero() {
		if st.Status != statusRunning {
			return time.Time{}
		}
		end = now
	}
	return end
}

// span is how long an agent was active: from its first event to its last,
// and for the agent invoked last on to heldUntil. The planner's is its own
// events' alone, though it heads the agent tree: the engine runs the
// planner once, to write the plan, and then runs each specialist itself,
// one per plan item, with the planner no longer at work (the design's
// serial dispatch), so a span stretched over its specialists would claim
// time it did not run.
//
// ok is false when the span is longer than runfs.MaxSpan, which only a
// corrupt or crafted time gives: a view then shows "—" and draws no bar.
func (s *runState) span(a *agent, now time.Time) (d time.Duration, ok bool) {
	end := a.Last
	if a == s.lastInvoked {
		if h := s.heldUntil(now); h.After(end) {
			end = h
		}
	}
	if a.First.IsZero() || end.Before(a.First) {
		return 0, true
	}
	return runfs.Span(a.First, end)
}
