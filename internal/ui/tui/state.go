package tui

import (
	"strconv"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// stageOrder is the engine's canonical stage order (core's stageOrder). A
// stage the engine reports that is not listed here is appended after it.
var stageOrder = []string{"sandbox", "recon", "oracle", "attack", "confirm", "teardown", "report"}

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

// Stage statuses as the TUI tracks them. The engine reports complete,
// partial or failed on stage_ended; anything else it sends is kept as a
// sanitised word.
const (
	statusQueued   = ""
	statusRunning  = "running"
	statusComplete = "complete"
	statusPartial  = "partial"
	statusFailed   = "failed"
)

// Verdicts as written by the engine.
const (
	verdictConfirmed    = "confirmed"
	verdictUnconfirmed  = "unconfirmed"
	verdictError        = "error"
	verdictNotEvaluated = "not_evaluated"
)

type stage struct {
	Name       string
	Status     string
	Start, End time.Time
	Detail     string
}

// note is a gap, a warning, or a problem the TUI itself hit (an unreadable
// run-directory file, dropped events). Notes are never hidden.
type note struct {
	Stage string
	Kind  string // gap | warning | display
	Text  string
}

type toolCall struct {
	ID                         int // per agent, increasing; stable across trimming
	Agent, Tool, Method, Route string
	Args                       string // execute_tool detail (agent-supplied)
	Status                     int    // HTTP status on tool_returned, 0 if none
	Result                     string // tool_returned detail (untrusted)
	Called, Returned           time.Time
	Done                       bool
}

type agent struct {
	Name       string
	Short      string
	First      time.Time
	Last       time.Time
	Calls      []*toolCall
	Trimmed    int // earlier calls dropped to stay under maxAgentCalls
	nextCall   int
	Expanded   bool
	isPlanner  bool
	lastActive time.Time // latest event of this agent or, for the planner, of any agent
}

type verdict struct {
	Oracle, Verdict, Detail string
	Time                    time.Time
}

type candidate struct {
	ID        string
	Num       int
	Class     string
	Title     string
	Method    string
	Route     string
	Agent     string
	Submitted time.Time
	Verdicts  []verdict
	Final     string   // final verdict from run.json, "" to derive from Verdicts
	Notes     []string // run.json notes for an unconfirmed candidate
	Call      *toolCall
}

// runState is everything the TUI knows about a run, folded from events (and,
// in replay, from the run directory). It is owned by the Bubble Tea update
// loop and never touched from another goroutine.
type runState struct {
	stages      []*stage
	agents      []*agent
	agentByName map[string]*agent
	cands       []*candidate
	candByID    map[string]*candidate
	usage       *events.Usage
	notes       []note
	first, last time.Time
	runID       string
	unknown     int
	nextNum     int
}

func newRunState() *runState {
	s := &runState{agentByName: map[string]*agent{}, candByID: map[string]*candidate{}}
	for _, n := range stageOrder {
		s.stages = append(s.stages, &stage{Name: n})
	}
	return s
}

func (s *runState) stageFor(name string) *stage {
	name = cell(name)
	for _, st := range s.stages {
		if st.Name == name {
			return st
		}
	}
	st := &stage{Name: name}
	s.stages = append(s.stages, st)
	return st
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
	name = cell(name)
	if a, ok := s.agentByName[name]; ok {
		return a
	}
	a := &agent{Name: name, First: t, Last: t, lastActive: t, isPlanner: name == "planner"}
	s.agentByName[name] = a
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

func (s *runState) candidateFor(id string) *candidate {
	id = cell(id)
	if c, ok := s.candByID[id]; ok {
		return c
	}
	s.nextNum++
	c := &candidate{ID: id, Num: s.nextNum}
	if j := strings.LastIndexByte(id, '-'); j > 0 {
		if n, err := strconv.Atoi(id[j+1:]); err == nil && n > 0 {
			c.Num = n
			if s.runID == "" {
				s.runID = id[:j]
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
		if t.After(a.lastActive) {
			a.lastActive = t
		}
		if p := s.agentByName["planner"]; p != nil && t.After(p.lastActive) {
			p.lastActive = t // the planner's span covers its specialists
		}
	}
	switch e.Kind {
	case events.EventStageStarted:
		st := s.stageFor(e.Stage)
		st.Status, st.Start, st.End = statusRunning, t, time.Time{}
	case events.EventStageEnded:
		st := s.stageFor(e.Stage)
		st.Status = cell(e.Status)
		if st.Status == "" {
			st.Status = statusComplete
		}
		st.End = t
		if st.Start.IsZero() {
			st.Start = t
		}
		st.Detail = body(e.Detail)
	case events.EventAgentInvoked:
		// agentFor above registered it.
	case events.EventToolCalled:
		if a == nil {
			a = s.agentFor("(unnamed)", t)
		}
		a.addCall(&toolCall{
			Agent: a.Name, Tool: cell(e.Tool), Method: cell(e.Method), Route: cell(e.Route),
			Args: callText(e.Detail), Called: t,
		})
	case events.EventToolReturned:
		if a == nil {
			a = s.agentFor("(unnamed)", t)
		}
		tool := cell(e.Tool)
		var call *toolCall
		for i := len(a.Calls) - 1; i >= 0; i-- {
			if c := a.Calls[i]; !c.Done && c.Tool == tool {
				call = c
				break
			}
		}
		if call == nil {
			call = &toolCall{Agent: a.Name, Tool: tool, Method: cell(e.Method), Route: cell(e.Route), Called: t}
			a.addCall(call)
		}
		call.Done, call.Returned, call.Status, call.Result = true, t, e.HTTPStatus, callText(e.Detail)
		if call.Route == "" {
			call.Route = cell(e.Route)
		}
		if call.Method == "" {
			call.Method = cell(e.Method)
		}
	case events.EventCandidateSubmitted:
		c := s.candidateFor(e.CandidateID)
		c.Class, c.Title = cell(e.Class), cell(e.Title)
		c.Method, c.Route, c.Submitted = cell(e.Method), cell(e.Route), t
		if a != nil {
			c.Agent = a.Name
			for i := len(a.Calls) - 1; i >= 0; i-- {
				if k := a.Calls[i]; k.Route != "" && k.Route == c.Route && k.Method == c.Method {
					c.Call = k
					break
				}
			}
		}
	case events.EventOracleVerdict:
		c := s.candidateFor(e.CandidateID)
		if c.Class == "" {
			c.Class = cell(e.Class)
		}
		c.Verdicts = append(c.Verdicts, verdict{Oracle: cell(e.Oracle), Verdict: cell(e.Verdict), Detail: body(e.Detail), Time: t})
	case events.EventBudgetTick:
		if e.Usage != nil {
			u := *e.Usage
			s.usage = &u
		}
	case events.EventGap, events.EventWarning:
		s.notes = append(s.notes, note{Stage: cell(e.Stage), Kind: string(e.Kind), Text: body(e.Detail)})
	default:
		s.unknown++
	}
}

// verdictOf is a candidate's verdict: run.json's when known, otherwise the
// strongest the oracle_verdict events carry (confirmed, then error, then
// not_evaluated, then unconfirmed, matching how the engine settles them).
// "" means no oracle has reported yet.
func (c *candidate) verdictOf() string {
	if c.Final != "" {
		return c.Final
	}
	rank := map[string]int{verdictConfirmed: 4, verdictError: 3, verdictNotEvaluated: 2, verdictUnconfirmed: 1}
	best, br := "", 0
	for _, v := range c.Verdicts {
		if r := rank[v.Verdict]; r > br {
			best, br = v.Verdict, r
		} else if r == 0 && br == 0 && v.Verdict != "" {
			best = v.Verdict // an unknown word is shown as is
		}
	}
	return best
}

// oracleOf is the deciding oracle: the one that confirmed, else the last that
// reported. "" if none named one.
func (c *candidate) oracleOf() string {
	for _, v := range c.Verdicts {
		if v.Verdict == verdictConfirmed && v.Oracle != "" {
			return v.Oracle
		}
	}
	for i := len(c.Verdicts) - 1; i >= 0; i-- {
		if c.Verdicts[i].Oracle != "" {
			return c.Verdicts[i].Oracle
		}
	}
	return ""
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
	a.Calls = append(a.Calls, k)
	if over := len(a.Calls) - maxAgentCalls; over > 0 {
		clear(a.Calls[:over])
		a.Calls = append(a.Calls[:0], a.Calls[over:]...)
		a.Trimmed += over
	}
}

// callCount is every call the agent made, including trimmed ones.
func (a *agent) callCount() int { return a.Trimmed + len(a.Calls) }

// span is how long an agent was active. The planner is the root of the agent
// tree, so its span runs to the last event of any agent.
func (a *agent) span() time.Duration {
	end := a.Last
	if a.isPlanner {
		end = a.lastActive
	}
	if a.First.IsZero() || end.Before(a.First) {
		return 0
	}
	return end.Sub(a.First)
}
