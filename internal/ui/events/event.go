// Package events is the application layer's side of the one-way events seam:
// the engine publishes Events, and the TUI, the plain renderer and the HTML
// report observe them. Nothing in this package, or in any consumer of it,
// sends anything back to the engine.
//
// It provides a non-blocking fan-out Bus (an EventSink the engine can call
// synchronously), a reader for runs/<id>/events.jsonl, and a replay helper
// that re-emits a recorded run with its original relative timing.
//
// Every free-text field of an Event (Route, Title, Detail, and in practice
// Tool and Agent too) may carry attacker- or model-influenced content.
// Consumers must pass them through internal/ui/sanitize before display and
// must never act on them.
package events

import "time"

// Event mirrors core.Event's wire format (the events contract v1: JSON tags
// are the frozen format of runs/<id>/events.jsonl). It is a separate struct
// only because the engine-side seam (internal/core/events.go) is not on this
// branch yet; when it lands this becomes `type Event = core.Event` (EventKind,
// its constants, Usage and EventSink likewise: the names match core's). Until
// then the JSON tags here must not drift from core's. For the same reason this
// package defines no methods on these types, only functions.
type Event struct {
	Seq         uint64    `json:"seq"` // monotonically increasing per run
	Time        time.Time `json:"time"`
	Kind        EventKind `json:"kind"`
	Stage       string    `json:"stage,omitempty"`       // sandbox|recon|oracle|attack|confirm|teardown|report
	Status      string    `json:"status,omitempty"`      // stage status on stage_ended: complete|partial|failed
	Agent       string    `json:"agent,omitempty"`       // "planner" or specialist name
	Tool        string    `json:"tool,omitempty"`        // tool name on execute_tool/tool_returned
	Method      string    `json:"method,omitempty"`      // HTTP method, when a tool made a request
	Route       string    `json:"route,omitempty"`       // path/URL the tool targeted (untrusted)
	HTTPStatus  int       `json:"http_status,omitempty"` // on tool_returned
	CandidateID string    `json:"candidate_id,omitempty"`
	Class       string    `json:"class,omitempty"`   // injection|xss|ssrf|authz|ssti
	Title       string    `json:"title,omitempty"`   // agent-written (untrusted)
	Oracle      string    `json:"oracle,omitempty"`  // canary|oob|browser|replay
	Verdict     string    `json:"verdict,omitempty"` // confirmed|unconfirmed|error|not_evaluated
	Detail      string    `json:"detail,omitempty"`  // truncated to <= 2 KiB; untrusted
	Usage       *Usage    `json:"usage,omitempty"`   // on budget_tick: copy, not a live pointer
}

// EventKind mirrors core.EventKind.
type EventKind string

// The event kinds of contract v1. invoke_agent and execute_tool are the
// OpenTelemetry GenAI span names.
const (
	EventStageStarted       EventKind = "stage_started"
	EventStageEnded         EventKind = "stage_ended"
	EventAgentInvoked       EventKind = "invoke_agent"
	EventToolCalled         EventKind = "execute_tool"
	EventToolReturned       EventKind = "tool_returned"
	EventCandidateSubmitted EventKind = "candidate_submitted"
	EventOracleVerdict      EventKind = "oracle_verdict"
	EventBudgetTick         EventKind = "budget_tick"
	EventGap                EventKind = "gap"
	EventWarning            EventKind = "warning"
)

// KnownKind reports whether k is a kind of contract v1. Readers keep events of
// unknown kinds (a newer engine may add some); renderers may skip them.
func KnownKind(k EventKind) bool {
	switch k {
	case EventStageStarted, EventStageEnded, EventAgentInvoked, EventToolCalled,
		EventToolReturned, EventCandidateSubmitted, EventOracleVerdict,
		EventBudgetTick, EventGap, EventWarning:
		return true
	}
	return false
}

// Usage mirrors core.Usage: a value copy of the budget counters at emit time.
type Usage struct {
	PromptTokens int64   `json:"prompt_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	LLMCalls     int64   `json:"llm_calls"`
	USD          float64 `json:"usd"`
	BudgetUSD    float64 `json:"budget_usd,omitempty"`
}

// EventSink mirrors core.EventSink: Emit must not block the caller or panic
// into it. *Bus implements it.
type EventSink interface{ Emit(Event) }

// clone returns e with its Usage copied, so no two holders share a pointer.
func clone(e Event) Event {
	if e.Usage != nil {
		u := *e.Usage
		e.Usage = &u
	}
	return e
}
