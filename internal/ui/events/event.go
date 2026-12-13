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

import "github.com/hoangharry-tm/ZeroTrust.sh/internal/core"

// Event is core.Event: the events contract v1, whose JSON tags are the frozen
// wire format of runs/<id>/events.jsonl. The aliases below (EventKind, its
// constants, Usage, EventSink) keep one definition, in internal/core; this
// package only re-exports the names so consumers need not import core. The
// application layer may import core; core never imports internal/ui (depguard
// enforces that). Aliases cannot carry methods here, so this package defines
// only functions on these types.
type Event = core.Event

// EventKind is core.EventKind.
type EventKind = core.EventKind

// The event kinds of contract v1, re-exported from core. invoke_agent and
// execute_tool are the OpenTelemetry GenAI span names.
const (
	EventStageStarted       = core.EventStageStarted
	EventStageEnded         = core.EventStageEnded
	EventAgentInvoked       = core.EventAgentInvoked
	EventToolCalled         = core.EventToolCalled
	EventToolReturned       = core.EventToolReturned
	EventCandidateSubmitted = core.EventCandidateSubmitted
	EventOracleVerdict      = core.EventOracleVerdict
	EventBudgetTick         = core.EventBudgetTick
	EventGap                = core.EventGap
	EventWarning            = core.EventWarning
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

// Usage is core.Usage: a value copy of the budget counters at emit time.
type Usage = core.Usage

// EventSink is core.EventSink: Emit must not block the caller or panic into
// it. *Bus implements it.
type EventSink = core.EventSink

// clone returns e with its Usage copied, so no two holders share a pointer.
func clone(e Event) Event {
	if e.Usage != nil {
		u := *e.Usage
		e.Usage = &u
	}
	return e
}
