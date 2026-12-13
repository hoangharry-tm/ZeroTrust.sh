package core

import (
	"fmt"
	"sync"
	"time"
	"unicode/utf8"
)

// This file is the engine's one-way events seam. The engine publishes Events;
// an observer (a UI, a log shipper) consumes them through an EventSink;
// nothing flows back. No engine decision reads an Event: every event is built
// from a copy of a value the engine has already decided, after it decided it.

// EventKind names what an Event reports. The values are the wire format of
// runs/<id>/events.jsonl and are frozen for v1.
type EventKind string

// The event kinds.
const (
	EventStageStarted       EventKind = "stage_started"
	EventStageEnded         EventKind = "stage_ended"
	EventAgentInvoked       EventKind = "invoke_agent" // OTel GenAI span name
	EventToolCalled         EventKind = "execute_tool" // OTel GenAI span name
	EventToolReturned       EventKind = "tool_returned"
	EventCandidateSubmitted EventKind = "candidate_submitted"
	EventOracleVerdict      EventKind = "oracle_verdict"
	EventBudgetTick         EventKind = "budget_tick"
	EventGap                EventKind = "gap"
	EventWarning            EventKind = "warning"
)

// MaxEventDetail bounds an Event's free-text fields (Detail, Title, Route), in
// bytes. Longer values are cut at a UTF-8 boundary.
const MaxEventDetail = 2 << 10

// Event is an immutable value. It never holds pointers into engine state,
// never holds keys/credentials, and only carries data already destined for
// run.json or proxy.jsonl. Free-text fields may contain attacker-influenced
// content and MUST be treated as untrusted by every consumer.
type Event struct {
	Seq         uint64    `json:"seq"` // monotonically increasing per run
	Time        time.Time `json:"time"`
	Kind        EventKind `json:"kind"`
	Stage       string    `json:"stage,omitempty"`        // sandbox|recon|oracle|attack|confirm|teardown|report
	Status      string    `json:"status,omitempty"`       // stage status on stage_ended: complete|partial|failed
	Agent       string    `json:"agent,omitempty"`        // "planner" or specialist name
	Tool        string    `json:"tool,omitempty"`         // tool name on execute_tool/tool_returned
	Method      string    `json:"method,omitempty"`       // HTTP method, when a tool made a request
	Route       string    `json:"route,omitempty"`        // path/URL the tool targeted (untrusted)
	HTTPStatus  int       `json:"http_status,omitempty"`  // on tool_returned
	CandidateID string    `json:"candidate_id,omitempty"` // the candidate's run-unique ID
	Class       string    `json:"class,omitempty"`        // injection|xss|ssrf|authz|ssti
	Title       string    `json:"title,omitempty"`        // agent-written (untrusted)
	Oracle      string    `json:"oracle,omitempty"`       // canary|oob|browser|replay
	Verdict     string    `json:"verdict,omitempty"`      // confirmed|unconfirmed|error|not_evaluated
	Detail      string    `json:"detail,omitempty"`       // truncated to <= 2 KiB; untrusted
	Usage       *Usage    `json:"usage,omitempty"`        // on budget_tick: copy, not a live pointer
}

// Usage is a value copy of the budget counters at emit time.
type Usage struct {
	PromptTokens int64   `json:"prompt_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	LLMCalls     int64   `json:"llm_calls"`
	USD          float64 `json:"usd"`
	BudgetUSD    float64 `json:"budget_usd,omitempty"`
}

// EventSink receives a run's events. Emit must not block the caller and must
// not panic; the engine guards against both anyway (see Emitter), so a buggy
// sink can lose events but never stall or crash a run.
type EventSink interface{ Emit(Event) }

// NopSink discards every event.
type NopSink struct{}

// Emit discards ev.
func (NopSink) Emit(Event) {}

// eventBuffer bounds the events queued for a slow sink. When it is full, new
// events are dropped for the sink (and counted); the in-memory record that
// becomes events.jsonl is never affected.
const eventBuffer = 1024

// eventFlushTimeout bounds how long Close waits for the sink to take the
// events still queued. A sink that blocks forever costs the run at most this.
const eventFlushTimeout = time.Second

// Emitter is the engine side of the seam, one per run. It stamps each event
// with the next Seq and the time, keeps every event in memory (the run's
// events.jsonl), and forwards a copy to the sink without ever waiting on it:
// events go through a bounded queue to a single drain goroutine that calls
// the sink, recovering any panic. A full queue drops the event for the sink
// only, and the drop is recorded as a warning in the in-memory record.
//
// Emitter is safe for concurrent use, and its methods are safe on a nil
// *Emitter (they do nothing), so code under test may leave it unset.
type Emitter struct {
	mu      sync.Mutex
	now     func() time.Time
	seq     uint64
	events  []Event
	queue   chan Event // nil when there is no sink to feed
	closed  bool
	dropped uint64 // events the sink missed because the queue was full
	noted   uint64 // dropped count already recorded as a warning
	done    chan struct{}

	panicMu     sync.Mutex
	panicked    uint64 // sink panics recovered by the drain goroutine
	panicsNoted uint64 // panic count already recorded as a warning
}

// NewEmitter returns an Emitter that forwards to sink (nil or NopSink: none)
// and stamps events with now (nil: time.Now). Call Close when the run ends.
func NewEmitter(sink EventSink, now func() time.Time) *Emitter {
	if now == nil {
		now = time.Now
	}
	e := &Emitter{now: now, done: make(chan struct{})}
	switch sink.(type) {
	case nil, NopSink, *NopSink:
		close(e.done)
		return e
	}
	e.queue = make(chan Event, eventBuffer)
	go e.drain(sink)
	return e
}

// drain feeds the sink until the queue is closed.
func (e *Emitter) drain(sink EventSink) {
	defer close(e.done)
	for ev := range e.queue {
		e.deliver(sink, ev)
	}
}

// deliver calls sink.Emit, turning a panic into a counted, recorded warning.
func (e *Emitter) deliver(sink EventSink, ev Event) {
	defer func() {
		if recover() != nil {
			e.panicMu.Lock()
			e.panicked++
			e.panicMu.Unlock()
		}
	}()
	sink.Emit(ev)
}

// Emit stamps ev with the next Seq and the current time, truncates its
// free-text fields, records it, and offers it to the sink without blocking.
// Callers pass values, never pointers into engine state; Usage, if set, is
// copied.
func (e *Emitter) Emit(ev Event) {
	if e == nil {
		return
	}
	ev.Detail = truncateUTF8(ev.Detail, MaxEventDetail)
	ev.Title = truncateUTF8(ev.Title, MaxEventDetail)
	ev.Route = truncateUTF8(ev.Route, MaxEventDetail)
	if ev.Usage != nil {
		u := *ev.Usage
		ev.Usage = &u
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.record(ev)
}

// record appends ev under mu and offers it to the sink. The send happens under
// the lock so the sink sees events in Seq order; it never blocks.
func (e *Emitter) record(ev Event) {
	e.seq++
	ev.Seq = e.seq
	ev.Time = e.now()
	e.events = append(e.events, ev)
	if e.queue == nil || e.closed {
		return
	}
	if ev.Usage != nil {
		u := *ev.Usage // the sink's copy must not alias the record's
		ev.Usage = &u
	}
	select {
	case e.queue <- ev:
	default:
		e.dropped++
	}
}

// Events returns a copy of every event recorded so far, in Seq order. If the
// sink has missed events (a full queue) or panicked since the last call, a
// warning saying so is recorded first, so events.jsonl shows what the
// observer did not see.
func (e *Emitter) Events() []Event {
	if e == nil {
		return nil
	}
	e.panicMu.Lock()
	panicked := e.panicked
	e.panicMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dropped > e.noted {
		e.record(Event{Kind: EventWarning, Detail: fmt.Sprintf("event sink missed %d event(s): it did not keep up", e.dropped-e.noted)})
		e.noted = e.dropped
	}
	if panicked > e.panicsNoted {
		e.record(Event{Kind: EventWarning, Detail: fmt.Sprintf("event sink panicked %d time(s); the panics were recovered", panicked-e.panicsNoted)})
		e.panicsNoted = panicked
	}
	out := make([]Event, len(e.events))
	copy(out, e.events)
	for i := range out {
		if out[i].Usage != nil {
			u := *out[i].Usage
			out[i].Usage = &u
		}
	}
	return out
}

// Close stops forwarding to the sink and waits at most a second for the sink
// to take what is still queued; a sink that blocks is abandoned, not waited
// on. Events emitted after Close are still recorded. Close is idempotent; a
// repeated call returns at once.
func (e *Emitter) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return // already closed (and waited on) once
	}
	e.closed = true
	if e.queue != nil {
		close(e.queue)
	}
	e.mu.Unlock()
	t := time.NewTimer(eventFlushTimeout)
	defer t.Stop()
	select {
	case <-e.done:
	case <-t.C:
	}
}

// truncateUTF8 cuts s to at most n bytes without splitting a rune.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
