package core

import (
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// recSink records what it receives.
type recSink struct {
	mu  sync.Mutex
	got []Event
}

func (s *recSink) Emit(ev Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, ev)
}

func (s *recSink) events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.got...)
}

func TestEmitterSeqOrderAndSinkCopy(t *testing.T) {
	sink := &recSink{}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := NewEmitter(sink, func() time.Time { return clock })
	for _, k := range []EventKind{EventStageStarted, EventGap, EventStageEnded} {
		e.Emit(Event{Kind: k, Seq: 99, Stage: "recon"}) // a caller's Seq is ignored
	}
	e.Close()

	rec := e.Events()
	if len(rec) != 3 {
		t.Fatalf("recorded %d events, want 3", len(rec))
	}
	for i, ev := range rec {
		if ev.Seq != uint64(i+1) {
			t.Errorf("event %d: seq = %d, want %d", i, ev.Seq, i+1)
		}
		if !ev.Time.Equal(clock) {
			t.Errorf("event %d: time = %v, want the emitter clock", i, ev.Time)
		}
	}
	got := sink.events()
	if len(got) != 3 {
		t.Fatalf("sink got %d events, want 3", len(got))
	}
	for i := range got {
		if got[i].Seq != rec[i].Seq || got[i].Kind != rec[i].Kind {
			t.Errorf("sink event %d = %+v, want %+v", i, got[i], rec[i])
		}
	}
}

func TestEmitterTruncatesFreeText(t *testing.T) {
	e := NewEmitter(nil, nil)
	long := strings.Repeat("é", MaxEventDetail) // 2 bytes per rune
	e.Emit(Event{Kind: EventWarning, Detail: long, Title: long, Route: long})
	ev := e.Events()[0]
	for name, v := range map[string]string{"detail": ev.Detail, "title": ev.Title, "route": ev.Route} {
		if len(v) > MaxEventDetail {
			t.Errorf("%s: %d bytes, want <= %d", name, len(v), MaxEventDetail)
		}
		if !utf8.ValidString(v) {
			t.Errorf("%s: truncation split a rune", name)
		}
	}
	short := "ok"
	e.Emit(Event{Kind: EventWarning, Detail: short})
	if got := e.Events()[1].Detail; got != short {
		t.Errorf("short detail = %q, want unchanged %q", got, short)
	}
}

func TestEmitterUsageIsCopied(t *testing.T) {
	e := NewEmitter(nil, nil)
	u := Usage{USD: 1, LLMCalls: 2}
	e.Emit(Event{Kind: EventBudgetTick, Usage: &u})
	u.USD = 99
	got := e.Events()
	if got[0].Usage.USD != 1 {
		t.Fatalf("recorded usage aliases the caller's value: usd = %v", got[0].Usage.USD)
	}
	got[0].Usage.USD = 42
	if e.Events()[0].Usage.USD != 1 {
		t.Fatalf("Events() returned an alias of the record")
	}
}

// panicSink panics on every event.
type panicSink struct{}

func (panicSink) Emit(Event) { panic("sink bug") }

func TestEmitterRecoversSinkPanic(t *testing.T) {
	e := NewEmitter(panicSink{}, nil)
	e.Emit(Event{Kind: EventStageStarted})
	e.Emit(Event{Kind: EventStageEnded})
	e.Close()
	rec := e.Events()
	if len(rec) != 3 {
		t.Fatalf("recorded %d events, want the 2 emitted plus a panic warning", len(rec))
	}
	if rec[2].Kind != EventWarning || !strings.Contains(rec[2].Detail, "panicked 2") {
		t.Errorf("last event = %+v, want a warning about 2 sink panics", rec[2])
	}
}

// blockSink blocks forever on the first event.
type blockSink struct{ release chan struct{} }

func (s blockSink) Emit(Event) { <-s.release }

func TestEmitterNeverWaitsOnABlockedSink(t *testing.T) {
	s := blockSink{release: make(chan struct{})}
	defer close(s.release)
	e := NewEmitter(s, nil)
	n := eventBuffer + 50
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range n {
			e.Emit(Event{Kind: EventToolCalled})
		}
		e.Close()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Emit or Close blocked on a sink that never returns")
	}
	rec := e.Events()
	if len(rec) != n+1 {
		t.Fatalf("recorded %d events, want %d plus a drop warning", len(rec), n)
	}
	if last := rec[len(rec)-1]; last.Kind != EventWarning || !strings.Contains(last.Detail, "missed") {
		t.Errorf("last event = %+v, want a dropped-events warning", last)
	}
}

func TestEmitterConcurrent(t *testing.T) {
	sink := &recSink{}
	e := NewEmitter(sink, nil)
	const workers, each = 8, 100
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range each {
				e.Emit(Event{Kind: EventToolCalled})
				_ = e.Events()
			}
		})
	}
	wg.Wait()
	e.Close()
	rec := e.Events()
	if len(rec) != workers*each {
		t.Fatalf("recorded %d events, want %d", len(rec), workers*each)
	}
	for i, ev := range rec {
		if ev.Seq != uint64(i+1) {
			t.Fatalf("event %d: seq = %d, want %d (gap or reorder)", i, ev.Seq, i+1)
		}
	}
	got := sink.events()
	for i := 1; i < len(got); i++ {
		if got[i].Seq <= got[i-1].Seq {
			t.Fatalf("sink saw seq %d after %d: out of order", got[i].Seq, got[i-1].Seq)
		}
	}
}

func TestEmitterNilSafe(t *testing.T) {
	var e *Emitter
	e.Emit(Event{Kind: EventGap})
	if e.Events() != nil {
		t.Error("nil emitter returned events")
	}
	e.Close()
	NopSink{}.Emit(Event{})
}
