package events

import (
	"sync"
	"sync/atomic"
)

// DefaultBuffer is the per-subscriber queue length NewBus uses for buffer <= 0.
const DefaultBuffer = 1024

// Bus fans Events out to subscribers without ever blocking or panicking into
// the publisher. The engine calls Emit synchronously from its own goroutines;
// a slow, stalled or crashing subscriber must not be able to slow down, stall
// or crash a run.
//
// Each subscriber has its own bounded queue and its own delivery goroutine.
// Emit makes one non-blocking send per subscriber: when a queue is full the
// event is dropped for that subscriber only and counted, so a stalled TUI
// loses events but the run, and every other subscriber, does not notice.
// A subscriber's callback runs under recover(): a panic is counted and that
// event is skipped; delivery of later events continues.
//
// Emit is lock-free: it reads an immutable snapshot of the subscriber list.
// The zero Bus is not usable; construct one with NewBus.
type Bus struct {
	buffer  int
	subs    atomic.Pointer[[]*Subscription]
	mu      sync.Mutex // serialises Subscribe, Unsubscribe and Close
	closed  atomic.Bool
	dropped atomic.Uint64
	panics  atomic.Uint64
}

var _ EventSink = (*Bus)(nil)

// NewBus returns a Bus whose subscribers each queue up to buffer events
// (DefaultBuffer when buffer <= 0).
func NewBus(buffer int) *Bus {
	if buffer <= 0 {
		buffer = DefaultBuffer
	}
	b := &Bus{buffer: buffer}
	b.subs.Store(&[]*Subscription{})
	return b
}

// Emit offers e to every subscriber. It never blocks and never panics: an
// event a full queue cannot take is dropped and counted. Emit after Close,
// or on a nil *Bus, is a no-op.
func (b *Bus) Emit(e Event) {
	if b == nil {
		return
	}
	defer func() {
		if recover() != nil {
			b.panics.Add(1)
		}
	}()
	if b.closed.Load() {
		return
	}
	for _, s := range *b.subs.Load() {
		select {
		case s.ch <- clone(e):
		default:
			s.dropped.Add(1)
			b.dropped.Add(1)
		}
	}
}

// Subscribe registers fn to receive every event emitted from now on, in Emit
// order, on a goroutine owned by the Bus. fn must not call Emit on the same
// Bus re-entrantly if it relies on ordering. Subscribing to a closed Bus
// returns a Subscription that is already done. A nil fn is a programming
// error in the caller (never the engine) and panics.
func (b *Bus) Subscribe(fn func(Event)) *Subscription {
	if fn == nil {
		panic("events: Subscribe called with a nil func")
	}
	s := &Subscription{
		bus:  b,
		fn:   fn,
		ch:   make(chan Event, b.buffer),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed.Load() {
		s.signalStop()
		close(s.done)
		return s
	}
	old := *b.subs.Load()
	next := make([]*Subscription, len(old), len(old)+1)
	copy(next, old)
	next = append(next, s)
	b.subs.Store(&next)
	go s.run()
	return s
}

// Close stops the Bus accepting events and tells every subscriber to finish:
// each delivers what is already queued and then exits (watch Done). Close
// does not wait, so a stalled subscriber cannot hang the caller. It is
// idempotent.
func (b *Bus) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed.Swap(true) {
		return
	}
	for _, s := range *b.subs.Load() {
		s.signalStop()
	}
	b.subs.Store(&[]*Subscription{})
}

// Dropped is the number of deliveries dropped because a subscriber's queue
// was full, summed over all subscribers.
func (b *Bus) Dropped() uint64 { return b.dropped.Load() }

// Panics is the number of subscriber callback panics recovered (plus any
// recovered inside Emit itself, which would indicate a Bus bug).
func (b *Bus) Panics() uint64 { return b.panics.Load() }

func (b *Bus) remove(s *Subscription) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := *b.subs.Load()
	next := make([]*Subscription, 0, len(old))
	for _, o := range old {
		if o != s {
			next = append(next, o)
		}
	}
	b.subs.Store(&next)
}

// Subscription is one subscriber's queue and delivery goroutine.
type Subscription struct {
	bus      *Bus
	fn       func(Event)
	ch       chan Event
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
	dropped  atomic.Uint64
	panics   atomic.Uint64
}

// Done is closed once the subscriber has delivered everything it had queued
// when it was stopped (by Unsubscribe or Bus.Close) and its goroutine exited.
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Dropped is the number of events this subscriber missed to a full queue.
func (s *Subscription) Dropped() uint64 { return s.dropped.Load() }

// Panics is the number of times this subscriber's callback panicked.
func (s *Subscription) Panics() uint64 { return s.panics.Load() }

// Unsubscribe removes the subscriber from the Bus; it delivers what is
// already queued and then exits. It does not wait (watch Done) and is
// idempotent.
func (s *Subscription) Unsubscribe() {
	s.bus.remove(s)
	s.signalStop()
}

func (s *Subscription) signalStop() { s.stopOnce.Do(func() { close(s.stop) }) }

func (s *Subscription) run() {
	defer close(s.done)
	for {
		select {
		case e := <-s.ch:
			s.deliver(e)
		case <-s.stop:
			// An Emit that loaded the subscriber list before the stop may
			// still be sending; whatever is queued now is delivered, a
			// later send just lands in an unread buffer and is collected
			// with the Subscription.
			for {
				select {
				case e := <-s.ch:
					s.deliver(e)
				default:
					return
				}
			}
		}
	}
}

func (s *Subscription) deliver(e Event) {
	defer func() {
		if recover() != nil {
			s.panics.Add(1)
			s.bus.panics.Add(1)
		}
	}()
	s.fn(e)
}
