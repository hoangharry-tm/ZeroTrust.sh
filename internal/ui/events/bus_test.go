package events

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitDone(t *testing.T, s *Subscription) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("subscription did not finish")
	}
}

// collector is a subscriber that records what it receives.
type collector struct {
	mu   sync.Mutex
	seqs []uint64
}

func (c *collector) fn(e Event) {
	c.mu.Lock()
	c.seqs = append(c.seqs, e.Seq)
	c.mu.Unlock()
}

func (c *collector) got() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]uint64(nil), c.seqs...)
}

func TestBusDeliversInOrderToEverySubscriber(t *testing.T) {
	b := NewBus(256)
	var c1, c2 collector
	s1, s2 := b.Subscribe(c1.fn), b.Subscribe(c2.fn)
	for i := 1; i <= 200; i++ {
		b.Emit(Event{Seq: uint64(i), Kind: EventGap})
	}
	b.Close()
	waitDone(t, s1)
	waitDone(t, s2)
	for _, c := range []*collector{&c1, &c2} {
		got := c.got()
		if len(got) != 200 {
			t.Fatalf("got %d events, want 200", len(got))
		}
		for i, s := range got {
			if s != uint64(i+1) {
				t.Fatalf("event %d has seq %d: out of order", i, s)
			}
		}
	}
	if b.Dropped() != 0 || b.Panics() != 0 {
		t.Fatalf("dropped=%d panics=%d, want 0/0", b.Dropped(), b.Panics())
	}
}

func TestBusStalledSubscriberNeverBlocksEmit(t *testing.T) {
	const buffer, n = 8, 10_000
	b := NewBus(buffer)
	release := make(chan struct{})
	var stalledGot atomic.Int64
	stalled := b.Subscribe(func(Event) {
		<-release // stalls until the test lets it go
		stalledGot.Add(1)
	})
	var healthy collector
	hs := b.Subscribe(healthy.fn)

	emitted := make(chan struct{})
	go func() {
		for i := 1; i <= n; i++ {
			b.Emit(Event{Seq: uint64(i)})
		}
		close(emitted)
	}()
	select {
	case <-emitted:
	case <-time.After(5 * time.Second):
		t.Fatal("Emit blocked on a stalled subscriber")
	}

	// The stalled subscriber holds at most one event in its callback plus a
	// full queue; everything else was dropped for it alone.
	if d := stalled.Dropped(); d < n-buffer-1 {
		t.Fatalf("stalled subscriber dropped %d, want >= %d", d, n-buffer-1)
	}
	close(release)
	b.Close()
	waitDone(t, stalled)
	waitDone(t, hs)

	if got := uint64(stalledGot.Load()) + stalled.Dropped(); got != n {
		t.Fatalf("stalled: delivered+dropped = %d, want %d", got, n)
	}
	if got := uint64(len(healthy.got())) + hs.Dropped(); got != n {
		t.Fatalf("healthy: delivered+dropped = %d, want %d", got, n)
	}
	if b.Dropped() != stalled.Dropped()+hs.Dropped() {
		t.Fatalf("bus dropped %d != per-subscriber sum %d", b.Dropped(), stalled.Dropped()+hs.Dropped())
	}
}

func TestBusPanickingSubscriberIsContained(t *testing.T) {
	b := NewBus(64)
	var calls atomic.Int64
	bad := b.Subscribe(func(e Event) {
		calls.Add(1)
		if e.Seq%2 == 0 {
			panic("subscriber bug")
		}
	})
	var good collector
	gs := b.Subscribe(good.fn)

	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic escaped into Emit: %v", r)
			}
		}()
		for i := 1; i <= 10; i++ {
			b.Emit(Event{Seq: uint64(i)})
		}
	}()
	b.Close()
	waitDone(t, bad)
	waitDone(t, gs)

	if calls.Load() != 10 {
		t.Fatalf("panicking subscriber was called %d times, want 10 (delivery must continue)", calls.Load())
	}
	if bad.Panics() != 5 || b.Panics() != 5 {
		t.Fatalf("panics: sub=%d bus=%d, want 5/5", bad.Panics(), b.Panics())
	}
	if len(good.got()) != 10 {
		t.Fatalf("healthy subscriber got %d, want 10", len(good.got()))
	}
}

func TestBusCloseAndUnsubscribe(t *testing.T) {
	b := NewBus(0) // default buffer
	var c collector
	s := b.Subscribe(c.fn)
	b.Emit(Event{Seq: 1})
	s.Unsubscribe()
	s.Unsubscribe() // idempotent
	waitDone(t, s)
	b.Emit(Event{Seq: 2}) // no subscribers: nothing to do
	if got := c.got(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("after unsubscribe got %v, want [1]", got)
	}

	b.Close()
	b.Close() // idempotent
	b.Emit(Event{Seq: 3})
	late := b.Subscribe(func(Event) { t.Error("closed bus delivered an event") })
	waitDone(t, late)
	b.Emit(Event{Seq: 4})
}

func TestNilBusEmitIsNoop(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Emit on a nil *Bus panicked: %v", r)
		}
	}()
	var b *Bus
	var sink EventSink = b
	sink.Emit(Event{Seq: 1})
}

func TestBusSubscribeNilPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Subscribe(nil) did not panic")
		}
	}()
	NewBus(1).Subscribe(nil)
}

func TestBusUsageIsCopiedPerSubscriber(t *testing.T) {
	b := NewBus(4)
	u := &Usage{PromptTokens: 10}
	var mu sync.Mutex
	var seen []int64
	mutate := func(e Event) {
		mu.Lock()
		seen = append(seen, e.Usage.PromptTokens)
		mu.Unlock()
		e.Usage.PromptTokens = 999
	}
	s1, s2 := b.Subscribe(mutate), b.Subscribe(mutate)
	b.Emit(Event{Kind: EventBudgetTick, Usage: u})
	b.Close()
	waitDone(t, s1)
	waitDone(t, s2)
	if u.PromptTokens != 10 {
		t.Fatalf("a subscriber mutated the emitter's Usage: %d", u.PromptTokens)
	}
	if len(seen) != 2 || seen[0] != 10 || seen[1] != 10 {
		t.Fatalf("subscribers saw %v, want [10 10]", seen)
	}
}

// TestBusConcurrent exercises Emit, Subscribe, Unsubscribe and Close from
// many goroutines at once; run under -race.
func TestBusConcurrent(t *testing.T) {
	b := NewBus(16)
	var wg sync.WaitGroup
	var delivered atomic.Int64
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				b.Emit(Event{Seq: uint64(i), Usage: &Usage{LLMCalls: int64(i)}})
			}
		}()
	}
	var subs []*Subscription
	var smu sync.Mutex
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				s := b.Subscribe(func(Event) { delivered.Add(1) })
				if i%2 == 0 {
					s.Unsubscribe()
				}
				smu.Lock()
				subs = append(subs, s)
				smu.Unlock()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		b.Close()
	}()
	wg.Wait()
	b.Close()
	for _, s := range subs {
		waitDone(t, s)
	}
}
