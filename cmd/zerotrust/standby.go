package main

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
)

// standbyCap bounds the events a standby holds that the tui has not shown.
// It only has to cover the tui's own backlog, so it is reached only if the
// tui stops drawing for a long stretch; older events go first, counted.
const standbyCap = 4096

// standby is the plain fallback for the tui, subscribed to the bus before
// the engine starts. While the tui shows the run it keeps the events the tui
// has not folded into its view yet (by Seq, which tui.Options.Shown
// reports). If the tui leaves before the run ends, takeOver prints one line
// saying how far the tui got, then those events, then every later one, each
// at most once.
//
// That is a bound on what the switch can do, not a promise the operator saw
// every event: the tui's alternate screen takes everything it drew with it
// when it leaves, Shown can run a frame ahead of what was actually drawn,
// and an event the tui dropped below a later Shown is not reprinted (the
// takeover marks the output incomplete when the tui reports drops). The
// takeover line points at events.jsonl, which has every event.
type standby struct {
	shown   atomic.Uint64 // highest Seq the tui showed
	dropped atomic.Bool   // the tui reported dropping events (tui.Options.Dropped)

	mu       sync.Mutex
	buf      []events.Event
	lost     int
	renderer *plain.Renderer // nil while the tui owns the display
}

// setShown records the tui's progress (tui.Options.Shown).
func (s *standby) setShown(seq uint64) { s.shown.Store(seq) }

// setDropped records that the tui dropped events (tui.Options.Dropped).
func (s *standby) setDropped() { s.dropped.Store(true) }

// unseen reports whether the tui has not shown e. An event without a Seq
// cannot be placed, so it counts as unseen: printing it twice beats losing it.
func (s *standby) unseen(e events.Event) bool { return e.Seq == 0 || e.Seq > s.shown.Load() }

// handle is the bus subscriber.
func (s *standby) handle(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.renderer != nil {
		// shown is frozen once the tui has left; a late delivery of an
		// event it showed is not printed again.
		if s.unseen(e) {
			s.renderer.Handle(e)
		}
		return
	}
	if !s.unseen(e) {
		return
	}
	if len(s.buf) >= standbyCap {
		keep := s.buf[:0]
		for _, b := range s.buf {
			if s.unseen(b) {
				keep = append(keep, b)
			}
		}
		clear(s.buf[len(keep):])
		s.buf = keep
		if over := len(s.buf) - standbyCap + 1; over > 0 {
			s.lost += over
			s.buf = append(s.buf[:0], s.buf[over:]...)
		}
	}
	s.buf = append(s.buf, e)
}

// takeOver makes r the display: it prints the takeover line, then the held
// events the tui did not show, in order, then every later event as it
// arrives. It returns how many events were dropped from the hold (dropped is
// the subscription's own count of events its queue could not take); a drop
// in the hold may still be an event the tui had shown. If the tui reported
// drops of its own, r is marked incomplete.
func (s *standby) takeOver(r *plain.Renderer, dropped uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	tuiDropped := s.dropped.Load()
	if tuiDropped {
		r.Incomplete()
	}
	r.Notice("tui", takeoverText(s.shown.Load(), tuiDropped))
	for _, e := range s.buf {
		if s.unseen(e) {
			r.Handle(e)
		}
	}
	s.buf = nil
	s.renderer = r
	return s.lost + int(dropped) //nolint:gosec // a drop count fits in an int
}

// takeoverText is the plain line that marks where the tui stopped: what it
// drew left with its screen, so the line says how far it got and where the
// whole run is.
func takeoverText(shown uint64, tuiDropped bool) string {
	var b strings.Builder
	if shown == 0 {
		b.WriteString("stopped before showing any event")
	} else {
		fmt.Fprintf(&b, "stopped; events up to #%d were shown there", shown)
	}
	if tuiDropped {
		b.WriteString(", some of them dropped")
	}
	b.WriteString("; events.jsonl has every event")
	return b.String()
}
