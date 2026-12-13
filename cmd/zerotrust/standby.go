package main

import (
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
// reports). If the tui leaves before the run ends, takeOver prints those
// events and then every later one, so the switch to plain output loses
// nothing between the tui's last frame and the plain renderer's first line.
type standby struct {
	shown atomic.Uint64 // highest Seq the tui showed

	mu       sync.Mutex
	buf      []events.Event
	lost     int
	renderer *plain.Renderer // nil while the tui owns the display
}

// setShown records the tui's progress (tui.Options.Shown).
func (s *standby) setShown(seq uint64) { s.shown.Store(seq) }

// unseen reports whether the tui has not shown e. An event without a Seq
// cannot be placed, so it counts as unseen: printing it twice beats losing it.
func (s *standby) unseen(e events.Event) bool { return e.Seq == 0 || e.Seq > s.shown.Load() }

// handle is the bus subscriber.
func (s *standby) handle(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.renderer != nil {
		s.renderer.Handle(e)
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

// takeOver makes r the display: it prints the held events the tui did not
// show, in order, then every later event as it arrives. It returns how many
// events were dropped from the hold (dropped is the subscription's own count
// of events its queue could not take).
func (s *standby) takeOver(r *plain.Renderer, dropped uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.buf {
		if s.unseen(e) {
			r.Handle(e)
		}
	}
	s.buf = nil
	s.renderer = r
	return s.lost + int(dropped) //nolint:gosec // a drop count fits in an int
}
