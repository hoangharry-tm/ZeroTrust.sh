package tui

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// Replay speed bounds for the < and > keys.
const (
	minSpeed = 1.0 / 16
	maxSpeed = 1024
)

// replayCtl is the replay's pause and speed, set from the update loop and
// read by the replay goroutine. Setters never block: they take a mutex and
// make a non-blocking send on kick to wake a pending wait.
type replayCtl struct {
	mu     sync.Mutex
	speed  float64
	paused bool
	kick   chan struct{}
	// The recorded time the replay has reached between two events, so the
	// clock moves while the replay waits, as a live run's does (position).
	// While gapOn, the replay waits from recorded time base, set at wall
	// time wall, for the event at next; the position runs at speed from
	// base and never passes next. A pause or a speed change rebases it.
	gapOn            bool
	base, next, wall time.Time
	nowFn            func() time.Time
}

func newReplayCtl(speed float64) *replayCtl {
	return &replayCtl{speed: speed, kick: make(chan struct{}, 1), nowFn: time.Now}
}

// position is the recorded time the replay has reached while it waits for
// its next event: ok is false when it is not waiting. It never passes the
// next event's time, and stands still while paused.
func (c *replayCtl) position() (t time.Time, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.positionLocked(c.nowFn())
}

func (c *replayCtl) positionLocked(now time.Time) (time.Time, bool) {
	if !c.gapOn {
		return time.Time{}, false
	}
	if c.paused {
		return c.base, true
	}
	p := c.base.Add(time.Duration(float64(now.Sub(c.wall)) * c.speed))
	if p.After(c.next) {
		p = c.next
	}
	return p, true
}

// rebaseLocked restarts the position's run from where it is now, before
// the speed or the pause state changes.
func (c *replayCtl) rebaseLocked() {
	now := c.nowFn()
	if p, ok := c.positionLocked(now); ok {
		c.base = p
	}
	c.wall = now
}

// gap marks the replay as waiting from recorded time from for the event at
// to (gapOn), or as not waiting when to is zero. gap(t, t) holds the
// position at t.
func (c *replayCtl) gap(from, to time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gapOn = !to.IsZero()
	c.base, c.next, c.wall = from, to, c.nowFn()
}

func (c *replayCtl) get() (speed float64, paused bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.speed, c.paused
}

func (c *replayCtl) wake() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *replayCtl) togglePause() {
	c.mu.Lock()
	c.rebaseLocked()
	c.paused = !c.paused
	c.mu.Unlock()
	c.wake()
}

// scale multiplies the speed by f, within bounds.
func (c *replayCtl) scale(f float64) {
	c.mu.Lock()
	c.rebaseLocked()
	c.speed = math.Max(minSpeed, math.Min(maxSpeed, c.speed*f))
	c.mu.Unlock()
	c.wake()
}

// replay yields evs in order with their recorded relative timing divided by
// the current speed, each wait capped at maxGap, honouring pause. Timing
// follows events.Replay: the wait before an event is how far it is ahead of
// the latest timestamp seen so far; zero times and backwards steps do not
// wait. It returns ctx.Err() if ctx ends first.
func (c *replayCtl) replay(ctx context.Context, evs []events.Event, maxGap time.Duration, yield func(events.Event)) error {
	var latest time.Time
	for _, e := range evs {
		if !latest.IsZero() && !e.Time.IsZero() && e.Time.After(latest) {
			c.gap(latest, e.Time)
			err := c.wait(ctx, e.Time.Sub(latest), maxGap)
			// The position stays at the event's time until the next gap
			// begins, never cleared: the view may draw a frame before it
			// applies the event, and that frame must not show an earlier
			// time than the last.
			c.gap(e.Time, e.Time)
			if err != nil {
				return err
			}
		}
		if e.Time.After(latest) {
			latest = e.Time
		}
		if err := c.hold(ctx); err != nil {
			return err
		}
		yield(e)
	}
	return nil
}

// hold blocks while the replay is paused, so pause also stops events that
// share a timestamp.
func (c *replayCtl) hold(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, paused := c.get(); !paused {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.kick:
		}
	}
}

// wait sleeps for gap of recorded time at the current speed, re-planning
// whenever the speed or the pause state changes.
func (c *replayCtl) wait(ctx context.Context, gap, maxGap time.Duration) error {
	remaining := float64(gap) // recorded nanoseconds still to wait
	budget := float64(maxGap) // real nanoseconds left under the cap
	if maxGap <= 0 {
		budget = math.Inf(1)
	}
	for remaining > 0 && budget > 0 {
		speed, paused := c.get()
		if paused {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-c.kick:
				continue
			}
		}
		d := math.Min(remaining/speed, budget)
		start := time.Now()
		t := time.NewTimer(time.Duration(d))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
			return nil
		case <-c.kick:
			t.Stop()
			used := float64(time.Since(start))
			remaining -= used * speed
			budget -= used
		}
	}
	return nil
}
