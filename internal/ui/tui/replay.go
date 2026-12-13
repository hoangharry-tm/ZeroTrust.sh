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
}

func newReplayCtl(speed float64) *replayCtl {
	return &replayCtl{speed: speed, kick: make(chan struct{}, 1)}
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
	c.paused = !c.paused
	c.mu.Unlock()
	c.wake()
}

// scale multiplies the speed by f, within bounds.
func (c *replayCtl) scale(f float64) {
	c.mu.Lock()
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
			if err := c.wait(ctx, e.Time.Sub(latest), maxGap); err != nil {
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
