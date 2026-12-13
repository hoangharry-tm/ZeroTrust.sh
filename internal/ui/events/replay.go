package events

import (
	"context"
	"errors"
	"math"
	"time"
)

// ReplayOptions controls Replay.
type ReplayOptions struct {
	// Speed divides every gap between consecutive events: 1 is real time,
	// 10 is ten times faster, +Inf yields everything without waiting. It
	// must be > 0.
	Speed float64

	// MaxGap, when > 0, caps each (already scaled) wait, so a long model
	// call or a stalled stage does not freeze the replay.
	MaxGap time.Duration

	// wait is the clock, replaceable in tests. nil means a real timer.
	wait func(ctx context.Context, d time.Duration) error
}

// ErrBadSpeed reports a non-positive or NaN replay speed.
var ErrBadSpeed = errors.New("events: replay speed must be > 0")

// Replay calls yield for each event in order, waiting between consecutive
// events for their original time difference divided by opts.Speed. The first
// event is yielded at once. A negative or zero time difference (clock skew,
// identical timestamps) means no wait. Replay stops early, returning nil,
// when yield returns false, and returns ctx.Err() when ctx ends first.
func Replay(ctx context.Context, evs []Event, opts ReplayOptions, yield func(Event) bool) error {
	if math.IsNaN(opts.Speed) || opts.Speed <= 0 {
		return ErrBadSpeed
	}
	wait := opts.wait
	if wait == nil {
		wait = sleep
	}
	for i, e := range evs {
		if i > 0 {
			if d := scaledGap(evs[i-1].Time, e.Time, opts); d > 0 {
				if err := wait(ctx, d); err != nil {
					return err
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !yield(e) {
			return nil
		}
	}
	return nil
}

// scaledGap is the wait before an event at cur that follows one at prev.
func scaledGap(prev, cur time.Time, opts ReplayOptions) time.Duration {
	if prev.IsZero() || cur.IsZero() || math.IsInf(opts.Speed, 1) {
		return 0
	}
	gap := cur.Sub(prev)
	if gap <= 0 {
		return 0
	}
	f := float64(gap) / opts.Speed
	d := time.Duration(math.MaxInt64) // a tiny speed must not overflow into a negative wait
	if f < float64(math.MaxInt64) {
		d = time.Duration(f)
	}
	if opts.MaxGap > 0 && d > opts.MaxGap {
		d = opts.MaxGap
	}
	return d
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
