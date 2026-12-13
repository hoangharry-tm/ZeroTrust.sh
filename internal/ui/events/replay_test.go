package events

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func at(base time.Time, offsets ...time.Duration) []Event {
	evs := make([]Event, len(offsets))
	for i, o := range offsets {
		evs[i] = Event{Seq: uint64(i + 1), Time: base.Add(o)}
	}
	return evs
}

// fakeClock records requested waits without sleeping.
type fakeClock struct{ waits []time.Duration }

func (f *fakeClock) wait(_ context.Context, d time.Duration) error {
	f.waits = append(f.waits, d)
	return nil
}

func TestReplayTiming(t *testing.T) {
	base := time.Date(2026, 12, 12, 15, 30, 0, 0, time.UTC)
	evs := at(base, 0, time.Second, time.Second, 3*time.Second, 2*time.Second /* skew */, 2*time.Hour)
	tests := []struct {
		name string
		opts ReplayOptions
		want []time.Duration
	}{
		{"real time", ReplayOptions{Speed: 1}, []time.Duration{time.Second, 2 * time.Second, 2*time.Hour - 3*time.Second}},
		{"double speed", ReplayOptions{Speed: 2}, []time.Duration{500 * time.Millisecond, time.Second, time.Hour - 1500*time.Millisecond}},
		{"max gap", ReplayOptions{Speed: 2, MaxGap: 800 * time.Millisecond}, []time.Duration{500 * time.Millisecond, 800 * time.Millisecond, 800 * time.Millisecond}},
		{"instant", ReplayOptions{Speed: math.Inf(1)}, nil},
		{"tiny speed does not overflow", ReplayOptions{Speed: 1e-300, MaxGap: time.Minute}, []time.Duration{time.Minute, time.Minute, time.Minute}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clk := &fakeClock{}
			tt.opts.wait = clk.wait
			var got []uint64
			err := Replay(context.Background(), evs, tt.opts, func(e Event) bool {
				got = append(got, e.Seq)
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(evs) {
				t.Fatalf("yielded %d events, want %d", len(got), len(evs))
			}
			if len(clk.waits) != len(tt.want) {
				t.Fatalf("waits = %v, want %v", clk.waits, tt.want)
			}
			for i := range tt.want {
				if clk.waits[i] != tt.want[i] {
					t.Fatalf("waits = %v, want %v", clk.waits, tt.want)
				}
			}
		})
	}
}

// TestReplayClockStepsBack: a clock that jumps back an hour and then steps
// forward a second must not wait an hour; the gap is measured from the
// latest timestamp seen, and waiting resumes once the clock passes it.
func TestReplayClockStepsBack(t *testing.T) {
	base := time.Date(2026, 12, 12, 15, 30, 0, 0, time.UTC)
	evs := at(base, 0, 10*time.Second, -time.Hour, -time.Hour+time.Second, 12*time.Second)
	clk := &fakeClock{}
	n := 0
	err := Replay(context.Background(), evs, ReplayOptions{Speed: 1, wait: clk.wait}, func(Event) bool { n++; return true })
	if err != nil || n != len(evs) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	want := []time.Duration{10 * time.Second, 2 * time.Second}
	if len(clk.waits) != len(want) || clk.waits[0] != want[0] || clk.waits[1] != want[1] {
		t.Fatalf("waits = %v, want %v", clk.waits, want)
	}
}

func TestReplayZeroTimes(t *testing.T) {
	base := time.Date(2026, 12, 12, 15, 30, 0, 0, time.UTC)
	evs := []Event{{Time: base}, {}, {Time: base.Add(time.Second)}}
	clk := &fakeClock{}
	if err := Replay(context.Background(), evs, ReplayOptions{Speed: 1, wait: clk.wait}, func(Event) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if len(clk.waits) != 1 || clk.waits[0] != time.Second {
		t.Fatalf("waits = %v, want [1s]", clk.waits)
	}
}

func TestReplayBadSpeed(t *testing.T) {
	for _, s := range []float64{0, -1, math.NaN(), math.Inf(-1)} {
		err := Replay(context.Background(), nil, ReplayOptions{Speed: s}, func(Event) bool { return true })
		if !errors.Is(err, ErrBadSpeed) {
			t.Errorf("speed %v: err = %v, want ErrBadSpeed", s, err)
		}
	}
}

func TestReplayStopsWhenYieldReturnsFalse(t *testing.T) {
	evs := at(time.Now(), 0, 0, 0, 0)
	n := 0
	err := Replay(context.Background(), evs, ReplayOptions{Speed: 1}, func(Event) bool {
		n++
		return n < 2
	})
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v, want 2/nil", n, err)
	}
}

func TestReplayCancelInterruptsRealWait(t *testing.T) {
	evs := at(time.Now(), 0, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	n := 0
	start := time.Now()
	err := Replay(ctx, evs, ReplayOptions{Speed: 1}, func(Event) bool { n++; return true })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want DeadlineExceeded", err)
	}
	if n != 1 {
		t.Fatalf("yielded %d events, want only the first", n)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("cancellation did not interrupt the wait")
	}
}

func TestReplayCancelledBeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Replay(ctx, at(time.Now(), 0), ReplayOptions{Speed: 1}, func(Event) bool {
		t.Error("yielded after cancellation")
		return true
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want Canceled", err)
	}
}
