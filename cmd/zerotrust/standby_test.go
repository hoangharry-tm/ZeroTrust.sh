package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
)

func warning(seq uint64) events.Event {
	return events.Event{Seq: seq, Kind: events.EventWarning, Stage: "attack", Detail: "w" + strings.Repeat("x", int(seq%3))}
}

// The hold is bounded: past standbyCap unseen events the oldest go first and
// are counted; events the tui has since shown are discarded first.
func TestStandbyHoldIsBounded(t *testing.T) {
	sb := &standby{}
	for i := uint64(1); i <= standbyCap+10; i++ {
		sb.handle(warning(i))
	}
	var out bytes.Buffer
	if lost := sb.takeOver(plain.New(&out, false), 2); lost != 10+2 {
		t.Errorf("lost = %d, want 12 (10 over the cap + 2 queue drops)", lost)
	}
	if n := strings.Count(out.String(), "warning"); n != standbyCap {
		t.Errorf("printed %d held events, want %d", n, standbyCap)
	}

	sb = &standby{}
	for i := uint64(1); i <= standbyCap+10; i++ {
		sb.setShown(i - 1) // the tui keeps up
		sb.handle(warning(i))
	}
	out.Reset()
	if lost := sb.takeOver(plain.New(&out, false), 0); lost != 0 {
		t.Errorf("lost = %d with the tui keeping up, want 0", lost)
	}
	if n := strings.Count(out.String(), "warning"); n != 1 {
		t.Errorf("printed %d events, want only the one the tui had not shown", n)
	}
}

// After the takeover, a late delivery of an event the tui showed is not
// printed again: with Shown at 3, deliveries of 2, 3 and 4 print only 4.
func TestStandbyNoRepeatAfterTakeover(t *testing.T) {
	sb := &standby{}
	sb.setShown(3)
	var out bytes.Buffer
	if lost := sb.takeOver(plain.New(&out, false), 0); lost != 0 {
		t.Fatalf("lost = %d, want 0", lost)
	}
	for _, seq := range []uint64{2, 3, 4} {
		sb.handle(warning(seq))
	}
	got := out.String()
	if n := strings.Count(got, "warning"); n != 1 || !strings.Contains(got, warning(4).Detail+"\n") {
		t.Errorf("printed %d warnings, want only #4:\n%s", n, got)
	}
}

// The takeover starts with one line saying how far the tui got; drops the
// tui reported are named there and make the closing budget line "last".
func TestStandbyTakeoverLine(t *testing.T) {
	for _, c := range []struct {
		name    string
		shown   uint64
		dropped bool
		want    string
	}{
		{"nothing shown", 0, false, "tui            stopped before showing any event; events.jsonl has every event"},
		{"some shown", 41, false, "tui            stopped; events up to #41 were shown there; events.jsonl has every event"},
		{"tui dropped", 41, true, "tui            stopped; events up to #41 were shown there, some of them dropped; events.jsonl has every event"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sb := &standby{}
			sb.setShown(c.shown)
			if c.dropped {
				sb.setDropped()
			}
			var out bytes.Buffer
			r := plain.New(&out, false)
			sb.takeOver(r, 0)
			r.Handle(events.Event{Seq: c.shown + 1, Kind: events.EventBudgetTick, Usage: &events.Usage{USD: 0.1}})
			r.Close()
			lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
			if len(lines) != 2 || strings.TrimSpace(lines[0]) != c.want {
				t.Fatalf("output = %q, want first line %q", out.String(), c.want)
			}
			if label := map[bool]string{false: "final", true: "last"}[c.dropped]; !strings.Contains(lines[1], label) {
				t.Errorf("budget line %q, want %q", lines[1], label)
			}
		})
	}
}

type fakeDrain struct {
	done    chan struct{}
	dropped uint64
}

func (f fakeDrain) Done() <-chan struct{} { return f.done }
func (f fakeDrain) Dropped() uint64       { return f.dropped }

// The closing budget line is "final" only when the subscription delivered
// everything: a drain timeout or a drop makes it "last".
func TestDrainPlainMarksIncomplete(t *testing.T) {
	closed := make(chan struct{})
	close(closed)
	fired := make(chan time.Time, 1)
	fired <- time.Time{}
	for _, c := range []struct {
		name    string
		sub     fakeDrain
		timeout <-chan time.Time
		want    string
	}{
		{"delivered", fakeDrain{done: closed}, nil, "final"},
		{"timed out", fakeDrain{done: make(chan struct{})}, fired, "last"},
		{"dropped", fakeDrain{done: closed, dropped: 1}, nil, "last"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			r := plain.New(&out, false)
			r.Handle(events.Event{Kind: events.EventBudgetTick, Usage: &events.Usage{USD: 0.1}})
			drainPlain(c.sub, r, c.timeout)
			if got := out.String(); !strings.Contains(got, " "+c.want+" ") {
				t.Errorf("budget line %q, want %q", got, c.want)
			}
			out.Reset()
			r.Handle(events.Event{Kind: events.EventWarning, Detail: "late"})
			if out.Len() != 0 {
				t.Errorf("renderer not closed: %q", out.String())
			}
		})
	}
}
