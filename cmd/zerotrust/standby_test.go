package main

import (
	"bytes"
	"strings"
	"testing"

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
