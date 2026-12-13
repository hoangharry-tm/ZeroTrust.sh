package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

func timed(offsets ...time.Duration) []events.Event {
	t0 := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	evs := make([]events.Event, len(offsets))
	for i, o := range offsets {
		evs[i] = events.Event{Seq: uint64(i + 1), Time: t0.Add(o), Kind: events.EventWarning}
	}
	return evs
}

func TestReplayCtlSpeedAndCap(t *testing.T) {
	c := newReplayCtl(10)
	evs := timed(0, time.Second, 2*time.Second)
	start := time.Now()
	n := 0
	if err := c.replay(context.Background(), evs, 0, func(events.Event) { n++ }); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); n != 3 || el < 150*time.Millisecond || el > 2*time.Second {
		t.Fatalf("10x replay of 2s took %v for %d events", el, n)
	}
	// The cap bounds each wait whatever the speed.
	c = newReplayCtl(1)
	start = time.Now()
	if err := c.replay(context.Background(), timed(0, time.Hour), 50*time.Millisecond, func(events.Event) {}); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("capped wait took %v", el)
	}
}

func TestReplayCtlPauseAndScale(t *testing.T) {
	c := newReplayCtl(1)
	c.togglePause()
	got := make(chan struct{}, 4)
	go func() {
		_ = c.replay(context.Background(), timed(0, 0), 0, func(events.Event) { got <- struct{}{} })
	}()
	select {
	case <-got:
		t.Fatal("an event was yielded while paused")
	case <-time.After(150 * time.Millisecond):
	}
	c.togglePause()
	for i := 0; i < 2; i++ {
		select {
		case <-got:
		case <-time.After(2 * time.Second):
			t.Fatal("resume did not release the events")
		}
	}
	c.scale(1e9)
	if s, _ := c.get(); s != maxSpeed {
		t.Fatalf("speed %v, want the cap %v", s, maxSpeed)
	}
	c.scale(1e-12)
	if s, _ := c.get(); s != minSpeed {
		t.Fatalf("speed %v, want the floor %v", s, minSpeed)
	}
}

// TestReplayCtlSpeedUpMidWait: doubling the speed during a long wait
// shortens it rather than waiting out the old plan.
func TestReplayCtlSpeedUpMidWait(t *testing.T) {
	c := newReplayCtl(1)
	done := make(chan struct{})
	go func() {
		_ = c.replay(context.Background(), timed(0, 10*time.Second), 0, func(events.Event) {})
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	c.scale(1000)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("speeding up did not shorten the wait")
	}
}

func TestReplayKeysAndHints(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full")[:30], 100, 30, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.key(keyMsg(" "))
	if m.modeWord() != "PAUSED" {
		t.Fatalf("mode %q after space, want PAUSED", m.modeWord())
	}
	m.key(keyMsg(">"))
	m.key(keyMsg(">"))
	m.key(keyMsg("<"))
	if s, _ := m.ctl.get(); s != 2 {
		t.Fatalf("speed %v, want 2", s)
	}
	bar := plain(m.paint.paint(m.keybar(computeLayout(100, 30))))
	for _, want := range []string{"PAUSED", "space resume", "< > speed 2×"} {
		if !strings.Contains(bar, want) {
			t.Errorf("key bar %q lacks %q", bar, want)
		}
	}
}

// TestReplayHintsAtGateSize: the replay controls stay in the key bar at
// 80x24, where lower-priority hints give way, and appear in the help.
func TestReplayHintsAtGateSize(t *testing.T) {
	for _, f := range []pane{paneLeft, paneDetail, paneCands} {
		m := replayModel(t, fixture(t, "vulnapp-full")[:30], 80, 24, modeNone, false)
		m.ctl = newReplayCtl(1)
		m.focus = f
		bar := plain(m.paint.paint(m.keybar(computeLayout(80, 24))))
		for _, want := range []string{"space pause", "< > speed 1×", "? help", "q quit"} {
			if !strings.Contains(bar, want) {
				t.Errorf("focus %d: key bar %q lacks %q", f, bar, want)
			}
		}
		if width(bar) != 80 {
			t.Errorf("key bar is %d cells", width(bar))
		}
	}
	m := replayModel(t, fixture(t, "vulnapp-full")[:30], 80, 24, modeNone, false)
	m.ctl = newReplayCtl(1)
	m.help = true
	out := plain(m.render())
	for _, want := range []string{"pause or resume the replay", "halve or double the replay speed", confirmedLegend} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q:\n%s", want, out)
		}
	}
}

// TestToggleHintFollowsTheToggle: on a short terminal the key bar's a hint
// names what the key shows next, as the left pane's own hint does: agents
// while the stages are shown, stages while the agent tree is.
func TestToggleHintFollowsTheToggle(t *testing.T) {
	for _, sz := range [][2]int{{64, 18}, {80, 24}} {
		m := replayModel(t, fixture(t, "vulnapp-full"), sz[0], sz[1], modeNone, true)
		m.focus = paneLeft
		for i, want := range []string{"agents", "stages", "agents"} {
			if i > 0 {
				m.key(keyMsg("a"))
			}
			bar := plain(m.paint.paint(m.keybar(computeLayout(sz[0], sz[1]))))
			if !strings.Contains(bar, "a "+want) {
				t.Errorf("%dx%d after %d toggles: key bar %q lacks %q", sz[0], sz[1], i, bar, "a "+want)
			}
			if !strings.Contains(plain(m.render()), "a  "+want) {
				t.Errorf("%dx%d after %d toggles: the pane hint is not %q", sz[0], sz[1], i, "a  "+want)
			}
		}
	}
}
