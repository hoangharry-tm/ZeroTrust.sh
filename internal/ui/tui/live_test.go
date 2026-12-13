package tui

import (
	"context"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// liveHarness runs RunLive against an os.Pipe for input (so Bubble Tea can
// cancel its reader on exit) and discards output.
type liveHarness struct {
	t         *testing.T
	bus       *events.Bus
	done      chan struct{}
	cancelled atomic.Int32
	keys      *os.File
	in        *os.File
	errc      chan error
}

func startLive(t *testing.T, ctx context.Context, start func(*events.Bus)) *liveHarness {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	h := &liveHarness{t: t, bus: events.NewBus(0), done: make(chan struct{}), keys: w, in: r, errc: make(chan error, 1)}
	var st func()
	if start != nil {
		st = func() { start(h.bus) }
	}
	go func() {
		h.errc <- RunLive(ctx, func() { h.cancelled.Add(1) }, h.bus, h.done, st,
			Options{Input: r, Output: io.Discard, Title: "live"})
	}()
	return h
}

func (h *liveHarness) press(s string) {
	h.t.Helper()
	if _, err := h.keys.WriteString(s); err != nil {
		h.t.Fatal(err)
	}
}

func (h *liveHarness) returned(within time.Duration) (error, bool) {
	select {
	case err := <-h.errc:
		return err, true
	case <-time.After(within):
		return nil, false
	}
}

func (h *liveHarness) close() {
	_ = h.keys.Close()
	_ = h.in.Close()
	h.bus.Close()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// init starts os/signal's process-wide receive loop (Bubble Tea's signal
// handler would start it on first use), so the goroutine baselines below do
// not count it as a leak.
func init() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	signal.Stop(c)
}

// settleGoroutines waits for the goroutine count to fall back to base (a
// simple leak check; goleak is not a dependency of this module).
func settleGoroutines(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutines: %d, want <= %d\n%s", runtime.NumGoroutine(), base, buf[:n])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestLiveQuitBeforeDoneCancelsAndWaits(t *testing.T) {
	base := runtime.NumGoroutine()
	h := startLive(t, context.Background(), nil)
	for _, e := range fixture(t, "vulnapp-full")[:40] {
		h.bus.Emit(e)
	}
	time.Sleep(200 * time.Millisecond) // let the program start reading input
	h.press("q")
	waitFor(t, "cancel()", func() bool { return h.cancelled.Load() == 1 })
	if _, ok := h.returned(300 * time.Millisecond); ok {
		t.Fatal("RunLive returned before done was closed")
	}
	close(h.done)
	err, ok := h.returned(5 * time.Second)
	if !ok {
		t.Fatal("RunLive did not return after done")
	}
	if err != nil {
		t.Fatalf("RunLive: %v", err)
	}
	if n := h.cancelled.Load(); n != 1 {
		t.Fatalf("cancel called %d times, want 1", n)
	}
	h.close()
	settleGoroutines(t, base)
}

func TestLiveQuitAfterDoneExitsWithoutCancel(t *testing.T) {
	base := runtime.NumGoroutine()
	h := startLive(t, context.Background(), nil)
	for _, e := range fixture(t, "vulnapp-full") {
		h.bus.Emit(e)
	}
	close(h.done)
	if _, ok := h.returned(400 * time.Millisecond); ok {
		t.Fatal("RunLive returned on its own after done; it should wait for q")
	}
	h.press("q")
	err, ok := h.returned(5 * time.Second)
	if !ok {
		t.Fatal("RunLive did not return after q")
	}
	if err != nil {
		t.Fatalf("RunLive: %v", err)
	}
	if n := h.cancelled.Load(); n != 0 {
		t.Fatalf("cancel called %d times after the run ended, want 0", n)
	}
	h.close()
	settleGoroutines(t, base)
}

func TestLiveCtrlCAndForceQuit(t *testing.T) {
	base := runtime.NumGoroutine()
	h := startLive(t, context.Background(), nil)
	time.Sleep(200 * time.Millisecond)
	h.press("\x03") // ctrl+c
	waitFor(t, "cancel()", func() bool { return h.cancelled.Load() == 1 })
	h.press("q") // a second press leaves without waiting for done
	if _, ok := h.returned(5 * time.Second); !ok {
		t.Fatal("RunLive did not force-quit on the second press")
	}
	close(h.done)
	h.close()
	settleGoroutines(t, base)
}

func TestLiveContextCancelAfterDone(t *testing.T) {
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	h := startLive(t, ctx, nil)
	close(h.done)
	time.Sleep(150 * time.Millisecond)
	cancel()
	if _, ok := h.returned(5 * time.Second); !ok {
		t.Fatal("RunLive did not return when ctx ended after done")
	}
	h.close()
	settleGoroutines(t, base)
}

// TestLiveStartAfterSubscribe: events emitted synchronously inside start()
// all reach the model, because RunLive subscribes before calling start.
func TestLiveStartAfterSubscribe(t *testing.T) {
	evs := fixture(t, "vulnapp-full")
	bus := events.NewBus(0)
	defer bus.Close()
	var calls atomic.Int32
	start := func() {
		calls.Add(1)
		for _, e := range evs {
			bus.Emit(e)
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	captured := make(chan *model, 1)
	testHookModel = func(m *model) { captured <- m }
	defer func() { testHookModel = nil }()
	done := make(chan struct{})
	close(done)
	errc := make(chan error, 1)
	go func() {
		errc <- RunLive(context.Background(), func() {}, bus, done, start, Options{Input: r, Output: io.Discard})
	}()
	m := <-captured
	time.Sleep(300 * time.Millisecond)
	if _, err := w.WriteString("q"); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("RunLive: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("start called %d times, want 1", n)
	}
	// RunLive has returned, so the model is ours now. Fold whatever the last
	// frame had not drained yet, then check nothing was missed.
	d := m.in.drain()
	m.absorb(d)
	if m.dropped != 0 || bus.Dropped() != 0 {
		t.Fatalf("dropped: display %d, bus %d", m.dropped, bus.Dropped())
	}
	if n := len(m.st.cands); n != 7 {
		t.Fatalf("model has %d candidates, want 7", n)
	}
	if st := m.st.stages[0]; st.Name != "sandbox" || st.Start.IsZero() {
		t.Fatalf("the first stage_started was missed: %+v", *st)
	}
	if !m.st.first.Equal(evs[0].Time) || !m.st.last.Equal(evs[len(evs)-1].Time) {
		t.Fatalf("first/last event times %v/%v, want %v/%v", m.st.first, m.st.last, evs[0].Time, evs[len(evs)-1].Time)
	}
}

func TestLiveNeedsBus(t *testing.T) {
	if err := RunLive(context.Background(), nil, nil, nil, nil, Options{}); err != ErrNoBus {
		t.Fatalf("got %v, want ErrNoBus", err)
	}
}

func TestLiveHints(t *testing.T) {
	m := newModel(Options{}, true, newInbox(8))
	m.cancel = func() {}
	m.w, m.h = 100, 30
	m.setMode(modeNone, true)
	bar := func() string { return plain(m.paint.paint(m.keybar(computeLayout(100, 30)))) }
	if !strings.Contains(bar(), "q cancel run") {
		t.Errorf("live bar %q lacks q cancel run", bar())
	}
	m.quitKey(true)
	if b := bar(); !strings.Contains(b, "CANCELLING") || !strings.Contains(b, "q leave view (teardown continues)") {
		t.Errorf("cancelling bar %q", b)
	}
}

// TestBusDropsAreNoted: drops at the Bus (before the display queue) are
// shown with the display's own.
func TestBusDropsAreNoted(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeNone, true)
	m.busDropped = func() uint64 { return 3 }
	m.dropped = 2
	var texts []string
	for _, n := range m.notes() {
		texts = append(texts, n.Text)
	}
	all := strings.Join(texts, "\n")
	for _, want := range []string{"3 event(s) dropped by the event bus", "2 event(s) dropped by the display queue"} {
		if !strings.Contains(all, want) {
			t.Errorf("notes lack %q:\n%s", want, all)
		}
	}
}

// TestSignalIsOnePress: a signal cancels ctx through the caller's handler and
// reaches the TUI as a quit press, in either order. Seen in the order
// ctx-then-press it must still count as the first press: the TUI keeps
// showing the run, and only a further press leaves.
func TestSignalIsOnePress(t *testing.T) {
	cancels := 0
	m := newModel(Options{}, true, nil)
	m.cancel = func() { cancels++ }
	m.absorb(drained{ctxDone: true})
	if !m.cancelled || cancels != 1 {
		t.Fatalf("ctx done: cancelled=%v cancels=%d, want true, 1", m.cancelled, cancels)
	}
	if _, cmd := m.Update(interruptMsg{}); cmd != nil || m.quitting {
		t.Fatal("the signal's own quit press after ctx was cancelled left the TUI before the run ended")
	}
	if cancels != 1 {
		t.Fatalf("cancel called %d times, want 1", cancels)
	}
	if _, cmd := m.Update(interruptMsg{}); cmd == nil || !m.quitting {
		t.Fatal("a second press did not leave")
	}
}

// TestKeyAfterCancelLeaves: once the run is cancelled without a press of
// its own (ctx done, the signal's press lost), the bar says q leaves, and a
// key does leave; a signal's press still counts as the first.
func TestKeyAfterCancelLeaves(t *testing.T) {
	for _, k := range []tea.KeyPressMsg{{Code: 'q', Text: "q"}, {Code: 'c', Mod: tea.ModCtrl}} {
		m := newModel(Options{}, true, nil)
		m.cancel = func() {}
		m.w, m.h = 100, 30
		m.setMode(modeNone, true)
		m.absorb(drained{ctxDone: true})
		if b := plain(m.paint.paint(m.keybar(computeLayout(100, 30)))); !strings.Contains(b, "q leave view (teardown continues)") {
			t.Fatalf("bar after a cancel = %q", b)
		}
		if _, cmd := m.Update(k); cmd == nil || !m.quitting {
			t.Errorf("%s after the run was cancelled did not leave, though the bar says it does", k.String())
		}
	}
}

// TestLiveReportsDrops: Options.Dropped fires once, as RunLive returns, when
// the display dropped events (drained into the model or still pending in
// its queue), and not at all when it dropped none.
func TestLiveReportsDrops(t *testing.T) {
	for _, c := range []struct {
		name  string
		hook  func(*model)
		calls int32
	}{
		{"none", func(*model) {}, 0},
		{"display queue", func(m *model) { m.dropped = 2 }, 1},
		{"still queued", func(m *model) { m.in.dropped = 3 }, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			bus := events.NewBus(0)
			defer bus.Close()
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close(); _ = w.Close() }()
			testHookModel = c.hook
			defer func() { testHookModel = nil }()
			done := make(chan struct{})
			close(done)
			var calls atomic.Int32
			errc := make(chan error, 1)
			go func() {
				errc <- RunLive(context.Background(), func() {}, bus, done, nil,
					Options{Input: r, Output: io.Discard, Dropped: func() { calls.Add(1) }})
			}()
			time.Sleep(300 * time.Millisecond) // let the program start reading input
			if _, err := w.WriteString("q"); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-errc:
				if err != nil {
					t.Fatalf("RunLive: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("RunLive did not return")
			}
			if n := calls.Load(); n != c.calls {
				t.Errorf("Dropped called %d times, want %d", n, c.calls)
			}
		})
	}
}

func TestLiveDropped(t *testing.T) {
	m := newModel(Options{}, true, newInbox(1))
	if liveDropped(0, m.in, nil) || liveDropped(0, m.in, m) {
		t.Error("no drops reported as drops")
	}
	if !liveDropped(1, m.in, nil) {
		t.Error("a bus drop was missed")
	}
	m.in.push(events.Event{Kind: events.EventWarning})
	m.in.push(events.Event{Kind: events.EventWarning}) // the queue holds one
	if !liveDropped(0, m.in, nil) {
		t.Error("a drop still in the display queue was missed")
	}
	m.absorb(m.in.drain())
	if !liveDropped(0, m.in, m) || liveDropped(0, m.in, nil) {
		t.Error("a drop folded into the model was missed, or counted without it")
	}
}
