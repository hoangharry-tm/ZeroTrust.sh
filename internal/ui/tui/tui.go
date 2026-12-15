// Package tui is the full-screen terminal UI for a ZeroTrust.sh run: a live
// view of a running pipeline (RunLive) or a replay of a recorded one
// (RunReplay).
//
// It is read-only. It observes events through internal/ui/events and sends
// nothing back to the engine except the context cancellation the caller
// hands it (q or ctrl+c before the run ends). Every string an event or a
// run-directory file supplies goes through internal/ui/sanitize before it is
// styled or measured.
//
// Layout and styling follow the design board (design/README.md and the
// generated tokens in internal/ui/theme): 16 ANSI colours first, truecolor as
// an enhancement, NO_COLOR honoured; the word or the glyph shape carries every
// state, and colour only backs it up.
package tui

import (
	"context"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// Options configures RunLive and RunReplay.
type Options struct {
	// RunDir is the run directory. Replay reads run.json, pocs/*.json and
	// proxy.jsonl from it to fill the request and response panes and the
	// final verdicts. Live, it is the output directory once known (may be
	// ""); after the run ends the TUI reads the same files from it.
	RunDir string
	// Speed is the replay speed multiplier (> 0; 0 or invalid means 1).
	// Ignored live.
	Speed float64
	// Input is the terminal input; nil means os.Stdin.
	Input io.Reader
	// Output is the terminal output; nil means os.Stdout.
	Output io.Writer
	// Title is the header's target and model, preformatted by the caller.
	// The TUI sanitises it.
	Title string
	// BudgetUSD is the run's USD cap for the header gauge. 0 means use the
	// cap the engine reports in its budget ticks, if any.
	BudgetUSD float64
	// Shown, when set, is called on the UI goroutine with the highest event
	// Seq the TUI has folded into its view, each time that rises. A caller
	// that takes over the display if the TUI leaves early uses it to print
	// only the events the TUI never showed.
	Shown func(seq uint64)
	// NoEvents marks a replay of a run directory with no events.jsonl:
	// RunReplay is given no events and shows run.json's results alone, and
	// the key bar says so (runfs.NoEventsNote). Ignored live.
	NoEvents bool
	// Dropped, when set, is called once as RunLive returns if the live TUI
	// dropped any event (its display queue or its Bus subscription was
	// full). Such an event may have a Seq at or below the last Shown value
	// without ever having been drawn. Ignored by RunReplay.
	Dropped func()
}

// replayMaxGap caps each wait between replayed events, so a long model call
// does not freeze the replay.
const replayMaxGap = 3 * time.Second

// testHookModel, when set by a test, receives the live or replay model
// before the program starts.
var testHookModel func(*model)

// ErrNoBus reports a RunLive call without a Bus.
var ErrNoBus = errors.New("tui: RunLive needs a Bus")

// signalFilter makes SIGINT and SIGTERM behave like ctrl+c. Bubble Tea turns
// SIGINT into InterruptMsg and SIGTERM into QuitMsg, which would end the
// program at once, before the caller's signal handler has cancelled the run,
// so whether the run was cancelled when the TUI returned would be a race.
// The model sets quitting before every tea.Quit it issues, so a QuitMsg the
// model did not ask for came from SIGTERM. As interruptMsg, either signal
// makes a live TUI call cancel() itself and wait for the run to end (a
// second one leaves at once), exactly as q does.
func signalFilter(m tea.Model, msg tea.Msg) tea.Msg {
	switch msg.(type) {
	case tea.InterruptMsg:
		return interruptMsg{}
	case tea.QuitMsg:
		if mm, ok := m.(*model); ok && !mm.quitting {
			return interruptMsg{}
		}
	}
	return msg
}

func programOptions(opts Options) []tea.ProgramOption {
	po := []tea.ProgramOption{
		tea.WithFPS(10), // redraws are capped at about 10 fps
		tea.WithFilter(signalFilter),
	}
	if opts.Input != nil {
		po = append(po, tea.WithInput(opts.Input))
	}
	if opts.Output != nil {
		po = append(po, tea.WithOutput(opts.Output))
	}
	return po
}

// RunLive renders events from bus until ctx is cancelled or the user quits
// after the run ends. It subscribes to bus first and only then calls start
// (once; nil is skipped), which launches the pipeline, so no early event is
// missed. done is closed by the caller when the pipeline
// returns; the TUI then shows the final state and waits for q. Pressing q or
// ctrl+c before done calls cancel() (the only input-to-engine path) and
// returns once done is closed; pressing it a second time while waiting
// leaves at once. If ctx is cancelled before done, the TUI likewise waits
// for done.
//
// The Bus subscriber only appends to a mutex-guarded queue and returns; the
// UI folds the queue into its state once per frame (about 10 fps), so a slow
// terminal never blocks the Bus or the engine.
func RunLive(ctx context.Context, cancel context.CancelFunc, bus *events.Bus, done <-chan struct{}, start func(), opts Options) error {
	if bus == nil {
		return ErrNoBus
	}
	if cancel == nil {
		cancel = func() {}
	}
	in := newInbox(liveQueueCap)
	sub := bus.Subscribe(in.push)
	var m *model
	defer func() {
		sub.Unsubscribe()
		select {
		case <-sub.Done():
		case <-time.After(time.Second): // push never blocks; this is a backstop
		}
		// The program has returned, so m is no longer touched by the UI.
		if opts.Dropped != nil && liveDropped(sub.Dropped(), in, m) {
			opts.Dropped()
		}
	}()

	if start != nil {
		start()
	}

	m = newModel(opts, true, in)
	m.cancel = cancel
	m.busDropped = sub.Dropped
	if testHookModel != nil {
		testHookModel(m)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		d, c := done, ctx.Done()
		for d != nil || c != nil {
			select {
			case <-d:
				in.markDone()
				d = nil
			case <-c:
				in.markCtxDone()
				c = nil
			case <-stop:
				return
			}
		}
	}()
	_, err := tea.NewProgram(m, programOptions(opts)...).Run()
	close(stop)
	wg.Wait()
	return err
}

// liveDropped reports whether a live TUI lost any event: at its Bus
// subscription, in its display queue since the last frame, or in one the
// model already folded. m may be nil (the program never started).
func liveDropped(busDropped uint64, in *inbox, m *model) bool {
	return busDropped > 0 || in.pendingDrops() > 0 || (m != nil && m.dropped > 0)
}

// RunReplay renders a finished run from its events (as read from
// events.jsonl), at opts.Speed times the recorded pace, with each wait capped
// at a few seconds. When opts.RunDir is set it also reads run.json,
// pocs/*.json and proxy.jsonl; a missing or corrupt file becomes a visible
// note, never an error. Space pauses and resumes; < and > halve and double
// the speed. It returns when the user quits or ctx ends, with the terminal
// program's error, if any.
func RunReplay(ctx context.Context, evs []events.Event, opts Options) error {
	speed := opts.Speed
	if math.IsNaN(speed) || speed <= 0 {
		speed = 1
	}
	in := newInbox(len(evs) + 1) // the whole run is already in memory
	m := newModel(opts, false, in)
	m.setArts(loadArtifacts(opts.RunDir, evs))
	m.ctl = newReplayCtl(speed)
	if testHookModel != nil {
		testHookModel(m)
	}

	rctx, rcancel := context.WithCancel(ctx)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// The only error is rctx ending, which means the program is exiting.
		if m.ctl.replay(rctx, evs, replayMaxGap, in.push) == nil {
			in.markDone()
		}
	}()
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			in.markCtxDone()
		case <-stop:
		}
	}()
	_, err := tea.NewProgram(m, programOptions(opts)...).Run()
	close(stop)
	rcancel()
	wg.Wait()
	return err
}
