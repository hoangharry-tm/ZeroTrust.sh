package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/pipeline"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/tui"
)

// fixtureRunJSON stands in for the run.json the engine writes; the CLI must
// leave it byte for byte as it is.
const fixtureRunJSON = `{"run_id":"20261212-153000-a1b2","stages":[{"stage":"sandbox","status":"complete"}]}` + "\n"

// fakeEngine replaces pipeline.Run: it writes run.json into a run directory,
// replays the vulnapp fixture into cfg.Events (when set), and returns the
// given overall status. It records the config it was called with.
type fakeEngine struct {
	t       *testing.T
	root    string
	overall core.StageStatus
	runErr  error
	noDir   bool          // the run wrote nothing
	block   chan struct{} // when set, wait for it or ctx before returning

	mu      sync.Mutex
	cfgs    []pipeline.Config
	ctxDone bool // ctx was cancelled by the time the run returned
}

func (f *fakeEngine) run(ctx context.Context, cfg pipeline.Config) (pipeline.Result, error) {
	f.mu.Lock()
	f.cfgs = append(f.cfgs, cfg)
	f.mu.Unlock()
	if cfg.Events != nil {
		for _, e := range fixtureEvents(f.t) {
			cfg.Events.Emit(e)
		}
	}
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			// A broken cancel path must fail fast, not hang the suite.
			f.t.Error("fake engine: neither released nor cancelled within 5s")
		}
	}
	f.mu.Lock()
	f.ctxDone = ctx.Err() != nil
	f.mu.Unlock()
	res := pipeline.Result{
		RunID:   "20261212-153000-a1b2",
		Overall: f.overall,
		Manifest: &core.RunManifest{Stages: []core.StageResult{
			{Stage: core.StageSandbox, Status: f.overall},
		}},
	}
	if !f.noDir {
		res.Dir = filepath.Join(f.root, res.RunID)
		if err := os.MkdirAll(res.Dir, 0o700); err != nil {
			f.t.Error(err)
		}
		if err := os.WriteFile(filepath.Join(res.Dir, "run.json"), []byte(fixtureRunJSON), 0o600); err != nil {
			f.t.Error(err)
		}
	}
	return res, f.runErr
}

func fixtureEvents(t *testing.T) []events.Event {
	t.Helper()
	f, err := os.Open("../../internal/ui/events/testdata/vulnapp-full.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	evs, err := events.ReadJSONL(f)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// liveFunc is tui.RunLive's signature.
type liveFunc = func(context.Context, context.CancelFunc, *events.Bus, <-chan struct{}, func(), tui.Options) error

// install swaps the engine, report and tui seams for the test's duration.
func install(t *testing.T, eng *fakeEngine, html func(string) (string, error), live liveFunc) {
	t.Helper()
	oldRun, oldHTML, oldLive, oldRelease := runEngine, writeHTMLReport, runTUILive, releaseInterrupt
	t.Cleanup(func() {
		runEngine, writeHTMLReport, runTUILive, releaseInterrupt = oldRun, oldHTML, oldLive, oldRelease
	})
	releaseInterrupt = func() { t.Error("signal handling released without a pending, cancelled teardown") }
	runEngine = eng.run
	if html == nil {
		html = func(dir string) (string, error) { return filepath.Join(dir, "report.html"), nil }
	}
	writeHTMLReport = html
	if live == nil {
		live = func(context.Context, context.CancelFunc, *events.Bus, <-chan struct{}, func(), tui.Options) error {
			t.Error("the tui must not start in this mode")
			return nil
		}
	}
	runTUILive = live
}

func basePipelineConfig() pipeline.Config {
	return pipeline.Config{Provider: "ollama", Model: "m", OutputRoot: "/runs"}
}

func exitOf(err error) int { return exitStatus(&bytes.Buffer{}, err) }

func readRunJSON(t *testing.T, eng *fakeEngine) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(eng.root, "20261212-153000-a1b2", "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRunUINoneAndPlainSameRunJSON: the UI mode changes what is shown, never
// what the engine is asked to do or what run.json says. none passes no sink;
// plain passes a bus; the rest of the config is identical.
func TestRunUINoneAndPlainSameRunJSON(t *testing.T) {
	var runJSON []string
	var cfgs []pipeline.Config
	for _, mode := range []uiMode{uiNone, uiPlain} {
		eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusComplete}
		install(t, eng, nil, nil)
		var out, errOut bytes.Buffer
		err := executeRun(context.Background(), &out, &errOut, basePipelineConfig(), runUI{mode: mode})
		if code := exitOf(err); code != 0 {
			t.Fatalf("%s: exit %d (%v), stderr %q", mode, code, err, errOut.String())
		}
		runJSON = append(runJSON, readRunJSON(t, eng))
		cfgs = append(cfgs, eng.cfgs[0])
		lines := strings.Count(out.String(), "\n")
		switch mode {
		case uiNone:
			if eng.cfgs[0].Events != nil {
				t.Errorf("none: Config.Events = %T, want nil", eng.cfgs[0].Events)
			}
			if strings.Contains(out.String(), "submitted") {
				t.Errorf("none: event lines printed:\n%s", out.String())
			}
		case uiPlain:
			if _, ok := eng.cfgs[0].Events.(*events.Bus); !ok {
				t.Errorf("plain: Config.Events = %T, want *events.Bus", eng.cfgs[0].Events)
			}
			if !strings.Contains(out.String(), "CONFIRMED") || lines < 30 {
				t.Errorf("plain: event lines missing:\n%s", out.String())
			}
			// The summary comes after the event lines.
			if strings.Index(out.String(), "confirmed findings:") < strings.LastIndex(out.String(), "budget") {
				t.Errorf("plain: summary printed before the event lines finished:\n%s", out.String())
			}
		}
		if !strings.Contains(out.String(), "run 20261212-153000-a1b2: complete") {
			t.Errorf("%s: summary missing:\n%s", mode, out.String())
		}
	}
	for i, got := range runJSON {
		if got != fixtureRunJSON {
			t.Errorf("mode %d: run.json changed:\n%s", i, got)
		}
	}
	a, b := cfgs[0], cfgs[1]
	a.Events, b.Events = nil, nil
	if a.Provider != b.Provider || a.Model != b.Model || a.OutputRoot != b.OutputRoot || a.Logger != b.Logger {
		t.Errorf("configs differ beyond Events: %+v vs %+v", a, b)
	}
}

func TestReportHTMLFailureExitsOne(t *testing.T) {
	cases := []struct {
		overall core.StageStatus
		want    int
	}{
		{core.StatusComplete, 1},
		{core.StatusPartial, 1},
		{core.StatusFailed, 1},
	}
	for _, c := range cases {
		eng := &fakeEngine{t: t, root: t.TempDir(), overall: c.overall}
		install(t, eng, func(string) (string, error) { return "", errors.New("disk full") }, nil)
		var out, errOut bytes.Buffer
		err := executeRun(context.Background(), &out, &errOut, basePipelineConfig(), runUI{mode: uiNone})
		var stderr bytes.Buffer
		code := exitStatus(&stderr, err)
		if code != c.want {
			t.Errorf("%s: exit %d, want %d", c.overall, code, c.want)
		}
		if !strings.Contains(errOut.String(), "zerotrust: report.html: disk full\n") {
			t.Errorf("%s: stderr = %q", c.overall, errOut.String())
		}
		if c.overall == core.StatusComplete && stderr.Len() != 0 {
			t.Errorf("complete run: the failure must be reported once, got a second line %q", stderr.String())
		}
		if got := readRunJSON(t, eng); got != fixtureRunJSON {
			t.Errorf("%s: run.json changed:\n%s", c.overall, got)
		}
		if !strings.Contains(out.String(), "confirmed findings:") {
			t.Errorf("%s: summary missing", c.overall)
		}
	}
}

func TestReportHTMLWrittenAndExitCodes(t *testing.T) {
	cases := []struct {
		overall core.StageStatus
		runErr  error
		noDir   bool
		want    int
	}{
		{core.StatusComplete, nil, false, 0},
		{core.StatusPartial, nil, false, 2},
		{core.StatusFailed, nil, false, 1},
		{core.StatusFailed, errors.New("could not start"), true, 1},
	}
	for _, c := range cases {
		eng := &fakeEngine{t: t, root: t.TempDir(), overall: c.overall, runErr: c.runErr, noDir: c.noDir}
		var wrote []string
		install(t, eng, func(dir string) (string, error) {
			wrote = append(wrote, dir)
			return filepath.Join(dir, "report.html"), nil
		}, nil)
		err := executeRun(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, basePipelineConfig(), runUI{mode: uiPlain})
		if code := exitOf(err); code != c.want {
			t.Errorf("%s/%v: exit %d, want %d", c.overall, c.runErr, code, c.want)
		}
		if c.noDir && len(wrote) != 0 {
			t.Errorf("no run directory: report.html must not be attempted, got %v", wrote)
		}
		if !c.noDir && (len(wrote) != 1 || wrote[0] != filepath.Join(eng.root, "20261212-153000-a1b2")) {
			t.Errorf("%s: report.html written for %v", c.overall, wrote)
		}
	}
}

// executeRunWithin runs executeRun and fails the test if it does not return
// within 10s, so a run that waits on an engine never started fails fast.
func executeRunWithin(t *testing.T, ctx context.Context, out, errOut *bytes.Buffer, ui runUI) error {
	t.Helper()
	ch := make(chan error, 1)
	go func() { ch <- executeRun(ctx, out, errOut, basePipelineConfig(), ui) }()
	select {
	case err := <-ch:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("executeRun did not return within 10s")
		return nil
	}
}

// TestSignalCancelReachesEngine: cancelling the command's context (what
// SIGINT/SIGTERM do through signalContext) reaches the engine in every mode.
func TestSignalCancelReachesEngine(t *testing.T) {
	for _, mode := range []uiMode{uiNone, uiPlain, uiTUI} {
		eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusPartial, block: make(chan struct{})}
		install(t, eng, nil, func(_ context.Context, _ context.CancelFunc, _ *events.Bus, done <-chan struct{}, start func(), _ tui.Options) error {
			start()
			<-done
			return nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(50 * time.Millisecond); cancel() }()
		start := time.Now()
		err := executeRunWithin(t, ctx, &bytes.Buffer{}, &bytes.Buffer{}, runUI{mode: mode})
		if !eng.ctxDone {
			t.Errorf("%s: the engine never saw the cancellation", mode)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Errorf("%s: cancellation took %v to reach the engine", mode, el)
		}
		if code := exitOf(err); code != 2 {
			t.Errorf("%s: exit %d, want the engine's 2", mode, code)
		}
	}
}

func TestTUIQuitCancelsAndSummaryAfter(t *testing.T) {
	eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusPartial, block: make(chan struct{})}
	var out bytes.Buffer
	var mu sync.Mutex
	var tuiSaw int
	install(t, eng, nil, func(_ context.Context, cancel context.CancelFunc, bus *events.Bus, done <-chan struct{}, start func(), opts tui.Options) error {
		if bus == nil || opts.Title != "target / ollama m" || opts.BudgetUSD != 3 {
			t.Errorf("tui options: bus=%v %+v", bus, opts)
		}
		sub := bus.Subscribe(func(events.Event) { mu.Lock(); tuiSaw++; mu.Unlock() })
		start()
		start() // start is once-only
		time.Sleep(20 * time.Millisecond)
		cancel() // the operator pressed q before the run ended
		<-done
		<-sub.Done()
		if out.Len() != 0 {
			t.Errorf("output written while the tui owned the terminal: %q", out.String())
		}
		return nil
	})
	var errOut bytes.Buffer
	err := executeRunWithin(t, context.Background(), &out, &errOut,
		runUI{mode: uiTUI, title: "target / ollama m", budget: 3})
	if !eng.ctxDone {
		t.Error("q in the tui did not cancel the run")
	}
	if strings.Contains(errOut.String(), "tearing down") {
		t.Errorf("teardown notice printed although the tui stayed until the run ended: %q", errOut.String())
	}
	if len(eng.cfgs) != 1 {
		t.Errorf("engine ran %d times, want once", len(eng.cfgs))
	}
	if code := exitOf(err); code != 2 {
		t.Errorf("exit %d, want the engine's 2", code)
	}
	if !strings.Contains(out.String(), "run 20261212-153000-a1b2: partial") {
		t.Errorf("summary missing after the tui: %q", out.String())
	}
	// Subscribed before start, the tui sees every event of the run.
	if want := len(fixtureEvents(t)); tuiSaw != want {
		t.Errorf("the tui received %d events, want all %d", tuiSaw, want)
	}
}

// syncBuffer is a bytes.Buffer safe for one writer and one concurrent reader.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestTUILeftDuringTeardownPrintsNotice: an operator who cancels in the tui
// and then leaves it (the second q) before teardown has finished is told on
// stderr that the sandbox is being torn down and that another ctrl+c
// abandons cleanup. The line comes after the tui returns and while the
// engine is still tearing down, and the signal handler is released so that
// ctrl+c really does kill the process.
func TestTUILeftDuringTeardownPrintsNotice(t *testing.T) {
	eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusPartial}
	var tuiReturned atomic.Bool
	var errOut syncBuffer
	install(t, eng, nil, func(_ context.Context, cancel context.CancelFunc, _ *events.Bus, _ <-chan struct{}, start func(), _ tui.Options) error {
		start()
		cancel() // first q: cancel the run
		if strings.Contains(errOut.String(), "tearing down") {
			t.Error("teardown notice printed while the tui still owned the terminal")
		}
		tuiReturned.Store(true)
		return nil // second q: leave without waiting for teardown
	})
	released := 0
	releaseInterrupt = func() { released++ }
	fake := eng.run
	runEngine = func(ctx context.Context, cfg pipeline.Config) (pipeline.Result, error) {
		<-ctx.Done()
		// Teardown: stays pending until the notice is out.
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(errOut.String(), tearingDownNotice) {
			if time.Now().After(deadline) {
				t.Error("no teardown notice while teardown was pending")
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !tuiReturned.Load() {
			t.Error("teardown notice printed before the tui returned")
		}
		return fake(ctx, cfg)
	}
	var out bytes.Buffer
	ch := make(chan error, 1)
	go func() {
		ch <- executeRun(context.Background(), &out, &errOut, basePipelineConfig(), runUI{mode: uiTUI})
	}()
	var err error
	select {
	case err = <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal("executeRun did not return within 10s")
	}
	if !eng.ctxDone {
		t.Error("q in the tui did not cancel the run")
	}
	if n := strings.Count(errOut.String(), tearingDownNotice); n != 1 {
		t.Errorf("teardown notice printed %d times, want once: %q", n, errOut.String())
	}
	if released != 1 {
		t.Errorf("signal handling released %d times, want once", released)
	}
	if code := exitOf(err); code != 2 {
		t.Errorf("exit %d, want the engine's 2", code)
	}
	// The rest of the run, teardown included, is still shown and summarised.
	if !strings.Contains(out.String(), "run 20261212-153000-a1b2: partial") {
		t.Errorf("summary missing after the notice: %q", out.String())
	}
}

// TestTUIFailureFallsBackToPlain: a tui that fails, before or after calling
// start, neither stops nor hangs the run; the rest is shown as plain lines,
// the error is reported once, and the exit status is 1.
func TestTUIFailureFallsBackToPlain(t *testing.T) {
	for _, c := range []struct {
		name       string
		callStart  bool
		wantEvents bool // the fallback printed the whole run
	}{
		{"fails after start", true, true}, // the standby kept what the tui never showed
		{"fails before start", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusComplete}
			install(t, eng, nil, func(_ context.Context, _ context.CancelFunc, _ *events.Bus, _ <-chan struct{}, start func(), _ tui.Options) error {
				if c.callStart {
					start()
				}
				return errors.New("no tty")
			})
			var out, errOut bytes.Buffer
			err := executeRunWithin(t, context.Background(), &out, &errOut, runUI{mode: uiTUI})
			var stderr bytes.Buffer
			if code := exitStatus(&stderr, err); code != 1 {
				t.Errorf("exit %d, want 1 for a failed tui", code)
			}
			if strings.Count(errOut.String(), "zerotrust: tui: no tty") != 1 || stderr.Len() != 0 {
				t.Errorf("tui error must be reported exactly once: %q / %q", errOut.String(), stderr.String())
			}
			if eng.ctxDone {
				t.Error("a tui failure must not cancel the run")
			}
			if strings.Contains(errOut.String(), "tearing down") {
				t.Errorf("teardown notice printed for a run nobody cancelled: %q", errOut.String())
			}
			if len(eng.cfgs) != 1 {
				t.Errorf("engine ran %d times, want once", len(eng.cfgs))
			}
			if c.wantEvents && (!strings.Contains(out.String(), "sandbox   started") || !strings.Contains(out.String(), "CONFIRMED")) {
				t.Errorf("plain fallback missed events:\n%s", out.String())
			}
			if !strings.Contains(out.String(), "confirmed findings:") {
				t.Errorf("summary missing: %q", out.String())
			}
		})
	}
}

// TestTUIFallbackResumesAfterTheTUIsLastShownEvent: when the tui fails, the
// plain fallback prints the events after the last one the tui folded into
// its view (tui.Options.Shown), whether the run is still going when the tui
// returns or has already ended. Each case fixes that order, so the outcome
// never depends on scheduling.
func TestTUIFallbackResumesAfterTheTUIsLastShownEvent(t *testing.T) {
	evs := fixtureEvents(t)
	cut := len(evs) / 2
	for _, c := range []struct {
		name string
		// afterEnd: the tui waits for the run to end before failing;
		// otherwise the fake engine waits for the tui to return.
		afterEnd bool
		dropped  bool // the tui reports drops (tui.Options.Dropped)
	}{
		{"run still going", false, false},
		{"run already ended", true, false},
		{"tui dropped events", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusComplete}
			tuiReturned := make(chan struct{})
			if !c.afterEnd {
				eng.block = tuiReturned
			}
			install(t, eng, nil, func(_ context.Context, _ context.CancelFunc, bus *events.Bus, done <-chan struct{}, start func(), opts tui.Options) error {
				defer close(tuiReturned)
				seen := make(chan struct{})
				var n atomic.Int32
				sub := bus.Subscribe(func(events.Event) {
					if int(n.Add(1)) == len(evs) {
						close(seen)
					}
				})
				start() // the fake engine emits the whole run now
				select {
				case <-seen:
				case <-time.After(5 * time.Second):
					t.Error("the tui's subscription never received the run")
				}
				sub.Unsubscribe()
				opts.Shown(evs[cut-1].Seq) // the tui drew the first half, then failed
				if c.dropped {
					opts.Dropped()
				}
				if c.afterEnd {
					<-done
				}
				return errors.New("terminal lost")
			})
			var out, errOut bytes.Buffer
			err := executeRunWithin(t, context.Background(), &out, &errOut, runUI{mode: uiTUI})
			if code := exitOf(err); code != 1 {
				t.Errorf("exit %d, want 1 for a failed tui", code)
			}
			var want bytes.Buffer
			r := plain.New(&want, false)
			r.Notice("tui", takeoverText(evs[cut-1].Seq, c.dropped))
			for _, e := range evs[cut:] {
				r.Handle(e)
			}
			if c.dropped {
				r.Incomplete()
			}
			r.Close()
			got, _, _ := strings.Cut(out.String(), "\nrun 20261212-153000-a1b2:")
			if strings.TrimRight(got, "\n") != strings.TrimRight(want.String(), "\n") {
				t.Errorf("fallback output is not exactly the events after the tui's last frame:\n--- got\n%s\n--- want\n%s", got, want.String())
			}
			if strings.Contains(errOut.String(), "could not be kept") || strings.Contains(errOut.String(), "tearing down") {
				t.Errorf("stderr = %q", errOut.String())
			}
		})
	}
}

func TestTUIPanicBeforeStartDoesNotKillRun(t *testing.T) {
	eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusComplete}
	install(t, eng, nil, func(context.Context, context.CancelFunc, *events.Bus, <-chan struct{}, func(), tui.Options) error {
		panic("boom")
	})
	var out, errOut bytes.Buffer
	err := executeRunWithin(t, context.Background(), &out, &errOut, runUI{mode: uiTUI})
	if code := exitOf(err); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "tui panicked: boom") {
		t.Errorf("stderr = %q", errOut.String())
	}
	if !strings.Contains(out.String(), "CONFIRMED") {
		t.Errorf("plain fallback missing:\n%s", out.String())
	}
	if readRunJSON(t, eng) != fixtureRunJSON {
		t.Error("run.json changed")
	}
}

func TestEnginePanicIsAnError(t *testing.T) {
	old := runEngine
	t.Cleanup(func() { runEngine = old })
	runEngine = func(context.Context, pipeline.Config) (pipeline.Result, error) { panic("engine bug") }
	oldHTML := writeHTMLReport
	t.Cleanup(func() { writeHTMLReport = oldHTML })
	writeHTMLReport = func(string) (string, error) { t.Error("no run dir: no report"); return "", nil }
	err := executeRun(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, basePipelineConfig(), runUI{mode: uiPlain})
	if code := exitOf(err); code != 1 || !strings.Contains(err.Error(), "pipeline panicked: engine bug") {
		t.Errorf("exit %d, err %v", code, err)
	}
}

func TestRunLoggerModes(t *testing.T) {
	var buf bytes.Buffer
	runLogger(runUI{mode: uiTUI, verbose: true}, &buf).Info("stage started")
	if buf.Len() != 0 {
		t.Errorf("tui: slog must not reach stderr, got %q", buf.String())
	}
	runLogger(runUI{mode: uiPlain, verbose: false}, &buf).Info("stage started")
	if buf.Len() != 0 {
		t.Errorf("not verbose: got %q", buf.String())
	}
	for _, m := range []uiMode{uiPlain, uiNone} {
		buf.Reset()
		runLogger(runUI{mode: m, verbose: true}, &buf).Info("stage started")
		if !strings.Contains(buf.String(), "stage started") {
			t.Errorf("%s verbose: slog missing, got %q", m, buf.String())
		}
	}
}

func TestVerboseInTUINotesWhereLogsAre(t *testing.T) {
	eng := &fakeEngine{t: t, root: t.TempDir(), overall: core.StatusComplete}
	install(t, eng, nil, func(_ context.Context, _ context.CancelFunc, _ *events.Bus, done <-chan struct{}, start func(), _ tui.Options) error {
		start()
		<-done
		return nil
	})
	var errOut bytes.Buffer
	if err := executeRun(context.Background(), &bytes.Buffer{}, &errOut, basePipelineConfig(), runUI{mode: uiTUI, verbose: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "events.jsonl") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func TestExitStatusBareCodeIsSilent(t *testing.T) {
	var stderr bytes.Buffer
	if code := exitStatus(&stderr, exitCode(1, nil)); code != 1 || stderr.Len() != 0 {
		t.Errorf("bare exit code: %d, %q", code, stderr.String())
	}
}
