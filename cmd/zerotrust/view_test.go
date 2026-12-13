package main

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/tui"
)

const eventsFixtures = "../../internal/ui/events/testdata/"

// runDirWith makes a run directory whose events.jsonl is the named fixture
// (or the given raw content when fixture is "").
func runDirWith(t *testing.T, fixture, raw string) string {
	t.Helper()
	dir := t.TempDir()
	content := []byte(raw)
	if fixture != "" {
		var err error
		if content, err = os.ReadFile(eventsFixtures + fixture); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fastPlain() viewFlags { return viewFlags{ui: "plain", speed: math.Inf(1)} }

func TestViewPlainReplay(t *testing.T) {
	dir := runDirWith(t, "vulnapp-full.jsonl", "")
	var out, errOut bytes.Buffer
	if err := runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain()); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../internal/ui/plain/testdata/vulnapp-full.golden")
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != string(want) {
		t.Errorf("view output differs from the plain golden:\n%s", out.String())
	}
	if errOut.Len() != 0 {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func TestViewTruncatedIsAWarning(t *testing.T) {
	dir := runDirWith(t, "truncated.jsonl", "")
	var out, errOut bytes.Buffer
	if err := runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain()); err != nil {
		t.Fatalf("a truncated last line must not be fatal: %v", err)
	}
	if !strings.Contains(errOut.String(), "zerotrust: warning:") || !strings.Contains(errOut.String(), "truncated") {
		t.Errorf("stderr = %q, want a visible truncation warning", errOut.String())
	}
	if !strings.Contains(out.String(), "attack    started") {
		t.Errorf("events before the truncation not shown:\n%s", out.String())
	}
	if strings.Contains(out.String(), "final") || !strings.Contains(out.String(), "budget         last") {
		t.Errorf("a truncated replay's budget line must say last, not final:\n%s", out.String())
	}
}

func TestViewArgumentValidation(t *testing.T) {
	good := runDirWith(t, "vulnapp-full.jsonl", "")
	file := filepath.Join(good, "events.jsonl")
	cases := []struct {
		name string
		dir  string
		f    viewFlags
		want string
	}{
		{"missing dir", filepath.Join(t.TempDir(), "nope"), fastPlain(), "run directory"},
		{"empty dir arg", "", fastPlain(), "run directory is required"},
		{"file, not dir", file, fastPlain(), "not a directory"},
		{"no events.jsonl", t.TempDir(), fastPlain(), "events.jsonl"},
		{"empty events.jsonl", runDirWith(t, "", ""), fastPlain(), "holds no events"},
		{"corrupt events.jsonl", runDirWith(t, "", "{\"seq\":1,\"kind\":\"stage_started\"}\nnot json\n{\"seq\":3}\n"), fastPlain(), "line 2"},
		{"zero speed", good, viewFlags{ui: "plain", speed: 0}, "--speed"},
		{"negative speed", good, viewFlags{ui: "plain", speed: -2}, "--speed"},
		{"NaN speed", good, viewFlags{ui: "plain", speed: math.NaN()}, "--speed"},
		{"ui none", good, viewFlags{ui: "none", speed: 1}, "--ui"},
		{"ui bogus", good, viewFlags{ui: "web", speed: 1}, "--ui"},
		{"tui without a terminal", good, viewFlags{ui: "tui", speed: 1}, "needs a terminal"},
	}
	for _, c := range cases {
		err := runView(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, termEnv{}, c.dir, c.f)
		if code := exitOf(err); code != 1 {
			t.Errorf("%s: exit %d, want 1", c.name, code)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q, want it to mention %q", c.name, err, c.want)
		}
	}
}

func TestViewHTML(t *testing.T) {
	old := writeHTMLReport
	t.Cleanup(func() { writeHTMLReport = old })

	dir := t.TempDir() // --html does not need events.jsonl
	var called string
	writeHTMLReport = func(d string) (string, error) {
		called = d
		return filepath.Join(d, "report.html"), nil
	}
	var out bytes.Buffer
	if err := runView(context.Background(), &out, &bytes.Buffer{}, termEnv{}, dir, viewFlags{ui: "auto", speed: 1, html: true}); err != nil {
		t.Fatal(err)
	}
	if called != dir || out.String() != filepath.Join(dir, "report.html")+"\n" {
		t.Errorf("called %q, printed %q", called, out.String())
	}

	writeHTMLReport = func(string) (string, error) { return "", errors.New("no run.json") }
	err := runView(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, termEnv{}, dir, viewFlags{ui: "auto", speed: 1, html: true})
	if exitOf(err) != 1 || !strings.Contains(err.Error(), "report.html: no run.json") {
		t.Errorf("html failure: %v", err)
	}

	writeHTMLReport = func(string) (string, error) { t.Error("must not be called"); return "", nil }
	err = runView(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, termEnv{}, filepath.Join(dir, "missing"), viewFlags{ui: "auto", speed: 1, html: true})
	if exitOf(err) != 1 {
		t.Errorf("missing dir with --html: %v", err)
	}
}

func TestViewTUIReplay(t *testing.T) {
	old := runTUIReplay
	t.Cleanup(func() { runTUIReplay = old })
	dir := runDirWith(t, "truncated.jsonl", "")
	tty := termEnv{stdinTTY: true, stdoutTTY: true, term: "xterm"}

	var got tui.Options
	var n int
	runTUIReplay = func(_ context.Context, evs []events.Event, opts tui.Options) error {
		got, n = opts, len(evs)
		return nil
	}
	var errOut bytes.Buffer
	if err := runView(context.Background(), &bytes.Buffer{}, &errOut, tty, dir, viewFlags{ui: "auto", speed: 4}); err != nil {
		t.Fatal(err)
	}
	if got.RunDir != dir || got.Speed != 4 || n != 12 {
		t.Errorf("tui got %+v with %d events", got, n)
	}
	if !strings.Contains(errOut.String(), "truncated") {
		t.Errorf("truncation warning missing after the tui: %q", errOut.String())
	}

	runTUIReplay = func(context.Context, []events.Event, tui.Options) error { return errors.New("broken") }
	err := runView(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, tty, dir, viewFlags{ui: "tui", speed: 1})
	if exitOf(err) != 1 || !strings.Contains(err.Error(), "tui: broken") {
		t.Errorf("tui failure: %v", err)
	}
}

func TestViewCancelled(t *testing.T) {
	dir := runDirWith(t, "vulnapp-full.jsonl", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := runView(ctx, &bytes.Buffer{}, &bytes.Buffer{}, termEnv{}, dir, viewFlags{ui: "plain", speed: 1})
	if exitOf(err) != 1 {
		t.Errorf("interrupted replay: %v", err)
	}
}

// A symlinked events.jsonl is refused, not followed out of the run directory.
func TestViewRefusesSymlinkedEvents(t *testing.T) {
	outside := runDirWith(t, "vulnapp-full.jsonl", "")
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "events.jsonl"), filepath.Join(dir, "events.jsonl")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	var out, errOut bytes.Buffer
	err := runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain())
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v, want a symlink refusal", err)
	}
	if out.Len() != 0 {
		t.Errorf("a symlinked events.jsonl was replayed:\n%s", out.String())
	}
}

// An events.jsonl over the cap is an error, not a silently shortened replay.
func TestViewRefusesOversizeEvents(t *testing.T) {
	dir := runDirWith(t, "vulnapp-full.jsonl", "")
	info, err := os.Stat(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	old := viewMaxEventsBytes
	viewMaxEventsBytes = info.Size() - 1
	t.Cleanup(func() { viewMaxEventsBytes = old })
	var out, errOut bytes.Buffer
	err = runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain())
	if err == nil || !strings.Contains(err.Error(), "size cap") {
		t.Fatalf("err = %v, want a size-cap error", err)
	}
	if out.Len() != 0 {
		t.Errorf("an oversize events.jsonl was partly replayed:\n%s", out.String())
	}
	viewMaxEventsBytes = info.Size()
	if err := runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain()); err != nil {
		t.Errorf("a file exactly at the cap: %v", err)
	}
}
