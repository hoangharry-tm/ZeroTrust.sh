package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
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
	if errOut.String() != "zerotrust: warning: run.json not found: verdicts come from events.jsonl only\n" {
		t.Errorf("stderr = %q, want the missing-run.json warning", errOut.String())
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

// TestViewPlainFollowsRunJSON: a plain replay of a run directory whose
// run.json decodes prints run.json's verdicts and confirmed count, not the
// events'. With run.json as written, the output is the events' golden plus
// the closing count; with candidate 007 moved to unconfirmed, its verdict
// line is UNCONFIRMED and the count drops to 3.
func TestViewPlainFollowsRunJSON(t *testing.T) {
	src := "../../internal/ui/htmlreport/testdata/vulnapp-run/"
	for _, moved := range []bool{false, true} {
		dir := runDirWith(t, "vulnapp-full.jsonl", "")
		b, err := os.ReadFile(src + "run.json")
		if err != nil {
			t.Fatal(err)
		}
		if moved {
			var r map[string]any
			if err := json.Unmarshal(b, &r); err != nil {
				t.Fatal(err)
			}
			conf := r["confirmed"].([]any)
			r["confirmed"] = conf[:3]
			r["unconfirmed_candidates"] = append(r["unconfirmed_candidates"].([]any), map[string]any{"id": "20261212-153000-a1b2-007", "verdict": "unconfirmed"})
			if b, err = json.Marshal(r); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "run.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if err := runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain()); err != nil {
			t.Fatal(err)
		}
		if errOut.Len() != 0 {
			t.Errorf("stderr = %q", errOut.String())
		}
		ssti := regexp.MustCompile(`(UN)?CONFIRMED +ssti .*Jinja2 SSTI`)
		m := ssti.FindStringSubmatch(out.String())
		switch {
		case m == nil:
			t.Errorf("no verdict line for 007:\n%s", out.String())
		case moved != (m[1] == "UN"):
			t.Errorf("moved=%v: 007's verdict line is %q", moved, m[0])
		}
		count := "4 confirmed of 7 candidates"
		if moved {
			count = "3 confirmed of 7 candidates"
		}
		if !strings.Contains(out.String(), "run.json       "+count) {
			t.Errorf("closing count is not run.json's %q:\n%s", count, out.String())
		}
	}
}

// TestViewPlainRunJSONWarnings: a run.json the shared rule finds invalid
// is named in plain words, and a read error that carries the run
// directory's hostile name (an escape, a bidi override, a newline) is
// sanitised to one line.
func TestViewPlainRunJSONWarnings(t *testing.T) {
	dir := runDirWith(t, "vulnapp-full.jsonl", "")
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(`[{"run_id":"r1"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain()); err != nil {
		t.Fatal(err)
	}
	if errOut.String() != "zerotrust: warning: run.json unusable: not a JSON object; verdicts come from events.jsonl only\n" {
		t.Errorf("stderr = %q", errOut.String())
	}

	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 file")
	}
	hostile := filepath.Join(t.TempDir(), "run\x1b[31m\u202e\nX")
	if err := os.Mkdir(hostile, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostile, "events.jsonl"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostile, "run.json"), []byte(`{"run_id":"r1"}`), 0o000); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if err := runView(context.Background(), &out, &errOut, termEnv{}, hostile, fastPlain()); err != nil {
		t.Fatal(err)
	}
	w := errOut.String()
	if !strings.HasPrefix(w, "zerotrust: warning: run.json unreadable: ") || !strings.Contains(w, "permission denied") ||
		strings.Count(w, "\n") != 1 || strings.ContainsAny(w, "\x1b\u202e") || !strings.Contains(w, "␤X") {
		t.Errorf("stderr = %q, want one sanitised line", w)
	}
}

// TestViewPlainReadsPoCsWithoutRunJSON: with no run.json the plain replay
// prints the events' verdicts, and its oracle column still prefers the
// one the pocs file names, as the TUI does.
func TestViewPlainReadsPoCsWithoutRunJSON(t *testing.T) {
	dir := runDirWith(t, "vulnapp-full.jsonl", "")
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	poc := `{"id":"20261212-153000-a1b2-001","confirmation":{"verdict":"confirmed","evidence":[{"kind":"oob"}]}}`
	if err := os.WriteFile(filepath.Join(dir, "pocs", "20261212-153000-a1b2-001.json"), []byte(poc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain()); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`CONFIRMED +injection +oob `).MatchString(out.String()) {
		t.Errorf("the pocs oracle is not shown without run.json:\n%s", out.String())
	}
}

// TestViewTUITitleHidesTheRunPath: the replay's header names the run
// directory by its final element only, from any working directory (the
// root, an ancestor, the run directory itself, given as "."): a path
// relative to an ancestor would put the folders in between into every
// screenshot.
func TestViewTUITitleHidesTheRunPath(t *testing.T) {
	old := runTUIReplay
	t.Cleanup(func() { runTUIReplay = old })
	var got tui.Options
	runTUIReplay = func(_ context.Context, _ []events.Event, opts tui.Options) error {
		got = opts
		return nil
	}
	tty := termEnv{stdinTTY: true, stdoutTTY: true, term: "xterm"}
	b, err := os.ReadFile(eventsFixtures + "truncated.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	run := filepath.Join(work, "private-folder", "runs", "20261214-063740-2560")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "events.jsonl"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	const want = "replay 20261214-063740-2560"
	for _, tc := range []struct{ wd, arg string }{
		{"/", run},
		{work, run},
		{work, filepath.Join("private-folder", "runs", "20261214-063740-2560")},
		{run, run},
		{run, "."},
	} {
		t.Chdir(tc.wd)
		if err := runView(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, tty, tc.arg, viewFlags{ui: "tui", speed: 4}); err != nil {
			t.Fatal(err)
		}
		if got.Title != want || got.RunDir != tc.arg {
			t.Errorf("from %s, %s: title %q (run dir %q), want %q", tc.wd, tc.arg, got.Title, got.RunDir, want)
		}
	}
}

// TestRunTitleHidesTheTargetPath: the live header names the source tree
// by its final element, as the replay header names a run directory.
func TestRunTitleHidesTheTargetPath(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	for in, want := range map[string]string{
		filepath.Join(work, "testdata", "vulnapp"): "vulnapp / ollama m",
		"testdata/vulnapp":                         "vulnapp / ollama m",
		"/home/someone/private-folder/vulnapp":     "vulnapp / ollama m",
	} {
		if got := runTitle(in, "ollama", "m"); got != want {
			t.Errorf("runTitle(%q) = %q, want %q", in, got, want)
		}
	}
}
