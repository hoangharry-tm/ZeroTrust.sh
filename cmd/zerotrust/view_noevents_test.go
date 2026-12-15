package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/tui"
)

// noEventsDir is a copy of the synthetic run directory with run.json and
// pocs/ but no events.jsonl (internal/ui/runfs/testdata/groups/noevents).
func noEventsDir(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "internal", "ui", "runfs", "testdata", "groups", "noevents")
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// TestViewNoEventsShowsResults: a run directory with no events.jsonl is
// shown from run.json and pocs/, with a note that there is nothing to
// replay, and with the stages, timing and usage run.json records; --speed,
// when given, is said to have no effect.
func TestViewNoEventsShowsResults(t *testing.T) {
	dir := noEventsDir(t)
	for _, speed := range []bool{false, true} {
		var out, errOut bytes.Buffer
		cmd := newViewCmd()
		args := []string{"--ui", "plain", dir}
		if speed {
			args = append([]string{"--speed", "4"}, args...)
		}
		cmd.SetArgs(args)
		cmd.SetIn(&bytes.Buffer{})
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		cmd.SetContext(context.Background())
		if err := cmd.Execute(); err != nil {
			t.Fatalf("speed %v: %v", speed, err)
		}
		for _, want := range []string{
			"results        " + runfs.NoEventsNote + "\n",
			"run.json       7 confirmed of 7 candidates\n",
			"grouped        7 confirmed · 3 distinct by class and route\n",
			// What run.json records of the run's course, not replayed.
			"duration       1m7s\n",
			"   0:39  attack    complete       30.0s\n",
			"budget         final  $0.0123 of $0.5000 (estimated from configured prices)  LLM calls 12  tokens 41210 in, 3120 out\n",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("speed %v: output lacks %q:\n%s", speed, want, out.String())
			}
		}
		if n := strings.Count(out.String(), "CONFIRMED"); n != 7 {
			t.Errorf("speed %v: %d CONFIRMED lines, want 7", speed, n)
		}
		warned := strings.Contains(errOut.String(), "--speed has no effect: "+runfs.NoEventsNote)
		if warned != speed {
			t.Errorf("speed %v: stderr %q", speed, errOut.String())
		}
		if strings.Contains(errOut.String(), "run.json") {
			t.Errorf("speed %v: a run.json warning for a valid run.json: %q", speed, errOut.String())
		}
	}
}

// TestViewNoEventsTUI: the tui is given no events and told so, and its
// title carries the note, never the run directory's path.
func TestViewNoEventsTUI(t *testing.T) {
	old := runTUIReplay
	t.Cleanup(func() { runTUIReplay = old })
	dir := noEventsDir(t)
	var got tui.Options
	n := -1
	runTUIReplay = func(_ context.Context, evs []events.Event, opts tui.Options) error {
		got, n = opts, len(evs)
		return nil
	}
	tty := termEnv{stdinTTY: true, stdoutTTY: true, term: "xterm"}
	if err := runView(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, tty, dir, viewFlags{ui: "auto", speed: 1}); err != nil {
		t.Fatal(err)
	}
	if n != 0 || !got.NoEvents || got.RunDir != dir {
		t.Errorf("tui got %+v with %d events", got, n)
	}
	if !strings.HasPrefix(got.Title, runfs.NoEventsNote+" · ") || strings.Contains(got.Title, dir) {
		t.Errorf("title %q", got.Title)
	}
}

// TestViewNoEventsNeedsRunJSON: with no events.jsonl, a missing or invalid
// run.json is still an error, exit 1, in every mode.
func TestViewNoEventsNeedsRunJSON(t *testing.T) {
	old := runTUIReplay
	t.Cleanup(func() { runTUIReplay = old })
	runTUIReplay = func(context.Context, []events.Event, tui.Options) error {
		t.Error("the tui ran without events.jsonl or a valid run.json")
		return nil
	}
	missing := noEventsDir(t)
	if err := os.Remove(filepath.Join(missing, "run.json")); err != nil {
		t.Fatal(err)
	}
	invalid := noEventsDir(t)
	if err := os.WriteFile(filepath.Join(invalid, "run.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	tty := termEnv{stdinTTY: true, stdoutTTY: true, term: "xterm"}
	for _, c := range []struct{ name, dir, want string }{
		{"missing", missing, "run.json not found"},
		{"invalid", invalid, "run.json unusable"},
	} {
		for _, env := range []termEnv{{}, tty} {
			var out bytes.Buffer
			err := runView(context.Background(), &out, &bytes.Buffer{}, env, c.dir, viewFlags{ui: "auto", speed: 1})
			if exitOf(err) != 1 || !strings.Contains(err.Error(), "no events.jsonl") || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v", c.name, err)
			}
			if out.Len() != 0 {
				t.Errorf("%s: output %q", c.name, out.String())
			}
		}
	}
}
