package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/tui"
)

// viewFlags holds the parsed `view` flags.
type viewFlags struct {
	ui    string
	speed float64
	html  bool
	// speedSet is whether --speed was given, so a view with nothing to
	// replay can say that it has no effect.
	speedSet bool
}

// viewMaxEventsBytes caps the events.jsonl that view reads (a variable only
// so a test can lower it).
var viewMaxEventsBytes int64 = runfs.MaxEventsBytes

// viewMaxGap caps each (already speed-scaled) wait of a plain replay, so a
// long model call or a stalled stage does not freeze the output.
const viewMaxGap = 5 * time.Second

func newViewCmd() *cobra.Command {
	var f viewFlags
	cmd := &cobra.Command{
		Use:   "view RUN_DIR",
		Short: "Replay a finished run from its events.jsonl, or regenerate its report.html",
		Long: "view replays a finished run from RUN_DIR/events.jsonl, in the tui or as plain\n" +
			"lines, with the run's own timing divided by --speed. A truncated last line (an\n" +
			"interrupted run) is reported as a warning and the events before it are shown.\n" +
			"Verdicts come from RUN_DIR/run.json when it decodes, else from the events, with\n" +
			"a warning. A run directory with no events.jsonl shows run.json's results and\n" +
			"pocs/ alone, with nothing to replay; run.json must then be valid.\n" +
			"With --html it (re)generates RUN_DIR/report.html from the files in RUN_DIR,\n" +
			"prints its path, and exits without a replay.\n\n" +
			"Exit status: 0 on success, 1 on any error.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env := detectTermEnv(cmd.InOrStdin(), cmd.OutOrStdout(), os.Getenv)
			f.speedSet = cmd.Flags().Changed("speed")
			return runView(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), env, args[0], f)
		},
	}
	fs := cmd.Flags()
	fs.StringVar(&f.ui, "ui", string(uiAuto), "how to replay: auto (tui when stdin and stdout are terminals and TERM\n"+
		"is not dumb, else plain), tui or plain (coloured only on a terminal, never under\n"+
		"NO_COLOR or TERM=dumb)")
	fs.Float64Var(&f.speed, "speed", 1, "replay speed multiplier (> 0; 1 is real time, inf shows everything at once);\n"+
		"plain replay also shortens any single wait to at most 5s")
	fs.BoolVar(&f.html, "html", false, "(re)generate RUN_DIR/report.html, print its path and exit")
	return cmd
}

// runView validates the arguments, then either writes report.html or
// replays events.jsonl. A run directory with no events.jsonl is shown from
// run.json and pocs/ alone, which run.json must then make possible: a
// missing or invalid one is an error there. Every error exits 1.
func runView(ctx context.Context, out, errOut io.Writer, env termEnv, runDir string, f viewFlags) error {
	requested, err := parseUIMode(f.ui, false)
	if err != nil {
		return exitCode(1, fmt.Errorf("view: %w", err))
	}
	if math.IsNaN(f.speed) || f.speed <= 0 {
		return exitCode(1, fmt.Errorf("view: --speed must be > 0, not %v", f.speed))
	}
	if err := checkRunDir(runDir); err != nil {
		return exitCode(1, fmt.Errorf("view: %w", err))
	}

	if f.html {
		path, err := writeHTMLReport(runDir)
		if err != nil {
			return exitCode(1, fmt.Errorf("view: report.html: %w", err))
		}
		_, _ = fmt.Fprintln(out, path)
		return nil
	}

	mode, err := resolveUIMode(requested, env)
	if err != nil {
		return exitCode(1, fmt.Errorf("view: %w", err))
	}
	evs, warning, err := loadEvents(runDir)
	noEvents := false
	if errors.Is(err, fs.ErrNotExist) {
		// No events.jsonl: the results alone, which only a valid run.json
		// gives.
		if _, jerr := plain.LoadRunJSON(runDir); jerr != nil {
			return exitCode(1, fmt.Errorf("view: no events.jsonl, and run.json cannot stand in for it: %s", runJSONProblem(jerr)))
		}
		noEvents, err = true, nil
	}
	if err != nil {
		return exitCode(1, fmt.Errorf("view: %w", err))
	}
	if noEvents && f.speedSet {
		printWarning(errOut, "--speed has no effect: "+runfs.NoEventsNote)
	}

	switch mode {
	case uiTUI:
		title := "replay " + runfs.RunDirName(runDir)
		if noEvents {
			title = runfs.NoEventsNote + " · " + runfs.RunDirName(runDir)
		}
		err = runTUISafely(func() error {
			return runTUIReplay(ctx, evs, tui.Options{RunDir: runDir, Speed: f.speed, Title: title, NoEvents: noEvents})
		})
		// The warning would be hidden by the full-screen tui; say it after.
		printWarning(errOut, warning)
		if err != nil {
			return exitCode(1, fmt.Errorf("view: tui: %w", err))
		}
	default:
		printWarning(errOut, warning)
		r := plain.New(out, env.plainColor())
		r.UsePoCKinds(plain.LoadPoCKinds(runDir))
		// A decoded run.json decides every verdict printed, as in the tui
		// and report.html; without one the events' verdicts are printed,
		// and stderr says so.
		if j, err := plain.LoadRunJSON(runDir); err == nil {
			r.UseRunJSON(j)
		} else {
			printWarning(errOut, runJSONWarning(err))
		}
		if noEvents {
			r.Notice("results", runfs.NoEventsNote)
			r.Recorded() // the stages, timing and usage run.json records
		}
		err = events.Replay(ctx, evs, events.ReplayOptions{Speed: f.speed, MaxGap: viewMaxGap}, func(e events.Event) bool {
			r.Handle(e)
			return true
		})
		if warning != "" || err != nil {
			r.Incomplete() // a truncated file or a stopped replay: its last budget is not final
		}
		r.Close()
		if err != nil {
			return exitCode(1, fmt.Errorf("view: replay: %w", err))
		}
	}
	return nil
}

// checkRunDir fails unless dir exists and is a directory.
func checkRunDir(dir string) error {
	if dir == "" {
		return errors.New("run directory is required")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("run directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("run directory %s is not a directory", dir)
	}
	return nil
}

// loadEvents reads runDir/events.jsonl. A truncated last line is not fatal:
// the events before it come back with a warning to show. Any other problem,
// or a file with no events, is an error. The file must be a regular file (a
// symlink is not followed, a FIFO is refused without blocking) of at most
// runfs.MaxEventsBytes; a larger one is an error, never a silent cut.
func loadEvents(runDir string) ([]events.Event, string, error) {
	path := filepath.Join(runDir, "events.jsonl")
	f, err := runfs.Open(path)
	if err != nil {
		return nil, "", fmt.Errorf("events.jsonl: %w", err)
	}
	defer func() { _ = f.Close() }()
	evs, err := events.ReadJSONL(runfs.LimitReader(f, viewMaxEventsBytes))
	var warning string
	switch {
	case errors.Is(err, events.ErrTruncated):
		warning = fmt.Sprintf("%v; showing the %d event(s) before it", err, len(evs))
	case err != nil:
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	if len(evs) == 0 {
		return nil, "", fmt.Errorf("%s holds no events", path)
	}
	return evs, warning, nil
}

// runJSONProblem is why run.json cannot be used, in runJSONWarning's
// words, without what that warning says follows from it.
func runJSONProblem(err error) string {
	var bad *runfs.InvalidRunJSON
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "run.json not found"
	case errors.As(err, &bad):
		return sanitize.LineLimit("run.json unusable: "+bad.Reason, runfs.MaxNoteBytes)
	}
	return sanitize.LineLimit(runfs.ReadNote("run.json", err), runfs.MaxNoteBytes)
}

// runJSONWarning is the warning for a run.json a plain replay cannot use:
// missing, unreadable, or not valid by the rule every view shares
// (runfs.DecodeRunJSON). A read error is named as the TUI names it,
// "run.json could not be read: <cause>" (runfs.ReadNote), without the
// path it may carry; the warning is sanitised to one line all the same.
func runJSONWarning(err error) string {
	var bad *runfs.InvalidRunJSON
	var w string
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "run.json not found: verdicts come from events.jsonl only"
	case errors.As(err, &bad):
		w = "run.json unusable: " + bad.Reason
	default:
		w = runfs.ReadNote("run.json", err) // the TUI's wording; the cause alone, no path
	}
	return sanitize.LineLimit(w+"; verdicts come from events.jsonl only", runfs.MaxNoteBytes)
}

func printWarning(w io.Writer, warning string) {
	if warning != "" {
		_, _ = fmt.Fprintf(w, "zerotrust: warning: %s\n", warning)
	}
}
