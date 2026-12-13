package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"

	"golang.org/x/term"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/pipeline"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/htmlreport"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/tui"
)

// The seams between the CLI and the engine and UI packages. They are
// variables only so the tests can stand in for Docker, the TUI, the HTML
// report and the process's signal handling; production code never reassigns
// them.
var (
	runEngine        = pipeline.Run
	writeHTMLReport  = htmlreport.Write
	runTUILive       = tui.RunLive
	runTUIReplay     = tui.RunReplay
	releaseInterrupt = func() { signal.Reset(os.Interrupt) }
)

// uiMode is how a run or a replay is shown.
type uiMode string

const (
	uiAuto  uiMode = "auto"  // tui on an interactive terminal, else plain
	uiTUI   uiMode = "tui"   // full-screen terminal UI
	uiPlain uiMode = "plain" // one line per event
	uiNone  uiMode = "none"  // nothing but the final summary (run only)
)

// parseUIMode validates a --ui value. allowNone is false for view, where
// showing nothing would make the command pointless.
func parseUIMode(s string, allowNone bool) (uiMode, error) {
	switch m := uiMode(s); m {
	case uiAuto, uiTUI, uiPlain:
		return m, nil
	case uiNone:
		if allowNone {
			return m, nil
		}
		return "", fmt.Errorf("--ui=none is not available here; use auto, tui or plain")
	}
	if allowNone {
		return "", fmt.Errorf("--ui must be auto, tui, plain or none, not %q", s)
	}
	return "", fmt.Errorf("--ui must be auto, tui or plain, not %q", s)
}

// termEnv is what UI selection depends on, gathered once so the selection
// itself is a pure function.
type termEnv struct {
	stdinTTY  bool
	stdoutTTY bool
	term      string // $TERM
	noColor   bool   // $NO_COLOR is set and non-empty
}

// interactive reports whether the TUI can run: both ends of the session are
// terminals and the terminal is not "dumb".
func (e termEnv) interactive() bool {
	return e.stdinTTY && e.stdoutTTY && e.term != "dumb"
}

// plainColor reports whether the plain renderer may colour its output: the
// output is a terminal that is not "dumb" and NO_COLOR is not set.
func (e termEnv) plainColor() bool {
	return !e.noColor && e.stdoutTTY && e.term != "dumb"
}

// detectTermEnv inspects the command's streams and environment. A stream that
// is not an *os.File (a test buffer, a pipe wrapper) is not a terminal.
func detectTermEnv(stdin io.Reader, stdout io.Writer, getenv func(string) string) termEnv {
	return termEnv{
		stdinTTY:  isTerminal(stdin),
		stdoutTTY: isTerminal(stdout),
		term:      getenv("TERM"),
		noColor:   getenv("NO_COLOR") != "",
	}
}

func isTerminal(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd())) //nolint:gosec // a file descriptor always fits in an int
}

// resolveUIMode turns the requested mode into the one to use. auto picks tui
// on an interactive terminal and plain otherwise. An explicit tui without a
// terminal fails instead of drawing a full-screen UI into a pipe.
func resolveUIMode(requested uiMode, env termEnv) (uiMode, error) {
	switch requested {
	case uiAuto:
		if env.interactive() {
			return uiTUI, nil
		}
		return uiPlain, nil
	case uiTUI:
		if !env.interactive() {
			return "", fmt.Errorf("--ui=tui needs a terminal on stdin and stdout and TERM other than \"dumb\"; use --ui=plain")
		}
	}
	return requested, nil
}
