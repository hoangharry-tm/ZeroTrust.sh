// Package tui is the interactive terminal UI. This file is a stand-in with
// the contract's API only, so the CLI wiring compiles on a branch where the
// real TUI is not built; it is dropped when the real package is merged.
package tui

import (
	"context"
	"errors"
	"io"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// Options configures RunLive and RunReplay.
type Options struct {
	RunDir    string    // replay: run directory; live: output dir once known (may be "")
	Speed     float64   // replay speed multiplier (> 0); ignored live
	Input     io.Reader // nil = os.Stdin
	Output    io.Writer // nil = os.Stdout
	Title     string    // header text, preformatted by the caller
	BudgetUSD float64   // 0 = no cap shown
}

var errNotBuilt = errors.New("tui: not built in this branch")

// RunLive renders a live run: it subscribes to bus first, then calls start
// once to launch the engine. In this stand-in it always fails, without
// calling start.
func RunLive(_ context.Context, _ context.CancelFunc, _ *events.Bus, _ <-chan struct{}, _ func(), _ Options) error {
	return errNotBuilt
}

// RunReplay renders a finished run. In this stand-in it always fails.
func RunReplay(_ context.Context, _ []events.Event, _ Options) error {
	return errNotBuilt
}
