//go:build unix

package tui

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func TestSignalFilter(t *testing.T) {
	m := newModel(Options{}, true, nil)
	if _, ok := signalFilter(m, tea.QuitMsg{}).(interruptMsg); !ok {
		t.Error("a QuitMsg the model did not ask for (SIGTERM) is not handled like ctrl+c")
	}
	if _, ok := signalFilter(m, tea.InterruptMsg{}).(interruptMsg); !ok {
		t.Error("SIGINT is not handled like ctrl+c")
	}
	m.quitting = true
	if _, ok := signalFilter(m, tea.QuitMsg{}).(tea.QuitMsg); !ok {
		t.Error("the model's own tea.Quit was intercepted")
	}
}

// TestLiveSIGTERMCancelsAndWaits: SIGTERM while a live run goes makes the
// TUI cancel the run itself and keep showing it until done, so the caller
// never sees the TUI gone while the run's cancellation is still in flight.
func TestLiveSIGTERMCancelsAndWaits(t *testing.T) {
	// Our own subscription keeps the test process alive whatever the TUI's
	// signal handling does.
	ours := make(chan os.Signal, 4)
	signal.Notify(ours, syscall.SIGTERM)
	defer signal.Stop(ours)

	h := startLive(t, context.Background(), nil)
	defer h.close()
	time.Sleep(300 * time.Millisecond) // let the program install its handler
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "cancel() after SIGTERM", func() bool { return h.cancelled.Load() == 1 })
	if _, ok := h.returned(300 * time.Millisecond); ok {
		t.Fatal("RunLive returned on SIGTERM before done was closed")
	}
	close(h.done)
	if _, ok := h.returned(5 * time.Second); !ok {
		t.Fatal("RunLive did not return after done")
	}
}
