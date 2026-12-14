package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// fixture reads one of the shared events fixtures.
func fixture(t testing.TB, name string) []events.Event {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "events", "testdata", name+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	evs, err := events.ReadJSONL(f)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return evs
}

// replayModel is a finished-replay model with evs applied, sized w×h, in a
// fixed colour mode, with a fixed clock.
func replayModel(t testing.TB, evs []events.Event, w, h int, mode colorMode, done bool) *model {
	t.Helper()
	m := newModel(Options{Title: "testdata/vulnapp  scripted-model"}, false, nil)
	m.setMode(mode, true)
	m.w, m.h = w, h
	for _, e := range evs {
		m.st.apply(e)
	}
	if done {
		m.done = true
		m.st.merge(&m.arts)
	}
	m.now = func() time.Time { return m.st.last }
	return m
}

// plain is the rendered frame with SGR styling removed.
func plain(s string) string { return ansi.Strip(s) }

func lines(s string) []string { return strings.Split(s, "\n") }

// exchangeOf is k's exchange in a frame that has applied every event the
// plan was made from: a finished view's.
func exchangeOf(k *toolCall, a artifacts) *exchange {
	return callExchange(k, a, a.plan.events)
}

// planned is the plan's call named ref, or nil.
func planned(a artifacts, ref callRef) *toolCall {
	for _, k := range a.plan.byCalled {
		if k.ref == ref {
			return k
		}
	}
	return nil
}
