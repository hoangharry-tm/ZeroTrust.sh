package tui

import (
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// TestProvenByNamesOnlyTheConfirmingOracle: the PROVEN BY column and field
// name the oracle of a confirmed candidate and nothing for any other
// verdict, also when the verdict event names one (vulnapp-full's do), so
// "—" never stands beside an oracle that decided a refutation. Its field
// says why it is empty.
func TestProvenByNamesOnlyTheConfirmingOracle(t *testing.T) {
	m := replayModel(t, fixture(t, "vulnapp-full"), 100, 30, modeNone, true)
	want := map[string]string{
		"20261212-153000-a1b2-001": "canary",  // confirmed
		"20261212-153000-a1b2-002": "",        // unconfirmed; its event names canary
		"20261212-153000-a1b2-003": "browser", // confirmed
		"20261212-153000-a1b2-004": "",        // error; its event names browser
		"20261212-153000-a1b2-005": "",        // not_evaluated; its event names oob
	}
	for id, w := range want {
		c := m.st.candByID[id]
		if c == nil {
			t.Fatalf("no candidate %s", id)
		}
		if got := c.oracleName(&m.arts); got != w {
			t.Errorf("%s (%s): PROVEN BY %q, want %q", id, c.verdictOf(), got, w)
		}
	}

	s := stalledModel(t, 120, 44)
	frame := plain(s.render())
	for _, w := range []string{
		"ROUTE                                                        PROVEN BY   AGENT",
		"1 UNCONFIRMED    injection  /items                                                       —           injection",
		"PROVEN BY  — no oracle confirmed it",
	} {
		if !strings.Contains(frame, w) {
			t.Errorf("stalled frame lacks %q:\n%s", w, frame)
		}
	}
	if strings.Contains(frame, "ORACLE ") {
		t.Errorf("stalled frame still labels the field ORACLE:\n%s", frame)
	}
}

// TestNotProvenSaysWhy covers the words after the field's dash.
func TestNotProvenSaysWhy(t *testing.T) {
	for _, tc := range []struct {
		v    string
		why  runfs.NoOracle
		want string
	}{
		{"", runfs.NotConfirmed, "no verdict yet"},
		{verdictConfirmed, runfs.NoVerdictEvent, "no verdict event or pocs file names the oracle"},
		{verdictConfirmed, runfs.EventNamedNone, "its verdict event named no oracle, nor did pocs/"},
		{verdictUnconfirmed, runfs.NotConfirmed, "no oracle confirmed it"},
		{verdictError, runfs.NotConfirmed, "no oracle confirmed it"},
		{verdictNotEvaluated, runfs.NotConfirmed, "no oracle confirmed it"},
		{verdictUnknown, runfs.NotConfirmed, "no oracle confirmed it"},
	} {
		if got := notProven(tc.v, tc.why); got != tc.want {
			t.Errorf("notProven(%q, %d) = %q, want %q", tc.v, tc.why, got, tc.want)
		}
	}
}

// TestHelpKeepsItsLastLine: the help pane explains PROVEN BY, a faint
// ROUTE and CONFIRMED and, in a replay at the smallest height, still ends
// with its read-only line.
func TestHelpKeepsItsLastLine(t *testing.T) {
	for _, replay := range []bool{false, true} {
		m := replayModel(t, fixture(t, "vulnapp-full"), 80, 24, modeNone, true)
		if replay {
			m.ctl = newReplayCtl(1)
			m.done = false
		}
		m.help = true
		frame := plain(m.render())
		for _, w := range []string{"PROVEN BY       " + provenMeaning, "ROUTE           faint: the PoC request's path; the candidate gave no route", confirmedLegend, "Read-only: the only thing this screen can send the engine is cancel."} {
			if !strings.Contains(frame, w) {
				t.Errorf("replay %v: help lacks %q:\n%s", replay, w, frame)
			}
		}
	}
}
