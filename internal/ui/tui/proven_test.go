package tui

import (
	"strings"
	"testing"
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
		if got := c.oracleOf(); got != w {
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
	for v, want := range map[string]string{
		"":                  "no verdict yet",
		verdictConfirmed:    "the verdict event named no oracle",
		verdictUnconfirmed:  "no oracle confirmed it",
		verdictError:        "no oracle confirmed it",
		verdictNotEvaluated: "no oracle confirmed it",
		verdictUnknown:      "no oracle confirmed it",
	} {
		if got := notProven(v); got != want {
			t.Errorf("notProven(%q) = %q, want %q", v, got, want)
		}
	}
}

// TestHelpKeepsItsLastLine: the help pane explains PROVEN BY and, in a
// replay at the smallest height, still ends with its read-only line.
func TestHelpKeepsItsLastLine(t *testing.T) {
	for _, replay := range []bool{false, true} {
		m := replayModel(t, fixture(t, "vulnapp-full"), 80, 24, modeNone, true)
		if replay {
			m.ctl = newReplayCtl(1)
			m.done = false
		}
		m.help = true
		frame := plain(m.render())
		for _, w := range []string{"PROVEN BY       " + provenMeaning, "Read-only: the only thing this screen can send the engine is cancel."} {
			if !strings.Contains(frame, w) {
				t.Errorf("replay %v: help lacks %q:\n%s", replay, w, frame)
			}
		}
	}
}
