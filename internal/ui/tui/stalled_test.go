package tui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// The stalled-agent fixture: the third specialist is invoked and then sends
// no event until the attack stage ends on its wall-clock timeout, as a real
// local-model run did while its first model reply never came.
const stalledRunID = "20261212-170000-c3d4"

var stalledBase = time.Date(2026, 12, 12, 17, 0, 0, 0, time.UTC)

func stalledAt(d string) time.Time {
	dd, err := time.ParseDuration(d)
	if err != nil {
		panic(err)
	}
	return stalledBase.Add(dd)
}

// stalledRunDir is the fixture's run directory: run.json and proxy.jsonl.
func stalledRunDir() string { return filepath.Join("testdata", "stalled-run") }

// stalledModel is the finished stalled run at w×h with its run directory
// loaded, as RunReplay sets it up.
func stalledModel(t *testing.T, w, h int) *model {
	t.Helper()
	evs := fixture(t, "stalled-agent")
	m := newModel(Options{Title: "testdata/vulnapp  local-model", RunDir: stalledRunDir()}, false, nil)
	m.setMode(modeNone, true)
	m.w, m.h = w, h
	m.setArts(loadArtifacts(stalledRunDir(), evs))
	for _, e := range evs {
		m.st.apply(e)
	}
	m.done = true
	m.st.merge(&m.arts)
	m.now = func() time.Time { return m.st.last }
	return m
}

// selectAgent puts the left-pane selection, and the detail pane, on the
// agent whose short name is short.
func selectAgent(t *testing.T, m *model, short string) {
	t.Helper()
	for _, r := range m.leftRows() {
		if r.kind == lkAgent && r.agent.Short == short {
			m.focus, m.leftActive, m.leftSel, m.detailSrc = paneLeft, true, r.key(), paneLeft
			return
		}
	}
	t.Fatalf("no agent row %q", short)
}

func agentNamed(t *testing.T, s *runState, short string) *agent {
	t.Helper()
	for _, a := range s.agents {
		if a.Short == short {
			return a
		}
	}
	t.Fatalf("no agent %q", short)
	return nil
}

// TestStalledAgentRunsToTheAttackEnd: the agent invoked last, which sent no
// event after its invocation, is active until the attack stage ended; the
// agents before it keep their last-event spans, the planner too: the engine
// runs it once, before its specialists, so its span is its own events'.
func TestStalledAgentRunsToTheAttackEnd(t *testing.T) {
	m := stalledModel(t, 120, 44)
	now := m.clock()
	for _, tc := range []struct {
		short string
		want  time.Duration
	}{
		{"planner", stalledAt("1m40.2s").Sub(stalledAt("12.3s"))},
		{"injection", stalledAt("7m20s").Sub(stalledAt("1m40.3s"))},
		{"ssrf-1", stalledAt("13m30s").Sub(stalledAt("7m20.1s"))},
		{"ssrf-2", stalledAt("1h0m12.2s").Sub(stalledAt("13m30.1s"))},
	} {
		if got := spanOf(m.st, agentNamed(t, m.st, tc.short), now); got != tc.want {
			t.Errorf("%s span = %v, want %v", tc.short, got, tc.want)
		}
	}
	frame := plain(m.render())
	if !strings.Contains(frame, "└ ssrf-2      ━━━━━━━━━━━━━  46:42   0") {
		t.Errorf("the ssrf-2 row does not show 46:42 active:\n%s", frame)
	}
}

// TestStalledAgentWhileTheAttackRuns: in a live run, before the attack stage
// ends, the agent invoked last is active up to now; an earlier clock than
// its last event changes nothing, and a stage that has not started yet
// extends nothing.
func TestStalledAgentWhileTheAttackRuns(t *testing.T) {
	evs := fixture(t, "stalled-agent")
	cut := -1
	for i, e := range evs {
		if e.Kind == events.EventStageEnded && e.Stage == "attack" {
			cut = i
		}
	}
	if cut < 0 {
		t.Fatal("the fixture has no attack stage_ended")
	}
	s := newRunState()
	for _, e := range evs[:cut] {
		s.apply(e)
	}
	a := agentNamed(t, s, "ssrf-2")
	if got := spanOf(s, a, stalledAt("23m30.1s")); got != 10*time.Minute {
		t.Errorf("live span = %v, want 10m0s", got)
	}
	if got := spanOf(s, a, stalledAt("1m")); got != 0 {
		t.Errorf("span with a clock before its invocation = %v, want 0", got)
	}
	if got := spanOf(s, agentNamed(t, s, "ssrf-1"), stalledAt("23m30.1s")); got != stalledAt("13m30s").Sub(stalledAt("7m20.1s")) {
		t.Errorf("an earlier agent's span runs on: %v", got)
	}
	// The same agent with no attack stage on record is not extended.
	s2 := newRunState()
	for _, e := range evs[:cut] {
		if e.Stage == "attack" && (e.Kind == events.EventStageStarted || e.Kind == events.EventStageEnded) {
			continue
		}
		s2.apply(e)
	}
	if got := spanOf(s2, agentNamed(t, s2, "ssrf-2"), stalledAt("23m30.1s")); got != 0 {
		t.Errorf("span without an attack stage = %v, want 0", got)
	}
}

// TestStalledAgentDetailSaysWhy: the detail of the agent invoked last names
// when its time ends and why; an earlier agent's detail does not.
func TestStalledAgentDetailSaysWhy(t *testing.T) {
	m := stalledModel(t, 120, 44)
	selectAgent(t, m, "ssrf-2")
	frame := plain(m.render())
	for _, want := range []string{
		"ACTIVE     46:42",
		"LAST EVENT 17:13:30.100",
		"UNTIL      18:00:12.200, the end of the attack stage",
		"NOTE       This agent sent no event after LAST EVENT.",
	} {
		if !strings.Contains(frame, want) {
			t.Errorf("ssrf-2 detail lacks %q:\n%s", want, frame)
		}
	}
	selectAgent(t, m, "ssrf-1")
	frame = plain(m.render())
	if strings.Contains(frame, "UNTIL ") || strings.Contains(frame, "This agent sent no event") {
		t.Errorf("ssrf-1 detail claims it ran on:\n%s", frame)
	}
}

// TestGoldenStalledRun pins the stalled run at 120×44, with its run
// directory, on each candidate and on the stalled agent, and at 80×24
// (agents unfolded with a for the agent), where the detail pane is too short for the
// explanation and the note: its last row counts the rows below.
func TestGoldenStalledRun(t *testing.T) {
	for _, tc := range []struct {
		name, cand, agent string
		w, h              int
	}{
		{"cand-1", stalledRunID + "-001", "", 120, 44},
		{"cand-2", stalledRunID + "-002", "", 120, 44},
		{"agent-ssrf-2", "", "ssrf-2", 120, 44},
		{"cand-1-80x24", stalledRunID + "-001", "", 80, 24},
		{"agent-ssrf-2-80x24", "", "ssrf-2", 80, 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := stalledModel(t, tc.w, tc.h)
			if tc.h < 30 && tc.agent != "" {
				m.Update(keyMsg("a"))
			}
			if tc.agent != "" {
				selectAgent(t, m, tc.agent)
			} else {
				m.candSel = tc.cand
			}
			out := plain(m.render())
			checkFrame(t, out, tc.w, tc.h)
			golden.RequireEqual(t, out)
		})
	}
}

// TestToolsColumnCountsToolCalls: the agent column counts tool calls and is
// headed TOOLS, and the agent detail says TOOL CALLS. The injection agent
// made two tool calls on four model calls, so neither LLM calls nor model
// replies can pass for the count.
func TestToolsColumnCountsToolCalls(t *testing.T) {
	m := stalledModel(t, 120, 44)
	frame := plain(m.render())
	for _, want := range []string{"AGENT         TIME               TOOLS", "├ injection   ━╸───────────   5:39   2"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "CALLS") {
		t.Errorf("frame still says CALLS:\n%s", frame)
	}
	selectAgent(t, m, "injection")
	if frame = plain(m.render()); !strings.Contains(frame, "TOOL CALLS 2") {
		t.Errorf("injection detail lacks TOOL CALLS 2:\n%s", frame)
	}
}

// heldEvents: the attack stage starts at stalledBase, agent x is invoked
// at +1s and sends its last event at last, and the attack stage ends with
// end (status partial; a zero end is a stage_ended event with no time).
func heldEvents(last time.Duration, end time.Time) []events.Event {
	return []events.Event{
		{Seq: 1, Time: stalledBase, Kind: events.EventStageStarted, Stage: "attack"},
		{Seq: 2, Time: stalledBase.Add(time.Second), Kind: events.EventAgentInvoked, Stage: "attack", Agent: "exploit-x-0"},
		{Seq: 3, Time: stalledBase.Add(last), Kind: events.EventBudgetTick, Stage: "attack", Agent: "exploit-x-0"},
		{Seq: 4, Time: end, Kind: events.EventStageEnded, Stage: "attack", Status: "partial"},
	}
}

// TestHeldUntilNeedsAnEnd: an attack stage that ended with no time on
// record (a stage_ended event without one) has no end to run the last
// agent to: it is not running, so the agent is not held to now either, and
// its span is its own events'.
func TestHeldUntilNeedsAnEnd(t *testing.T) {
	s := newRunState()
	for _, e := range heldEvents(2*time.Second, time.Time{}) {
		s.apply(e)
	}
	now := stalledBase.Add(time.Hour)
	if h := s.heldUntil(now); !h.IsZero() {
		t.Errorf("heldUntil = %v, want none for an attack stage ended with no time", h)
	}
	if a := s.agentByName["exploit-x-0"]; a == nil || spanOf(s, a, now) != time.Second {
		t.Errorf("span of the last agent is not its own events' (1s)")
	}
}

// TestUntilNeedsASecond: the agent invoked last is held to the end of the
// attack stage, but the detail says so (UNTIL, NOTE) only when that adds a
// second or more past its last event; under a second it is the agent's own
// time, rounded away by every clock the pane shows.
func TestUntilNeedsASecond(t *testing.T) {
	for _, tc := range []struct {
		gap  time.Duration
		want bool
	}{
		{0, false},
		{999 * time.Millisecond, false},
		{time.Second, true},
		{time.Minute, true},
	} {
		evs := heldEvents(10*time.Second, stalledBase.Add(10*time.Second+tc.gap))
		m := replayModel(t, evs, 120, 44, modeNone, true)
		selectAgent(t, m, "x")
		frame := plain(m.render())
		if got := strings.Contains(frame, "UNTIL      ") && strings.Contains(frame, "NOTE       This agent sent no event"); got != tc.want {
			t.Errorf("%v past its last event: UNTIL and NOTE shown = %v, want %v:\n%s", tc.gap, got, tc.want, frame)
		}
	}
}

// spanOf is runState.span without its ok flag, for tests of the duration.
func spanOf(s *runState, a *agent, now time.Time) time.Duration {
	d, _ := s.span(a, now)
	return d
}
