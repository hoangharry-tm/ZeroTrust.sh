package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// TestSaturatedSpanIsUnknown: an agent whose last event, and a call whose
// return, is stamped in year 9999 has a span the time package saturates
// at 2562047 hours. No pane shows that as a duration: the agents pane
// (row, bar and its detail) and the call pane say "—", and the agent row
// draws no bar.
func TestSaturatedSpanIsUnknown(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	far := time.Date(9999, 12, 30, 0, 0, 0, 0, time.UTC)
	evs := seqd(t0,
		ev(t0, time.Second, events.EventToolCalled, "x", "http_request", "GET", "/a", 0),
		events.Event{Time: far, Kind: events.EventToolReturned, Stage: "attack", Agent: "x", Tool: "http_request", Method: "GET", Route: "/a", HTTPStatus: 200},
	)
	m := replayModel(t, evs, 140, 48, modeNone, true)
	k := selectCall(t, m, "x", "/a")

	if d, ok := m.st.span(agentNamed(t, m.st, "x"), m.clock()); ok {
		t.Errorf("span of a year-9999 end: %v, ok; want unknown", d)
	}
	frame := plain(m.render())
	if strings.Contains(frame, "2562047") {
		t.Errorf("frame shows the saturated duration:\n%s", frame)
	}
	row := ""
	for _, l := range lines(frame) {
		if strings.Contains(l, " x ") || strings.Contains(l, "x  ") {
			if strings.Contains(l, "━") || strings.Contains(l, "—") {
				row = l
			}
		}
	}
	for _, l := range m.leftPane(computeLayout(m.w, m.h)) {
		if txt := lineText(l); strings.Contains(txt, "x ") && strings.Contains(txt, "—") && !strings.Contains(txt, "━") {
			row = txt
		}
	}
	if row == "" {
		t.Errorf("no agent row with \"—\" and no bar in:\n%s", frame)
	}

	var call []string
	for _, l := range m.callDetail(k, 100, 40, false).foot {
		call = append(call, lineText(l))
	}
	joined := strings.Join(call, "\n")
	if strings.Contains(joined, "2562047") {
		t.Errorf("call pane shows the saturated duration:\n%s", joined)
	}
	if !strings.Contains(joined, "TIME") || !strings.Contains(joined, "—") {
		t.Errorf("call pane has no unknown TIME:\n%s", joined)
	}
	for _, l := range m.agentDetail(agentNamed(t, m.st, "x"), 80).main {
		if strings.Contains(lineText(l), "2562047") {
			t.Errorf("agent detail shows the saturated duration: %q", lineText(l))
		}
	}
}
