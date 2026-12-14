package tui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// TestGrantsOnlyRunHasNotesRow: a run whose only notes are capability
// grants (a database service's opt-in, say) still has a Notes row, and the
// grants are in the frame once it is selected.
func TestGrantsOnlyRunHasNotesRow(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	grant := "service db: granted cap_add [CHOWN SETGID SETUID] and relaxed no-new-privileges"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "capability_opt_ins": []string{grant}})
	evs := []events.Event{
		{Kind: events.EventStageStarted, Time: t0, Stage: "sandbox"},
		{Kind: events.EventStageEnded, Time: t0.Add(time.Second), Stage: "sandbox", Status: "complete"},
	}
	v := replayAll(t, dir, evs, nil)
	m := v.m
	if len(m.st.notes) != 0 || len(m.arts.notes) != 0 || m.st.unknown != 0 {
		t.Fatalf("the run has notes besides the grant: %+v %+v", m.st.notes, m.arts.notes)
	}
	if !m.hasNotes() {
		t.Fatal("hasNotes is false for a run whose only note is a capability grant")
	}
	notesRow := false
	for _, r := range m.leftRows() {
		notesRow = notesRow || r.kind == lkNotes
	}
	if !notesRow {
		t.Fatal("no Notes row for a run whose only note is a capability grant")
	}
	m.leftActive, m.detailSrc, m.leftSel = true, paneLeft, "n"
	if out := plain(m.render()); !strings.Contains(out, "service db: granted cap_add") {
		t.Errorf("the grant is not in the frame:\n%s", out)
	}
}
