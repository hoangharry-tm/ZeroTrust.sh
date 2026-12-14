package tui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// TestEmptyStageNameShownAsDash: a stage event that names no stage shows
// "—" (faint) in the TUI's stage row, its detail title and the key bar,
// and report.html's Stages table shows "—" for a manifest stage with no
// name, never a blank cell or "".
func TestEmptyStageNameShownAsDash(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"manifest": map[string]any{"run_id": "r1", "stages": []map[string]any{{"stage": "", "status": "running"}}}})
	evs := []events.Event{{Kind: events.EventStageStarted, Time: t0}}
	v := replayAll(t, dir, evs, nil)
	m := v.m
	m.done = false
	var st *stage
	for _, r := range m.leftRows() {
		if r.kind == lkStage && r.stage.Name == "" {
			st = r.stage
			if got := strings.TrimSpace(lineText(m.leftRow(r, 40, false))); !strings.HasPrefix(got, "—") {
				t.Errorf("stage row = %q, want it to start with —", got)
			}
			for _, c := range m.leftRow(r, 40, false) {
				if strings.HasPrefix(c.text, "—") && c.role != rFaint {
					t.Errorf("the — of an unnamed stage is not faint: %+v", c)
				}
			}
		}
	}
	if st == nil || st.Name != "" || st.Status != statusRunning {
		t.Fatalf("no running unnamed stage: %+v", st)
	}
	if got := m.stageDetail(st, 60).title; got != "STAGE  —" {
		t.Errorf("detail title = %q, want %q", got, "STAGE  —")
	}
	if got := m.modeWord(); got != "—" {
		t.Errorf("key bar = %q, want —", got)
	}
	if !strings.Contains(v.page, `<tr><td class="mono name empty">—</td>`) {
		t.Error("report.html's Stages table does not show the unnamed stage as —")
	}
}
