package tui

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	plainui "github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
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
	// The detail pane's title and the key bar: "—", faint.
	m.leftActive, m.detailSrc, m.leftSel = true, paneLeft, "s:"
	lay := computeLayout(m.w, m.h)
	top := m.detailPane(lay)[0]
	if got := lineText(top); !strings.Contains(got, " STAGE  — ") {
		t.Errorf("detail title row = %q, want STAGE  —", got)
	}
	if !hasFaintDash(top) {
		t.Errorf("the detail title's — is not faint: %+v", top)
	}
	if got := m.modeWord(); got != "—" {
		t.Errorf("key bar = %q, want —", got)
	}
	if bar := m.keybar(lay); !hasFaintDash(bar) {
		t.Errorf("the key bar's — is not faint: %+v", bar)
	}
	if !strings.Contains(v.page, `<tr><td class="mono name empty">—</td>`) {
		t.Error("report.html's Stages table does not show the unnamed stage as —")
	}
	// plain: "—" in the stage column, painted like the faint elapsed
	// time beside it in a colour replay.
	if !regexp.MustCompile(`(?m)^ +0:00  — +started$`).MatchString(v.plain) {
		t.Errorf("plain does not show the unnamed stage as —:\n%s", v.plain)
	}
	var buf bytes.Buffer
	r := plainui.New(&buf, true)
	for _, e := range evs {
		r.Handle(e)
	}
	r.Close()
	m2 := regexp.MustCompile("\x1b\\[([0-9;]+)m +0:00\x1b\\[0m  \x1b\\[([0-9;]+)m— +\x1b\\[0m").FindStringSubmatch(buf.String())
	if m2 == nil || m2[1] != m2[2] {
		t.Errorf("a colour plain replay does not paint the — faint: %q", buf.String())
	}
}

// hasFaintDash reports whether l has a faint segment that is "—".
func hasFaintDash(l line) bool {
	for _, c := range l {
		if strings.TrimSpace(c.text) == "—" && c.role == rFaint {
			return true
		}
	}
	return false
}
