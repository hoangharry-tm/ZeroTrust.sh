package tui

import (
	"bytes"
	"path/filepath"
	"regexp"
	"slices"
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
	// A named stage's title has no faint part.
	m.leftSel = "s:recon"
	top = m.detailPane(lay)[0]
	if got := lineText(top); !strings.Contains(got, " STAGE  recon ") {
		t.Errorf("detail title row = %q, want STAGE  recon", got)
	}
	for _, c := range top {
		if c.role == rFaint {
			t.Errorf("a named stage's detail title has a faint part: %+v", top)
		}
	}
	if !strings.Contains(v.page, `<tr><td class="mono name empty">—</td>`) {
		t.Error("report.html's Stages table does not show the unnamed stage as —")
	}
	// plain: "—" in the stage column of both stage lines, the column as
	// wide as any other stage's; the ended line is replayed here, as the
	// TUI checks above need the stage still running.
	plainEvs := append(slices.Clone(evs), events.Event{Kind: events.EventStageEnded, Time: t0.Add(time.Second), Status: "failed"})
	out := plainReplay(t, dir, plainEvs)
	lines := strings.Split(out, "\n")
	if len(lines) < 2 || lines[0] != "   0:00  —         started" || lines[1] != "   0:01  —         failed         1.0s" {
		t.Errorf("plain stage lines:\n%s\nwant\n   0:00  —         started\n   0:01  —         failed         1.0s", out)
	}
	var buf bytes.Buffer
	r := plainui.New(&buf, true)
	for _, e := range plainEvs {
		r.Handle(e)
	}
	r.Close()
	faint := regexp.MustCompile("\x1b\\[([0-9;]+)m +0:0([01])\x1b\\[0m  \x1b\\[([0-9;]+)m— {7}\x1b\\[0m  ").FindAllStringSubmatch(buf.String(), -1)
	if len(faint) != 2 {
		t.Fatalf("a colour plain replay: %d stage lines with a painted —, want 2: %q", len(faint), buf.String())
	}
	for _, f := range faint {
		if f[1] != f[3] {
			t.Errorf("0:0%s: the — is painted %q, not faint like the time (%q)", f[2], f[3], f[1])
		}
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
