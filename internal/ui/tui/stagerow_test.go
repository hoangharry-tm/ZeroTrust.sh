package tui

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestStageRowLongDurations: a stage row keeps a space between its status
// word and its duration, and both whole, for a stage of ten minutes or
// more and of an hour or more (and of ten hours, which only cuts the
// narrow status word, with an ellipsis), in the narrow left pane of an 80x24 screen
// and the wide one of 120x44.
func TestStageRowLongDurations(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{55*time.Minute + 33500*time.Millisecond, "55:33.5"},
		{time.Hour + 12*time.Second + 200*time.Millisecond, "1:00:12"},
		{9*time.Hour + 59*time.Minute + 59*time.Second, "9:59:59"},
		{10*time.Hour + 5*time.Second, "10:00:05"},
	} {
		for _, size := range [][2]int{{80, 24}, {120, 44}} {
			m := replayModel(t, nil, size[0], size[1], modeNone, true)
			st := &stage{key: "attack", Name: "attack", Status: statusPartial, Start: t0, End: t0.Add(tc.d)}
			tw := computeLayout(m.w, m.h).LeftW - 4
			row := lineText(m.leftRow(leftRow{kind: lkStage, stage: st}, tw, false))
			// Past ten hours the duration takes a column more; the
			// narrow status word gives it up, visibly.
			word := "partial "
			if tc.d >= 10*time.Hour && size[0] == 80 {
				word = "parti… "
			}
			if !strings.Contains(row, word) || !strings.HasSuffix(strings.TrimRight(row, " "), " "+tc.want) {
				t.Errorf("%v at %dx%d: row %q, want the whole status word and %q after a space", tc.d, size[0], size[1], row, tc.want)
			}
		}
	}
	// Every engine stage name stays whole beside its status in the narrow
	// column.
	m := replayModel(t, nil, 80, 24, modeNone, true)
	tw := computeLayout(m.w, m.h).LeftW - 4
	for _, name := range []string{"sandbox", "recon", "oracle", "attack", "confirm", "teardown", "report"} {
		st := &stage{key: name, Name: name, Status: statusPartial, Start: t0, End: t0.Add(time.Hour)}
		if row := lineText(m.leftRow(leftRow{kind: lkStage, stage: st}, tw, false)); !strings.Contains(row, name+" ") || strings.Contains(row, "…") {
			t.Errorf("narrow row %q cuts the name or the status", row)
		}
	}
}

// TestDetailOverflowSaysMore: at 80x24 the unconfirmed candidate's
// explanation and the stalled agent's note are longer than the detail
// pane. The pane never cuts them silently: its last row counts the rows
// below, a scrolled pane's first row those above, and scrolling brings
// every row into view.
func TestDetailOverflowSaysMore(t *testing.T) {
	m := stalledModel(t, 80, 24)
	m.candSel = stalledRunID + "-001"
	frame := plain(m.render())
	if !strings.Contains(frame, "│   ↓ 5 more ") || strings.Contains(frame, "│   ↑ ") {
		t.Errorf("top of the pane: want only a ↓ count:\n%s", frame)
	}
	seen := ""
	for off := 0; off < 20; off++ {
		m.detailOff = off
		f := plain(m.render())
		seen += f
		if off > 0 && !strings.Contains(f, "↑ "+strconv.Itoa(min(off, m.detailOff)+1)+" more") {
			t.Errorf("offset %d: no ↑ count:\n%s", off, f)
		}
	}
	if m.detailOff != 4 {
		t.Errorf("the pane scrolls to %d, want 4", m.detailOff)
	}
	if f := plain(m.render()); strings.Contains(f, "│   ↓ ") {
		t.Errorf("scrolled to the end, the pane still says ↓:\n%s", f)
	}
	for _, part := range []string{"No request or response", "is recorded for a", "only, and proxy.jsonl", "does not say which", "candidate an exchange", "belongs to."} {
		if !strings.Contains(seen, part) {
			t.Errorf("no offset shows %q", part)
		}
	}

	a := stalledModel(t, 80, 24)
	a.Update(keyMsg("a"))
	selectAgent(t, a, "ssrf-2")
	if f := plain(a.render()); !strings.Contains(f, "│   ↓ 6 more ") {
		t.Errorf("the stalled agent's note is cut with no count:\n%s", f)
	}
}

// TestDetailOverflowShortPane: a detail pane of two rows shows a content
// row above the ↓ count, and no ↑ count, so scrolling still reaches every
// row; one of a single row has room for content only.
func TestDetailOverflowShortPane(t *testing.T) {
	m := stalledModel(t, 80, 24)
	m.candSel = stalledRunID + "-001"
	lay := computeLayout(80, 24)
	lay.TopH = 6 // 4 inner rows: the head, 2 rows, the compact foot
	total := len(m.detail(lay.RightW-2, lay.TopH-2, lay.Compact).main)
	for off := 0; off < 12; off++ {
		m.detailOff = off
		rows := m.detailPane(lay)
		// Two rows: the content row at the offset, then the count of the
		// rows from the second on, until the last two are in view.
		want := "│   ↓ " + strconv.Itoa(total-1-min(off, total-2)) + " more"
		if off >= total-2 {
			want = ""
		}
		if got := strings.TrimRight(strings.TrimSuffix(lineText(rows[3]), "│"), " "); want != "" && got != want {
			t.Errorf("offset %d: count row %q, want %q", off, got, want)
		}
		mid := lineText(rows[2]) + "\n" + lineText(rows[3])
		if strings.Contains(mid, "↑") || strings.Count(mid, "more") > 1 {
			t.Errorf("offset %d: the two rows are %q", off, mid)
		}
		if strings.Contains(lineText(rows[2]), "more") {
			t.Errorf("offset %d: the content row is a count: %q", off, lineText(rows[2]))
		}
	}
	lay.TopH = 5
	m.detailOff = 0
	if rows := m.detailPane(lay); strings.Contains(lineText(rows[2]), "more") {
		t.Errorf("a one-row pane shows a count in place of its content: %q", lineText(rows[2]))
	}
}
