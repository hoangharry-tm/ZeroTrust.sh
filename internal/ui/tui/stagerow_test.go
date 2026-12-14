package tui

import (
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
