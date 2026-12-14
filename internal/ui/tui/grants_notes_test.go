package tui

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// Capability grants have their own list in every view, capped at
// runfs.MaxGrants with one note for the rest, so however many there are
// they never push out a shared note (orphan, display fields, unknown
// kinds), and the output stays bounded.
func TestGrantsHaveTheirOwnCappedList(t *testing.T) {
	for _, n := range []int{runfs.MaxGrants + 50, 10000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			grants := make([]string, n)
			for i := range grants {
				grants[i] = fmt.Sprintf("service s%d: granted cap_add [CHOWN] and relaxed no-new-privileges", i)
			}
			run := map[string]any{"run_id": "r1", "capability_opt_ins": grants, "recon_gaps": 5}
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "run.json"), run)
			raw, err := json.Marshal(run)
			if err != nil {
				t.Fatal(err)
			}
			j, err := runfs.DecodeRunJSON(raw)
			if err != nil {
				t.Fatal(err)
			}
			evs := append(submitted("A", "/a", ""), events.Event{Kind: "future_kind", Time: time.Date(2026, 12, 12, 12, 0, 2, 0, time.UTC), Stage: "attack"})
			v := replayAll(t, dir, evs, nil)

			more := runfs.MoreGrantsNote(n - runfs.MaxGrants)
			shared := []string{runfs.OrphanNote([]string{"A"}), j.DisplayNote(), runfs.UnknownKindsNote(1)}
			if shared[1] == "" {
				t.Fatal("the wrong-typed field made no display note")
			}

			// TUI: 100 grants and the more note, every shared note, and no
			// "+N more run-directory notes".
			var tuiGrants, tuiOther []string
			for _, nt := range v.m.notes() {
				if nt.Kind == "hardening" {
					tuiGrants = append(tuiGrants, nt.Text)
				} else {
					tuiOther = append(tuiOther, nt.Text)
				}
			}
			if len(tuiGrants) != runfs.MaxGrants+1 || tuiGrants[runfs.MaxGrants] != more {
				t.Errorf("TUI: %d grant notes, last %q; want %d and %q", len(tuiGrants), tuiGrants[len(tuiGrants)-1], runfs.MaxGrants+1, more)
			}
			for _, want := range shared {
				if !containsStr(tuiOther, sanitize.LineLimit(want, runfs.MaxNoteBytes)) {
					t.Errorf("TUI lacks the note %q; has %q", want, tuiOther)
				}
			}
			if strings.Contains(strings.Join(tuiOther, "\n"), "more run-directory notes") {
				t.Error("TUI: grants pushed run-directory notes out")
			}

			// plain: the same lines.
			hard := regexp.MustCompile(`(?m)^ +hardening +(.*)$`).FindAllStringSubmatch(v.plain, -1)
			if len(hard) != runfs.MaxGrants+1 || hard[runfs.MaxGrants][1] != more {
				t.Errorf("plain: %d hardening lines; want %d ending with %q", len(hard), runfs.MaxGrants+1, more)
			}
			for _, want := range shared {
				if !regexp.MustCompile(`(?m)^ +note +` + regexp.QuoteMeta(want) + `$`).MatchString(v.plain) {
					t.Errorf("plain lacks the note %q", want)
				}
			}

			// report.html: 100 rows, the more note under them, every shared
			// note in the report notes.
			caps := v.page[strings.Index(v.page, `<table class="grid flow caps">`):]
			caps = caps[:strings.Index(caps, "</table>")]
			if rows := strings.Count(caps, "<tr>") - 1; rows != runfs.MaxGrants { // less the header row
				t.Errorf("report.html: %d grant rows, want %d", rows, runfs.MaxGrants)
			}
			if !strings.Contains(v.page, `<p class="small muted">`+tmplEscape(more)+`</p>`) {
				t.Errorf("report.html lacks %q", more)
			}
			for _, want := range shared {
				if !strings.Contains(v.page, tmplEscape(want)) {
					t.Errorf("report.html lacks the note %q", want)
				}
			}
			if strings.Contains(v.page, fmt.Sprintf("service s%d:", runfs.MaxGrants)) {
				t.Error("report.html shows a grant past the cap")
			}
		})
	}
}

func containsStr(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// TestUnknownKindsCountedEverywhere: no view skips an event of an unknown
// kind silently. Each counts them on the same shared note; report.html also
// keeps a Trace row for each.
func TestUnknownKindsCountedEverywhere(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	evs := []events.Event{
		{Kind: "future_kind", Time: t0, Stage: "attack"},
		{Kind: events.EventToolCalled, Time: t0, Stage: "attack", Agent: "planner", Tool: "read_code"},
		{Kind: "other_kind", Time: t0, Stage: "attack"},
	}
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	v := replayAll(t, dir, evs, nil)
	want := runfs.UnknownKindsNote(2)
	var tui []string
	for _, n := range v.m.notes() {
		tui = append(tui, n.Text)
	}
	if !containsStr(tui, want) {
		t.Errorf("TUI notes %q lack %q", tui, want)
	}
	if !regexp.MustCompile(`(?m)^ +note +` + regexp.QuoteMeta(want) + `$`).MatchString(v.plain) {
		t.Errorf("plain lacks %q:\n%s", want, v.plain)
	}
	if !strings.Contains(v.page, tmplEscape(want)) {
		t.Errorf("report.html notes lack %q", want)
	}
	if rows := strings.Count(v.page, `<span class="lead lead-faint">event</span>`); rows != 2 {
		t.Errorf("report.html has %d unknown-kind Trace rows, want 2", rows)
	}
}
