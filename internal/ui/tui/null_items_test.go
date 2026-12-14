package tui

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestNullListItemDropped: a null item in a run.json list is dropped and
// named in the display note, as an item of the wrong type is, so no view
// shows an empty capability grant.
func TestNullListItemDropped(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"capability_opt_ins": []any{"service a: granted cap_add [CHOWN]", nil, "service b: granted cap_add [SETUID]", 5}})
	v := replayAll(t, dir, submitted("A", "/a", "confirmed"), nil)
	note := "run.json has 2 field(s) of the wrong type; each is left out: capability_opt_ins[1], capability_opt_ins[3]"
	want := []string{"service a: granted cap_add [CHOWN]", "service b: granted cap_add [SETUID]"}

	var grants []string
	for _, n := range v.m.notes() {
		if n.Kind == "hardening" {
			grants = append(grants, n.Text)
		}
	}
	if strings.Join(grants, "|") != strings.Join(want, "|") {
		t.Errorf("TUI grants = %q, want %q", grants, want)
	}
	tn, pn, ln := v.notesOf(t)
	for name, notes := range map[string][]string{"TUI": tn, "report.html": pn, "plain": ln} {
		if !containsStr(notes, note) {
			t.Errorf("%s lacks the note %q; has %q", name, note, notes)
		}
	}

	var plainGrants []string
	for _, m := range regexp.MustCompile(`(?m)^ +hardening +(.*)$`).FindAllStringSubmatch(v.plain, -1) {
		plainGrants = append(plainGrants, m[1])
	}
	if strings.Join(plainGrants, "|") != strings.Join(want, "|") {
		t.Errorf("plain grants = %q, want %q", plainGrants, want)
	}
	caps := v.page[strings.Index(v.page, `<table class="grid flow caps">`):]
	caps = caps[:strings.Index(caps, "</table>")]
	if rows := strings.Count(caps, "<tr>") - 1; rows != len(want) {
		t.Errorf("report.html: %d grant rows, want %d", rows, len(want))
	}
}
