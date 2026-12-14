package tui

import (
	"bytes"
	"html"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	plainui "github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// The tests here hold every view to one rule for names a run directory
// supplies where the engine has its own (stages, statuses, scanners, event
// kinds): only the engine's names may be uppercased or styled; any other is
// quoted and lowercased, so none can spell CONFIRMED.

// hostileKind is an event kind with an escape, a bidi override and an
// upper-case verdict word in it.
const hostileKind = "x\x1b[31mCONFIRMED\u202e"

// spoofNameEvents start a stage named "confirmed", end a stage "CONFIRMED" with
// status "CONFIRMED", and carry three event kinds no view knows.
func spoofNameEvents() []events.Event {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	return []events.Event{
		{Kind: events.EventStageStarted, Time: t0, Stage: "CONFIRMED"},
		{Kind: events.EventStageEnded, Time: t0.Add(time.Second), Stage: "CONFIRMED", Status: "CONFIRMED"},
		{Kind: "confirmed", Time: t0.Add(2 * time.Second), Stage: "attack"},
		{Kind: "CONFIRMED", Time: t0.Add(3 * time.Second), Stage: "attack"},
		{Kind: events.EventKind(hostileKind), Time: t0.Add(4 * time.Second), Stage: "attack"},
		{Kind: events.EventStageStarted, Time: t0.Add(5 * time.Second), Stage: "confirmed"},
	}
}

// TestKeyBarStageName: the key bar uppercases the running stage only when
// it is one of the engine's; "confirmed" shows quoted and lowercased.
func TestKeyBarStageName(t *testing.T) {
	for _, size := range [][2]int{{100, 34}, {80, 24}, {64, 18}} {
		m := replayModel(t, spoofNameEvents(), size[0], size[1], modeNone, false)
		out := plain(m.render())
		if confirmedWord.MatchString(out) {
			t.Errorf("%dx%d: CONFIRMED on a frame with no confirmed candidate:\n%s", size[0], size[1], out)
		}
		if !strings.Contains(out, `"confirmed"`) {
			t.Errorf("%dx%d: the running stage is not shown quoted:\n%s", size[0], size[1], out)
		}
		if got := m.modeWord(); got != `"confirmed"` {
			t.Errorf("key bar word = %q", got)
		}
	}
	m := replayModel(t, []events.Event{{Kind: events.EventStageStarted, Time: time.Now(), Stage: "attack"}}, 100, 34, modeNone, false)
	if got := m.modeWord(); got != "ATTACK" {
		t.Errorf("an engine stage in the key bar = %q, want ATTACK", got)
	}
}

// TestUnknownNamesNeverSpellConfirmed: the same events and a run.json
// whose manifest, overall status and scanners carry "CONFIRMED" render no
// CONFIRMED in the TUI, report.html or a plain replay. report.html's Trace
// gives each unknown kind the fixed lead "event" with the kind quoted and
// lowercased, and an unknown status the fixed lead "ended".
func TestUnknownNamesNeverSpellConfirmed(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "overall": "CONFIRMED",
		"manifest":    map[string]any{"run_id": "r1", "stages": []map[string]any{{"stage": "CONFIRMED", "status": "CONFIRMED"}}},
		"environment": map[string]any{"scanners": map[string]any{"CONFIRMED": map[string]any{"version": "1"}, "gitleaks": map[string]any{"version": "8"}}}})
	evs := spoofNameEvents()
	v := replayAll(t, dir, evs, nil)

	if out := plain(v.m.render()); confirmedWord.MatchString(out) {
		t.Errorf("TUI frame spells CONFIRMED:\n%s", out)
	}
	for _, st := range v.m.st.stages {
		if strings.Contains(st.Name, "CONFIRMED") || strings.Contains(st.StatusText, "CONFIRMED") {
			t.Errorf("TUI stage %q status %q", st.Name, st.StatusText)
		}
	}
	if confirmedWord.MatchString(v.plain) {
		t.Errorf("plain spells CONFIRMED:\n%s", v.plain)
	}
	body := withoutStyle(v.page)
	if confirmedWord.MatchString(body) {
		t.Errorf("report.html spells CONFIRMED: %q", confirmedWord.FindAllString(body, -1))
	}
	// The label, lead and verdict styles uppercase their text: none may
	// hold a lowercase spelling either, except a Raw label.
	upper := regexp.MustCompile(`(?i)<(dt|span|th|h4) class="(lab|lead|v)( [^"]*)?">[^<]*confirmed`)
	for _, m := range upper.FindAllString(body, -1) {
		if !strings.Contains(m, `class="lab raw"`) {
			t.Errorf("an uppercased style holds a spelling of confirmed: %s", m)
		}
	}
	if !strings.Contains(body, `<dt class="lab raw">&#34;confirmed&#34;</dt>`) || !strings.Contains(body, `<dt class="lab">gitleaks</dt>`) {
		t.Error("report.html does not quote the unknown scanner in a raw label, or quotes the engine's")
	}
	kinds := 0
	for _, row := range traceRows(t, v.page) {
		if strings.Contains(row, "kind=") {
			kinds++
			if !strings.Contains(row, `<span class="lead lead-faint">event</span>`) {
				t.Errorf("unknown kind row without the fixed lead: %s", row)
			}
		}
		if strings.Contains(row, "status=") && !strings.Contains(row, `<span class="lead lead-warn">ended</span>`) {
			t.Errorf("unknown status row without the fixed lead: %s", row)
		}
	}
	if kinds != 3 {
		t.Errorf("%d unknown-kind rows, want 3", kinds)
	}
	for _, want := range []string{`kind=&#34;confirmed&#34;`, `kind=&#34;x\x1b[31mconfirmed\u202e&#34;`, `status=&#34;confirmed&#34;`} {
		if !strings.Contains(body, want) {
			t.Errorf("report.html lacks %s", want)
		}
	}
}

// TestPlainLiveStageNames: a live plain run (no run.json) shows an
// unknown stage and status quoted and lowercased, an engine stage as is.
func TestPlainLiveStageNames(t *testing.T) {
	var buf bytes.Buffer
	r := plainui.New(&buf, false)
	for _, e := range append(spoofNameEvents(), events.Event{Kind: events.EventStageStarted, Time: time.Now(), Stage: "attack"}) {
		r.Handle(e)
	}
	r.Close()
	out := buf.String()
	if confirmedWord.MatchString(out) || !strings.Contains(out, `"confir~`) || !strings.Contains(out, "attack") {
		t.Errorf("plain:\n%s", out)
	}
}

// TestCaseVariantListsNeverConfirm: run.json keys match exactly, so
// "Confirmed", "CONFIRMED" and "Unconfirmed_Candidates" are not its lists:
// no view confirms A, nor counts it, and A is an orphan.
func TestCaseVariantListsNeverConfirm(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "run.json"), `{"run_id":"r1","Confirmed":[{"id":"A"}],"CONFIRMED":[{"id":"A"}],`+
		`"Unconfirmed_Candidates":[{"id":"A","verdict":"error"}]}`)
	v := replayAll(t, dir, submitted("A", "/a", "confirmed"), nil)
	if len(v.m.st.cands) != 0 {
		t.Errorf("TUI keeps %d candidates, want A dropped as an orphan", len(v.m.st.cands))
	}
	if _, conf := findingRows(v.page); conf != 0 || !strings.Contains(v.page, "0 confirmed of 0 candidates") {
		t.Error("report.html takes a case variant as a run.json list")
	}
	if confirmedWord.MatchString(v.plain) || !strings.Contains(v.plain, "0 confirmed of 0 candidates") {
		t.Errorf("plain takes a case variant as a run.json list:\n%s", v.plain)
	}
}

// TestBlankRunIDPlaceholder: a valid run_id that sanitises to nothing (only
// a colour code) is shown as the faint placeholder, not as an empty cell.
func TestBlankRunIDPlaceholder(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "\x1b[0m"})
	v := replayAll(t, dir, submitted("A", "/a", ""), nil)
	for _, want := range []string{`<h1>(blank run id)</h1>`, `<dd class="faint">(blank run id)</dd>`, `<div class="rid">(blank run id)</div>`} {
		if !strings.Contains(v.page, want) {
			t.Errorf("report.html lacks %s", want)
		}
	}
	if got := v.m.runID(); got != "(blank run id)" {
		t.Errorf("TUI run id = %q", got)
	}
	if out := plain(v.m.render()); !strings.Contains(out, "run (blank run id)") {
		t.Errorf("TUI frame lacks the placeholder:\n%s", out)
	}
	// The placeholder is faint in the key bar, a real run id muted.
	idRole := func(m *model) (role, bool) {
		for _, s := range m.keybar(computeLayout(100, 30)) {
			if s.text == m.runID() {
				return s.role, true
			}
		}
		return 0, false
	}
	if r, ok := idRole(v.m); !ok || r != rFaint {
		t.Errorf("key bar run id: found %v, role %v; want the placeholder faint", ok, r)
	}
	named := t.TempDir()
	writeJSON(t, filepath.Join(named, "run.json"), map[string]any{"run_id": "r1"})
	if r, ok := idRole(replayAll(t, named, submitted("A", "/a", ""), nil).m); !ok || r != rMuted {
		t.Errorf("key bar run id r1: found %v, role %v; want muted", ok, r)
	}
}

// TestDisplayNoteOnceAcrossMerges: merge may run more than once; the
// display-field note is made once.
func TestDisplayNoteOnceAcrossMerges(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "model": 5})
	a := loadArtifacts(dir, nil)
	s := newRunState()
	s.merge(&a)
	s.merge(&a)
	if n := strings.Count(noteTexts(a), "of the wrong type"); n != 1 {
		t.Errorf("display note made %d times:\n%s", n, noteTexts(a))
	}
}

// TestWrongTypedItemsDropped: an item of the wrong type in a display list
// is dropped, not shown as a blank item, and the display-field note names
// it by its index in the file.
func TestWrongTypedItemsDropped(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "run.json"), `{"run_id":"r1","recon_gaps":["gap-a",3,"gap-c"]}`)
	page := reportPage(t, dir)
	if !strings.Contains(page, `<h3>Recon gaps</h3><ul><li>gap-a</li><li>gap-c</li></ul>`) {
		t.Error("report.html does not list exactly the two string gaps")
	}
	if !strings.Contains(page, "run.json has 1 field(s) of the wrong type; each is left out: recon_gaps[1]") {
		t.Error("report.html does not name recon_gaps[1]")
	}
}

// TestCapabilityGrantsParity: every capability grant in run.json is shown
// by all three views, sanitised to one line: report.html in its Hardening
// relaxed table (service and capabilities parsed from the engine's
// wording, and the entry as recorded), the TUI as a HARDENING note, and a
// plain replay as a hardening line. Hostile service and capability names
// keep no escape, bidi control or line break.
func TestCapabilityGrantsParity(t *testing.T) {
	grants := []string{
		"service db\x1b[31m\xe2\x80\xae: granted cap_add [CHOWN\x1b[2J SETGID\x07] and relaxed no-new-privileges via the harness-spec opt-in (network, port, mount and resource isolation unchanged)",
		"free text\nCONFIRMED <b>x</b>",
	}
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "capability_opt_ins": grants})
	v := replayAll(t, dir, submitted("A", "/a", ""), nil)

	var tuiGrants []string
	for _, n := range v.m.arts.grants {
		if n.Kind == "hardening" {
			tuiGrants = append(tuiGrants, n.Text)
		}
	}
	plainGrants := regexp.MustCompile(`(?m)^ +hardening +(.*)$`).FindAllStringSubmatch(v.plain, -1)
	if len(tuiGrants) != 2 || len(plainGrants) != 2 {
		t.Fatalf("TUI shows %d grants, plain %d; want 2 each", len(tuiGrants), len(plainGrants))
	}
	for i, g := range grants {
		want := sanitize.LineLimit(g, runfs.MaxGrantBytes)
		if tuiGrants[i] != want || plainGrants[i][1] != want {
			t.Errorf("grant %d: TUI %q, plain %q, want %q", i, tuiGrants[i], plainGrants[i][1], want)
		}
		if !strings.Contains(v.page, tmplEscape(sanitize.LineLimit(g, runfs.MaxGrantBytes))) {
			t.Errorf("report.html lacks grant %d as recorded", i)
		}
	}
	for _, want := range []string{
		`<h3 class="lab sub-h hard">Hardening relaxed</h3>`,
		`<td class="mono brk">` + tmplEscape(sanitize.Line("service db\x1b[31m\xe2\x80\xae")) + `</td><td class="mono brk">` + tmplEscape(sanitize.Line("CHOWN\x1b[2J SETGID\x07")) + `</td>`,
		`<td class="mono brk">—</td><td class="mono brk">—</td><td class="wrap small faint">free text`,
	} {
		if !strings.Contains(v.page, want) {
			t.Errorf("report.html lacks %s", want)
		}
	}
	if strings.Contains(v.plain, "\x1b") || strings.Contains(v.plain, "\xe2\x80\xae") {
		t.Errorf("plain keeps an escape:\n%q", v.plain)
	}
	if strings.ContainsAny(withoutStyle(v.page), "\x1b\x07") || strings.Contains(v.page, "\xe2\x80\xae") || strings.Contains(v.page, "<b>x</b>") {
		t.Error("report.html keeps a raw escape, bidi control or tag")
	}
	for _, n := range tuiGrants {
		if strings.ContainsAny(n, "\x1b\n") {
			t.Errorf("TUI grant keeps an escape or newline: %q", n)
		}
	}

	// No grant, no section.
	clean := t.TempDir()
	writeJSON(t, filepath.Join(clean, "run.json"), map[string]any{"run_id": "r1"})
	if page := reportPage(t, clean); strings.Contains(page, "Hardening relaxed") {
		t.Error("report.html shows the section without a grant")
	}
}

// tmplEscape is s as html/template writes it in text.
func tmplEscape(s string) string { return strings.ReplaceAll(html.EscapeString(s), "+", "&#43;") }

// TestStagelessWarning: the engine emits some warnings with no stage (the
// event sink's own: a missed event, a recovered panic). No view shows an
// empty name as a quoted "": report.html's Trace has its "—", the TUI's
// note and plain's line have no stage. A note with a stage shows it as
// "stage: text", an engine stage as it is, any other quoted.
func TestStagelessWarning(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	evs := []events.Event{
		{Kind: events.EventWarning, Time: t0, Detail: "event sink missed 3 event(s)"},
		{Kind: events.EventWarning, Time: t0, Stage: "recon", Detail: "recon note"},
		{Kind: events.EventWarning, Time: t0, Stage: "Recon", Detail: "spoof note"},
	}
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	v := replayAll(t, dir, evs, nil)

	var rows []string
	for _, l := range v.m.notesDetail(200).main {
		rows = append(rows, strings.TrimSpace(lineText(l)))
	}
	for _, want := range []string{
		"WARNING    event sink missed 3 event(s)",
		"WARNING    recon: recon note",
		`WARNING    "recon": spoof note`,
	} {
		if !slices.Contains(rows, want) {
			t.Errorf("TUI notes lack %q:\n%s", want, strings.Join(rows, "\n"))
		}
	}
	if strings.Contains(v.page, `<td class="mono name stage">&#34;&#34;</td>`) || !strings.Contains(v.page, `<td class="mono name stage">—</td>`) {
		t.Error(`report.html shows the empty stage as "" or not as —`)
	}
	if !regexp.MustCompile(`(?m)^ +0:00 {12}warning +event sink missed 3 event\(s\)$`).MatchString(v.plain) {
		t.Errorf("plain does not show the stageless warning with a blank stage:\n%s", v.plain)
	}
	if strings.Contains(v.plain, `""`) {
		t.Errorf("plain shows an empty stage as \"\":\n%s", v.plain)
	}
}
