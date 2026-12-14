package tui

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/htmlreport"
	plainui "github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// The tests here hold the three views (the TUI, report.html and a plain
// replay) to one reading of run.json: one validity rule, one verdict per
// candidate, the same shared notes in the same order, worded and quoted
// alike.

// views is what each view shows for one run directory and its events.
type views struct {
	m     *model // the TUI after the replay and the merge
	page  string // report.html
	plain string // a plain replay, no colour
}

// replayAll renders dir and evs in all three views. The TUI is checked at
// every frame of the replay before the merge by check, which may be nil.
func replayAll(t *testing.T, dir string, evs []events.Event, check func(m *model)) views {
	t.Helper()
	writeEvents(t, dir, evs)
	m := replayModel(t, nil, 100, 34, modeNone, false)
	m.setArts(loadArtifacts(dir, evs))
	for _, e := range evs {
		m.st.apply(e)
		if check != nil {
			check(m)
		}
	}
	m.done = true
	m.st.merge(&m.arts)
	return views{m: m, page: reportPage(t, dir), plain: plainReplay(t, dir, evs)}
}

// plainReplay is a plain replay of evs against dir/run.json, which must be
// valid.
func plainReplay(t *testing.T, dir string, evs []events.Event) string {
	t.Helper()
	j, err := plainui.LoadRunJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r := plainui.New(&buf, false)
	r.UsePoCKinds(plainui.LoadPoCKinds(dir))
	r.UseRunJSON(j)
	for _, e := range evs {
		r.Handle(e)
	}
	r.Close()
	return buf.String()
}

var (
	htmlNotesRe = regexp.MustCompile(`(?s)<span class="lab">Report notes</span>\s*<ul>(.*?)</ul>`)
	htmlLiRe    = regexp.MustCompile(`(?s)<li>(.*?)</li>`)
	plainNoteRe = regexp.MustCompile(`(?m)^ +note +(.*)$`)
)

// sharedNotes keeps, in order, the notes about run.json every view shares.
func sharedNotes(notes []string) []string {
	var out []string
	for _, n := range notes {
		if strings.HasPrefix(n, "run.json lists ") || strings.HasPrefix(n, "run.json has ") ||
			strings.Contains(n, " in events.jsonl are not in run.json ") {
			out = append(out, n)
		}
	}
	return out
}

// notesOf is each view's notes, as displayed (report.html's unescaped).
func (v views) notesOf(t *testing.T) (tuiNotes, page, plain []string) {
	t.Helper()
	for _, n := range v.m.arts.notes {
		tuiNotes = append(tuiNotes, n.Text)
	}
	if m := htmlNotesRe.FindStringSubmatch(v.page); m != nil {
		for _, li := range htmlLiRe.FindAllStringSubmatch(m[1], -1) {
			page = append(page, html.UnescapeString(li[1]))
		}
	}
	for _, m := range plainNoteRe.FindAllStringSubmatch(v.plain, -1) {
		plain = append(plain, m[1])
	}
	return tuiNotes, page, plain
}

// withoutStyle is page without its inline style sheet, which names every
// verdict class.
func withoutStyle(page string) string {
	i, j := strings.Index(page, "<style"), strings.Index(page, "</style>")
	if i < 0 || j < i {
		return page
	}
	return page[:i] + page[j:]
}

// traceRows is report.html's Trace rows.
func traceRows(t *testing.T, page string) []string {
	t.Helper()
	i := strings.Index(page, "<h2>Trace</h2>")
	if i < 0 {
		t.Fatal("report.html has no Trace section")
	}
	body := page[i:]
	body = body[:strings.Index(body, "</tbody>")]
	return strings.Split(body, "<tr")[1:]
}

// TestTraceNeverConfirmsAgainstRunJSON: the events confirm c, u, b and o.
// run.json confirms c, lists u as unconfirmed, lists b in both lists (so
// not confirmed) and does not list o. No Trace row in report.html is
// styled or worded CONFIRMED except c's; u's and b's take run.json's
// word, and o's gets a faint "unlisted" lead with the event's value
// quoted. The TUI and a plain replay agree.
func TestTraceNeverConfirmsAgainstRunJSON(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed":              []map[string]any{{"id": "id-c"}, {"id": "id-b"}},
		"unconfirmed_candidates": []map[string]any{{"id": "id-u", "verdict": "unconfirmed"}, {"id": "id-b", "verdict": "error"}}})
	var evs []events.Event
	for _, id := range []string{"id-c", "id-u", "id-b", "id-o"} {
		evs = append(evs, submitted(id, "/"+id, "confirmed")...)
	}
	v := replayAll(t, dir, evs, func(m *model) {
		for _, c := range m.st.cands {
			if c.ID != "id-c" && c.verdictOf() == verdictConfirmed {
				t.Errorf("TUI confirms %s during the replay", c.ID)
			}
		}
	})

	verdictRows := 0
	for _, row := range traceRows(t, v.page) {
		if !strings.Contains(row, " · canary") {
			continue
		}
		verdictRows++
		confirmed := strings.Contains(row, "v-confirmed") || confirmedWord.MatchString(row)
		if confirmed != strings.Contains(row, "</span>id-c · ") {
			t.Errorf("trace row CONFIRMED = %v for an ID run.json does not confirm, or the reverse: %s", confirmed, row)
		}
		switch {
		case strings.Contains(row, "</span>id-u · "):
			if !strings.Contains(row, `<span class="lead v-unconfirmed">UNCONFIRMED</span>`) {
				t.Errorf("u's trace row is not run.json's UNCONFIRMED: %s", row)
			}
		case strings.Contains(row, "</span>id-b · "):
			if !strings.Contains(row, `<span class="lead v-error">ERROR</span>`) {
				t.Errorf("b's trace row is not run.json's ERROR: %s", row)
			}
		case strings.Contains(row, "</span>id-o · "):
			if !strings.Contains(row, `<span class="lead lead-faint">unlisted</span>`) || !strings.Contains(row, `verdict=&#34;confirmed&#34;`) {
				t.Errorf("o's trace row is not a faint unlisted lead with the quoted event value: %s", row)
			}
		}
	}
	if verdictRows != 4 {
		t.Errorf("%d verdict rows in the trace, want 4", verdictRows)
	}

	for _, c := range v.m.st.cands {
		if c.ID != "id-c" && c.verdictOf() == verdictConfirmed {
			t.Errorf("TUI confirms %s after the merge", c.ID)
		}
	}
	for _, l := range strings.Split(v.plain, "\n") {
		if confirmedWord.MatchString(l) && !strings.Contains(l, "/id-c") && !strings.Contains(l, "id-c") {
			t.Errorf("plain line CONFIRMED for an ID run.json does not confirm: %q", l)
		}
	}
	if n := len(confirmedWord.FindAllString(v.plain, -1)); n != 1 {
		t.Errorf("plain prints CONFIRMED %d times, run.json confirms 1:\n%s", n, v.plain)
	}
}

// TestRunJSONValidityParity: the three views share one validity rule. A
// display field of the wrong type (settings.budget_usd "lots") leaves
// run.json valid: x stays UNCONFIRMED although the events confirm it, and
// each view shows the same display-field note. null, {}, [] and a run.json
// without run_id are invalid in all three: the TUI and plain fall back to
// the events with a warning, and report.html is not written.
func TestRunJSONValidityParity(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "run.json"),
		`{"run_id":"r1","settings":{"budget_usd":"lots"},"unconfirmed_candidates":[{"id":"x","verdict":"unconfirmed"}]}`)
	evs := submitted("x", "/x", "confirmed")
	v := replayAll(t, dir, evs, func(m *model) {
		if c := m.st.candByID["x"]; c != nil && c.verdictOf() == verdictConfirmed {
			t.Error("TUI confirms x during the replay")
		}
	})
	if c := v.m.st.candByID["x"]; c == nil || c.verdictOf() != verdictUnconfirmed {
		t.Errorf("TUI x: %+v, want unconfirmed", c)
	}
	if _, conf := findingRows(v.page); conf != 0 || strings.Contains(withoutStyle(v.page), "v-confirmed") {
		t.Error("report.html shows a confirmed verdict for x")
	}
	if !strings.Contains(v.page, `<span class="v v-unconfirmed">UNCONFIRMED</span>`) {
		t.Error("report.html does not show x as UNCONFIRMED")
	}
	// The events' confirming oracle is not shown beside run.json's
	// verdict in any view (runfs.ConfirmingOracle).
	if confirmedWord.MatchString(v.plain) || !regexp.MustCompile(`UNCONFIRMED +- +- +x`).MatchString(v.plain) {
		t.Errorf("plain does not show x as UNCONFIRMED with no oracle:\n%s", v.plain)
	}
	if c := v.m.st.candByID["x"]; c != nil && c.oracleName(&v.m.arts) != "" {
		t.Errorf("TUI names %q as proving x", c.oracleName(&v.m.arts))
	}
	if !strings.Contains(v.page, `<span class="c-o empty"><span class="vh">Proven by: </span>—</span>`) {
		t.Error("report.html names an oracle as proving x")
	}
	want := "run.json has 1 field(s) of the wrong type; each is left out: settings.budget_usd"
	tn, pn, ln := v.notesOf(t)
	for name, notes := range map[string][]string{"TUI": tn, "report.html": pn, "plain": ln} {
		if !reflect.DeepEqual(sharedNotes(notes), []string{want}) {
			t.Errorf("%s shared notes = %q, want only %q", name, sharedNotes(notes), want)
		}
	}

	for _, doc := range []string{`null`, `{}`, `[]`, `{"confirmed":[{"id":"x"}]}`, `{"run_id":""}`,
		`{"run_id":"r1","unconfirmed_candidates":[{"id":"x","verdict":7}]}`} {
		dir := t.TempDir()
		mustWriteFile(t, filepath.Join(dir, "run.json"), doc)
		writeEvents(t, dir, evs)
		a := loadArtifacts(dir, evs)
		if a.finalOK || !strings.Contains(noteTexts(a), "run.json unusable: ") {
			t.Errorf("TUI takes %s as valid, or says nothing: %q", doc, noteTexts(a))
		}
		if _, err := htmlreport.Write(dir); err == nil || !strings.Contains(err.Error(), "invalid run.json") {
			t.Errorf("report.html for %s: %v", doc, err)
		}
		var bad *runfs.InvalidRunJSON
		if _, err := plainui.LoadRunJSON(dir); !errors.As(err, &bad) {
			t.Errorf("plain takes %s as valid: %v", doc, err)
		}
	}
}

// TestSharedNoteOrderParity: a run directory that makes every shared
// run.json note, an event of an unknown kind and more capability grants
// than runfs.MaxGrants. All three views use one order: the shared notes
// (repeat, contradiction, orphan, display fields), then the unknown-kinds
// note, then the grants and their "+N more" note. The TUI lists them all
// as notes and a plain replay prints them at Close; report.html lists the
// notes in that order, and its Hardening table, after them in the page,
// is the grants' place.
func TestSharedNoteOrderParity(t *testing.T) {
	dir := t.TempDir()
	grants := make([]string, runfs.MaxGrants+2)
	for i := range grants {
		grants[i] = fmt.Sprintf("service s%d: granted cap_add [CHOWN]", i)
	}
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "model": 5,
		"confirmed":              []map[string]any{{"id": "c"}, {"id": "c"}, {"id": "d"}},
		"unconfirmed_candidates": []map[string]any{{"id": "d", "verdict": "error"}},
		"capability_opt_ins":     grants})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	var evs []events.Event
	for _, id := range []string{"c", "d", "o"} {
		evs = append(evs, submitted(id, "/"+id, "confirmed")...)
	}
	evs = append(evs, events.Event{Kind: "future_kind", Time: time.Date(2026, 12, 12, 12, 0, 3, 0, time.UTC), Stage: "attack"})
	v := replayAll(t, dir, evs, nil)
	shared := []string{
		runfs.RepeatNote([]string{"c"}),
		runfs.ContradictionNote([]string{"d"}),
		runfs.OrphanNote([]string{"o"}),
		"run.json has 1 field(s) of the wrong type; each is left out: model",
	}
	unknown := runfs.UnknownKindsNote(1)
	want := append(append(slices.Clone(shared), unknown), grants[:runfs.MaxGrants]...)
	want = append(want, runfs.MoreGrantsNote(2))
	// ordered keeps the shared notes, the unknown-kinds note and the grants.
	ordered := func(notes []string) []string {
		var out []string
		for _, n := range notes {
			if slices.Contains(shared, n) || n == unknown || strings.HasPrefix(n, "service s") || strings.HasPrefix(n, "+") {
				out = append(out, n)
			}
		}
		return out
	}

	var tn []string
	for _, n := range v.m.notes() {
		tn = append(tn, n.Text)
	}
	if got := ordered(tn); !slices.Equal(got, want) {
		t.Errorf("TUI notes:\n got %.300q\nwant %.300q", got, want)
	}
	var ln []string
	for _, m := range regexp.MustCompile(`(?m)^ +(?:note|hardening) +(.*)$`).FindAllStringSubmatch(v.plain, -1) {
		ln = append(ln, m[1])
	}
	if got := ordered(ln); !slices.Equal(got, want) {
		t.Errorf("plain notes:\n got %.300q\nwant %.300q", got, want)
	}
	_, pn, _ := v.notesOf(t)
	if got, w := ordered(pn), append(slices.Clone(shared), unknown); !slices.Equal(got, w) {
		t.Errorf("report.html notes:\n got %q\nwant %q", got, w)
	}
	notesAt, capsAt := strings.Index(v.page, `<span class="lab">Report notes</span>`), strings.Index(v.page, `<table class="grid flow caps">`)
	if notesAt < 0 || capsAt < notesAt {
		t.Fatalf("report.html: notes at %d, Hardening table at %d; want the notes first", notesAt, capsAt)
	}
	caps := v.page[capsAt:]
	caps = caps[:strings.Index(caps, "</table>")]
	var rows []string
	for _, m := range regexp.MustCompile(`<td class="wrap small faint">(.*?)</td>`).FindAllStringSubmatch(caps, -1) {
		rows = append(rows, html.UnescapeString(m[1]))
	}
	if !slices.Equal(rows, grants[:runfs.MaxGrants]) {
		t.Errorf("report.html Hardening rows: %d, not the first %d grants in order", len(rows), runfs.MaxGrants)
	}
	if !strings.Contains(v.page[capsAt:], `<p class="small muted">`+tmplEscape(runfs.MoreGrantsNote(2))+`</p>`) {
		t.Error("report.html lacks the +N more note under its Hardening table")
	}
}

// TestNoteSanitisedParity: a hostile orphan ID ("nl\nid", with an escape
// and a bidi override) is shown on one line, the same way, in all three
// views' notes; report.html keeps no raw newline in it.
func TestNoteSanitisedParity(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	id := "nl\nid\x1b[31m\u202e"
	v := replayAll(t, dir, submitted(id, "/o", "confirmed"), nil)
	want := sanitize.LineLimit(runfs.OrphanNote([]string{id}), runfs.MaxNoteBytes)
	if !strings.Contains(want, "nl␤id") {
		t.Fatalf("the sanitised note is %q", want)
	}
	tn, pn, ln := v.notesOf(t)
	for name, notes := range map[string][]string{"TUI": tn, "report.html": pn, "plain": ln} {
		if !reflect.DeepEqual(sharedNotes(notes), []string{want}) {
			t.Errorf("%s notes = %q, want %q", name, sharedNotes(notes), want)
		}
	}
	if strings.Contains(v.page, "nl\nid") || strings.ContainsAny(v.page, "\x1b\u202e") {
		t.Error("report.html keeps the raw ID")
	}
}

// TestOrphanLongIDParity: two orphan IDs that share their first
// runfs.MaxNoteBytes bytes are counted as two by all three views.
func TestOrphanLongIDParity(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	long := strings.Repeat("p", runfs.MaxNoteBytes)
	evs := append(submitted(long+"-1", "/1", "confirmed"), submitted(long+"-2", "/2", "confirmed")...)
	v := replayAll(t, dir, evs, nil)
	tn, pn, ln := v.notesOf(t)
	for name, notes := range map[string][]string{"TUI": tn, "report.html": pn, "plain": ln} {
		got := sharedNotes(notes)
		if len(got) != 1 || !strings.HasPrefix(got[0], "2 candidate(s) in events.jsonl") {
			t.Errorf("%s orphan note does not count 2: %.80q", name, got)
		}
	}
}

// TestRawVerdictQuoteParity: an unknown run.json verdict is quoted alike
// (sanitize.Quoted) in the TUI, report.html's finding and Trace row, and a
// plain replay.
func TestRawVerdictQuoteParity(t *testing.T) {
	dir := t.TempDir()
	raw := "conf\x1b[31m\u202eirmed\n" + strings.Repeat("é", 40)
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"unconfirmed_candidates": []map[string]any{{"id": "q", "verdict": raw}}})
	v := replayAll(t, dir, submitted("q", "/q", "confirmed"), nil)
	q := sanitize.Quoted(raw)
	if c := v.m.st.candByID["q"]; c == nil || c.verdictOf() != verdictUnknown || c.rawOf() != q {
		t.Errorf("TUI: %+v, want UNKNOWN with %s", c, q)
	}
	if !strings.Contains(v.page, `<dt class="lab">Raw verdict</dt><dd>`+html.EscapeString(q)+`</dd>`) {
		t.Errorf("report.html's finding lacks the raw verdict %s", q)
	}
	traced := false
	for _, row := range traceRows(t, v.page) {
		if strings.Contains(row, "</span>q · ") {
			traced = strings.Contains(row, "verdict="+html.EscapeString(q))
		}
	}
	if !traced {
		t.Errorf("report.html's trace row for q does not quote %s", q)
	}
	if !strings.Contains(v.plain, "verdict="+q) {
		t.Errorf("plain lacks verdict=%s:\n%s", q, v.plain)
	}
}
