package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// groupDir is one of the synthetic run directories for candidate groups
// (internal/ui/runfs/testdata/groups, see its README).
func groupDir(name string) string { return filepath.Join("..", "runfs", "testdata", "groups", name) }

// groupEvents is groupDir(name)'s events.jsonl, nil when it has none.
func groupEvents(t testing.TB, name string) []events.Event {
	t.Helper()
	f, err := os.Open(filepath.Join(groupDir(name), "events.jsonl"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	evs, err := events.ReadJSONL(f)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// groupModel is a finished replay of groupDir(name) with its run
// directory read, as `zerotrust view` shows it, at w×h.
func groupModel(t testing.TB, name string, w, h int) *model {
	t.Helper()
	evs := groupEvents(t, name)
	m := replayModel(t, nil, w, h, modeANSI, false)
	if evs == nil {
		// As `zerotrust view` shows a run directory with no events.jsonl.
		m.opts.NoEvents = true
		m.title = runfs.NoEventsNote + " · " + name
	}
	m.setArts(loadArtifacts(groupDir(name), evs))
	for _, e := range evs {
		m.st.apply(e)
	}
	m.done = true
	m.st.merge(&m.arts)
	return m
}

// TestGroupGolden snapshots the candidates table with groups closed and
// open, and a member selected, without colour, at the sizes the TUI is
// checked at.
func TestGroupGolden(t *testing.T) {
	cases := []struct {
		name, fixture string
		keys          []string
	}{
		{"mixed-closed", "mixed", []string{"tab", "tab"}},
		{"mixed-open", "mixed", []string{"tab", "tab", "enter"}},
		{"mixed-member", "mixed", []string{"tab", "tab", "right", "down", "down"}},
		{"many-closed", "many", []string{"tab", "tab"}},
		{"many-open", "many", []string{"tab", "tab", "enter", "down"}},
		{"hostile", "hostile", []string{"tab", "tab", "G"}},
		{"noevents", "noevents", []string{"tab", "tab"}},
		{"none", "none", []string{"tab", "tab"}},
		{"pocroute-closed", "pocroute", []string{"tab", "tab"}},
		{"pocroute-open", "pocroute", []string{"tab", "tab", "enter"}},
	}
	for _, sz := range [][2]int{{80, 24}, {120, 44}, {140, 48}} {
		for _, gc := range cases {
			t.Run(fmt.Sprintf("%s-%dx%d", gc.name, sz[0], sz[1]), func(t *testing.T) {
				m := groupModel(t, gc.fixture, sz[0], sz[1])
				m.modeFixed = false // the program's ASCII profile: no colour
				out := drive(t, m, sz[0], sz[1], gc.keys)
				checkFrame(t, out, sz[0], sz[1])
				golden.RequireEqual(t, out)
			})
		}
	}
}

// tuiGroups is each group of a finished TUI as the parity tests compare
// it: the key's class and route, and every member's full ID with the
// class and route it recorded, as the GROUP pane lists them.
func tuiGroups(m *model) (groups []string, summary string) {
	gr := m.grouping()
	for _, g := range gr.Groups {
		ids := m.memberIDs(g, false)
		var members []string
		for k, i := range g.Members {
			cls, route := runfs.MemberText(m.st.cands[i].groupID(&m.arts))
			members = append(members, ids[k]+" · "+cell(cls)+" · "+cell(route))
		}
		groups = append(groups, groupLine(g.ClassText(), g.RouteText(), members))
	}
	return groups, gr.Summary()
}

// groupLine is one group in the parity tests' terms.
func groupLine(class, route string, members []string) string {
	return fmt.Sprintf("%s | %s | %s", class, route, strings.Join(members, " ; "))
}

func TestGroupKeys(t *testing.T) {
	m := groupModel(t, "mixed", 120, 44)
	m.focus = paneCands
	items, gr := m.candItems()
	if !items[0].header() || gr.Groups[items[0].g].Route != "/items" {
		t.Fatalf("first row is not the injection group's: %+v", items[0])
	}
	n := len(items)
	m.key(keyMsg("enter"))
	if items, _ = m.candItems(); len(items) != n+4 {
		t.Fatalf("enter on a group row: %d rows, want %d", len(items), n+4)
	}
	if m.focus != paneCands {
		t.Error("enter on a group row moved the focus")
	}
	m.key(keyMsg("enter"))
	if items, _ = m.candItems(); len(items) != n {
		t.Fatalf("enter again: %d rows, want %d", len(items), n)
	}
	m.key(keyMsg("right"))
	m.key(keyMsg("right")) // already open: stays open
	if items, _ = m.candItems(); len(items) != n+4 {
		t.Fatalf("right: %d rows, want %d", len(items), n+4)
	}
	m.key(keyMsg("down"))
	m.key(keyMsg("down"))
	if c := m.selectedCand(); c == nil || c.ID != "20261201-090000-gr01-003" {
		t.Fatalf("second member not selected: %v", c)
	}
	// A member opens its own evidence, as any candidate does.
	m.key(keyMsg("enter"))
	if m.focus != paneDetail {
		t.Fatal("enter on a member did not open its evidence")
	}
	lay := computeLayout(m.w, m.h)
	if dv := m.detail(lay.RightW-2, lay.TopH-2, lay.Compact); dv.title != "EVIDENCE  #3" {
		t.Errorf("evidence title %q", dv.title)
	}
	m.focus = paneCands
	m.key(keyMsg("left"))
	if items, _ = m.candItems(); len(items) != n {
		t.Fatalf("left on a member: %d rows, want %d", len(items), n)
	}
	if it, _, _ := m.selectedItem(); !it.header() {
		t.Error("left on a member did not select its group's row")
	}
	// A candidate in no group: left and right do nothing.
	m.key(keyMsg("down"))
	before, _ := m.candItems()
	m.key(keyMsg("right"))
	m.key(keyMsg("left"))
	if after, _ := m.candItems(); len(after) != len(before) {
		t.Error("left or right changed the table on a candidate in no group")
	}
}

// TestGroupReplayGating: a replayed frame groups only candidates whose
// verdict events it has reached. The injection group forms at the third
// member's verdict, not before, and the summary counts only confirmed
// verdicts replayed so far.
func TestGroupReplayGating(t *testing.T) {
	dir := groupDir("mixed")
	evs := groupEvents(t, "mixed")
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.setArts(loadArtifacts(dir, evs))
	confirmed := 0
	formed := map[string]string{} // group route+class -> candidate whose verdict formed it
	for _, e := range evs {
		m.st.apply(e)
		if e.Kind == events.EventOracleVerdict && e.Verdict == "confirmed" {
			confirmed++
		}
		gr := m.grouping()
		if gr.Confirmed != confirmed {
			t.Fatalf("after seq %d: %d confirmed counted, %d replayed", e.Seq, gr.Confirmed, confirmed)
		}
		if e.Kind != events.EventOracleVerdict && len(gr.Groups) > 0 && confirmed == 0 {
			t.Fatalf("a group before any verdict, at seq %d", e.Seq)
		}
		for _, g := range gr.Groups {
			k := g.ClassText() + " " + g.RouteText()
			if _, ok := formed[k]; !ok {
				formed[k] = e.CandidateID
			}
			for _, i := range g.Members {
				if m.st.cands[i].verdictOf() != verdictConfirmed {
					t.Fatalf("seq %d: member %s has no confirmed verdict yet", e.Seq, m.st.cands[i].ID)
				}
			}
		}
		if s := gr.Summary(); (s == "") != (len(gr.Groups) == 0) {
			t.Fatalf("seq %d: summary %q with %d groups", e.Seq, s, len(gr.Groups))
		}
	}
	want := map[string]string{
		"injection /items": "20261201-090000-gr01-005",
		"xss /reflect":     "20261201-090000-gr01-008",
		"xss /search":      "20261201-090000-gr01-011",
		"injection /a%20b": "20261201-090000-gr01-014",
		"injection title: blind sql injection, time based": "20261201-090000-gr01-017",
		"authz /api/notes/{id}":                            "20261201-090000-gr01-023",
	}
	for k, id := range want {
		if formed[k] != id {
			t.Errorf("group %q formed at %q's event, want its third member %q", k, formed[k], id)
		}
	}
	if len(formed) != len(want) {
		t.Errorf("groups formed: %v", formed)
	}
	m.done = true
	m.st.merge(&m.arts)
	if got := m.grouping().Summary(); got != "21 confirmed · 7 distinct by class and route" {
		t.Errorf("final summary %q", got)
	}
}

// TestGroupRunJSONWins: with a valid run.json, a candidate is keyed on
// what run.json records for it; with none (a live run, or run.json
// missing), on its candidate_submitted event. In the mixed fixture one
// candidate's event route ("/a b") differs from run.json's ("/A%20b"),
// so the /a%20b group forms only from run.json.
func TestGroupRunJSONWins(t *testing.T) {
	evs := groupEvents(t, "mixed")
	finish := func(dir string) runfs.Grouping {
		m := replayModel(t, nil, 120, 44, modeNone, false)
		m.setArts(loadArtifacts(dir, evs))
		for _, e := range evs {
			m.st.apply(e)
		}
		m.done = true
		m.st.merge(&m.arts)
		return m.grouping()
	}
	with := finish(groupDir("mixed"))
	dir := copyRunDir(t, groupDir("mixed"))
	if err := os.Remove(filepath.Join(dir, "run.json")); err != nil {
		t.Fatal(err)
	}
	without := finish(dir)
	if got := with.Summary(); got != "21 confirmed · 7 distinct by class and route" || len(with.Groups) != 6 {
		t.Errorf("with run.json: %q, %d groups", got, len(with.Groups))
	}
	if got := without.Summary(); got != "21 confirmed · 8 distinct by class and route" || len(without.Groups) != 5 {
		t.Errorf("events only: %q, %d groups", got, len(without.Groups))
	}
	for _, g := range without.Groups {
		if g.Route == "/a%20b" {
			t.Errorf("the /a%%20b group formed from the events: %v", g.Members)
		}
	}
}

// TestGroupReplayMidAttack: during the attack stage nothing is confirmed,
// so nothing groups and the title has no summary.
func TestGroupReplayMidAttack(t *testing.T) {
	evs := groupEvents(t, "many")
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.setArts(loadArtifacts(groupDir("many"), evs))
	for _, e := range evs {
		if e.Kind == events.EventStageStarted && e.Stage == "confirm" {
			break
		}
		m.st.apply(e)
	}
	if len(m.st.cands) != 56 {
		t.Fatalf("%d candidates submitted, want 56", len(m.st.cands))
	}
	if gr := m.grouping(); len(gr.Groups) != 0 || gr.Confirmed != 0 {
		t.Fatalf("mid-attack: %d groups, %d confirmed", len(gr.Groups), gr.Confirmed)
	}
	if out := plain(m.render()); strings.Contains(out, "distinct by class and route") || strings.Contains(out, "56 candidates ·") {
		t.Fatalf("mid-attack frame shows grouping:\n%s", out)
	}
}

// TestNoEventsFrame: a run directory with no events.jsonl shows its
// results under the RESULTS mode word, never REPLAY, and says in the
// header and the key bar that there is nothing to replay.
func TestNoEventsFrame(t *testing.T) {
	for _, sz := range [][2]int{{80, 24}, {120, 44}} {
		m := groupModel(t, "noevents", sz[0], sz[1])
		out := lines(plain(m.render()))
		head, bar := out[0], out[len(out)-1]
		if !strings.HasPrefix(strings.TrimSpace(bar), "RESULTS") || strings.Contains(bar, "REPLAY") {
			t.Errorf("%dx%d: key bar %q", sz[0], sz[1], bar)
		}
		if !strings.Contains(bar, runfs.NoEventsShort) {
			t.Errorf("%dx%d: key bar lacks the note: %q", sz[0], sz[1], bar)
		}
		if !strings.Contains(head, "no events.jsonl") {
			t.Errorf("%dx%d: header lacks the note: %q", sz[0], sz[1], head)
		}
		if !strings.Contains(bar, "q quit") {
			t.Errorf("%dx%d: the note pushed out quit: %q", sz[0], sz[1], bar)
		}
	}
	// A replay with events says REPLAY, with no such note.
	m := groupModel(t, "mixed", 120, 44)
	if bar := lines(plain(m.render()))[43]; !strings.Contains(bar, "REPLAY") || strings.Contains(bar, "no events.jsonl") {
		t.Errorf("replay key bar %q", bar)
	}
}

// TestGroupRowTruncation: the group row keeps the member count whole and
// says how many IDs it could not show.
func TestGroupRowTruncation(t *testing.T) {
	ids := []string{"001", "002", "003", "004", "005"}
	cases := map[int]string{
		100: "5 candidates · 001, 002, 003, 004, 005",
		34:  "5 candidates · 001, 002 +3 more",
		20:  "5 candidates",
		3:   "5 candidates",
	}
	for w, want := range cases {
		if got := groupIDsText(ids, w); got != want {
			t.Errorf("width %d: %q, want %q", w, got, want)
		}
	}
	_ = runfs.GroupMin
}

// selectGroup selects the candidates-table row of the group whose
// normalised route is route, and fails if there is none.
func selectGroup(t *testing.T, m *model, route string) {
	t.Helper()
	m.focus = paneCands
	for range 64 {
		if it, gr, ok := m.selectedItem(); ok && it.header() && gr.Groups[it.g].Route == route {
			return
		}
		m.key(keyMsg("down"))
	}
	t.Fatalf("no group row with route %q", route)
}

// frameLine is the rendered frame's first line holding all of parts, in
// order, or "".
func frameLine(frame string, parts ...string) string {
	for _, l := range lines(frame) {
		rest, ok := l, true
		for _, p := range parts {
			i := strings.Index(rest, p)
			if i < 0 {
				ok = false
				break
			}
			rest = rest[i+len(p):]
		}
		if ok {
			return l
		}
	}
	return ""
}

// TestGroupClassIsTheKeys: a group's row and its GROUP pane show the
// class its key normalised, never its first member's recorded class,
// which may be mislabelled (006 records "injection" on the xss /reflect
// group) or capitalised (012 records "Injection"); a member's row and the
// pane's member list keep what that member recorded.
func TestGroupClassIsTheKeys(t *testing.T) {
	cases := []struct{ route, class, first, recorded string }{
		{"/reflect", "xss", "20261201-090000-gr01-006", "injection"},
		{"/a%20b", "injection", "20261201-090000-gr01-012", "Injection"},
	}
	for _, c := range cases {
		m := groupModel(t, "mixed", 140, 48)
		selectGroup(t, m, c.route)
		frame := plain(m.render())
		if frameLine(frame, "CONFIRMED", " "+c.class+" ", c.route+"  3 candidates") == "" {
			t.Errorf("%s: no group row with class %q:\n%s", c.route, c.class, frame)
		}
		if frameLine(frame, "CLASS", " "+c.class+" ") == "" {
			t.Errorf("%s: GROUP pane lacks CLASS %q", c.route, c.class)
		}
		if frameLine(frame, c.first+" · "+c.recorded+" · ") == "" {
			t.Errorf("%s: GROUP pane lacks member %s as recorded (%q)", c.route, c.first, c.recorded)
		}
		m.key(keyMsg("enter"))
		frame = plain(m.render())
		num := strings.TrimLeft(c.first[len(c.first)-3:], "0")
		if frameLine(frame, " "+num+" CONFIRMED", " "+c.recorded+" ") == "" {
			t.Errorf("%s: open group lacks member row %s with class %q:\n%s", c.route, num, c.recorded, frame)
		}
	}
}

// TestGroupMemberRowsAligned: an open group's member rows keep VERDICT and
// CLASS in their columns; the tree marks start the ROUTE cell.
func TestGroupMemberRowsAligned(t *testing.T) {
	m := groupModel(t, "mixed", 120, 44)
	selectGroup(t, m, "/items")
	m.key(keyMsg("enter"))
	frame := plain(m.render())
	head := frameLine(frame, "# VERDICT", "CLASS", "ROUTE")
	member := frameLine(frame, " 1 CONFIRMED", "injection", "├ /items?id=1'")
	last := frameLine(frame, "24 CONFIRMED", "injection", "└ POST /items")
	if head == "" || member == "" || last == "" {
		t.Fatalf("rows not found:\n%s", frame)
	}
	col := func(l, s string) int { return utf8.RuneCountInString(l[:strings.Index(l, s)]) }
	for _, l := range []string{member, last} {
		if col(l, "CONFIRMED") != col(head, "VERDICT") || col(l, "injection") != col(head, "CLASS") {
			t.Errorf("member row out of its columns:\n%s\n%s", head, l)
		}
		if mark := strings.IndexAny(l, "├└"); utf8.RuneCountInString(l[:mark]) != col(head, "ROUTE") {
			t.Errorf("tree mark not at the ROUTE column:\n%s\n%s", head, l)
		}
	}
}

// TestGroupRefusedNote: when a run groups and some confirmed candidates
// are refused grouping because their text cannot be shown as recorded,
// the notes say how many, as plain and report.html say it; with none
// refused, no such note.
func TestGroupRefusedNote(t *testing.T) {
	refused := func(name string) []string {
		var out []string
		groupModel(t, name, 120, 44).eachNote(func(n note) {
			if strings.Contains(n.Text, "counted on their own") {
				out = append(out, n.Text)
			}
		})
		return out
	}
	want := "18 confirmed candidates are counted on their own because their class, route or title cannot be shown as recorded."
	if got := refused("hostile"); len(got) != 1 || got[0] != want {
		t.Errorf("hostile: refused notes %q", got)
	}
	for _, name := range []string{"mixed", "many", "noevents", "none"} {
		if got := refused(name); len(got) != 0 {
			t.Errorf("%s: refused notes %q with none refused", name, got)
		}
	}
}

// TestNoEventsRecorded: with no events.jsonl, the header and STAGES pane
// show what run.json records, as report.html shows it: the run's elapsed
// time, each stage's status and duration, the estimated cost and budget; "—" only
// where run.json lacks a value.
func TestNoEventsRecorded(t *testing.T) {
	m := groupModel(t, "noevents", 120, 44)
	frame := plain(m.render())
	head := lines(frame)[0]
	for _, want := range []string{"elapsed 1:07", "$0.0123 / $0.5000"} {
		if !strings.Contains(head, want) {
			t.Errorf("header lacks %q: %q", want, head)
		}
	}
	for _, want := range [][]string{{"sandbox", "done", "2.0s"}, {"attack", "done", "30.0s"}, {"confirm", "done", "20.0s"}} {
		if frameLine(frame, want...) == "" {
			t.Errorf("STAGES lacks %q:\n%s", want, frame)
		}
	}

	// A manifest with gaps: no end for the run or for a stage, a stage
	// that never ran, one with no status, and an end before its start.
	dir := t.TempDir()
	run := `{"run_id":"r","manifest":{"started":"2026-12-01T09:00:00Z","stages":[` +
		`{"stage":"sandbox","status":"complete","started":"2026-12-01T09:00:00Z","ended":"2026-12-01T09:00:02Z"},` +
		`{"stage":"recon","status":"failed","started":"2026-12-01T09:00:03Z","detail":"scanner missing"},` +
		`{"stage":"oracle","status":"pending"},` +
		`{"stage":"attack","started":"2026-12-01T09:00:09Z","ended":"2026-12-01T09:00:05Z"}]},` +
		`"usage":{"usd":0,"llm_calls":0},"confirmed":[]}`
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(run), 0o600); err != nil {
		t.Fatal(err)
	}
	m = replayModel(t, nil, 120, 44, modeNone, false)
	m.opts.NoEvents = true
	m.setArts(loadArtifacts(dir, nil))
	m.done = true
	m.st.merge(&m.arts)
	frame = plain(m.render())
	head = lines(frame)[0]
	if !strings.Contains(head, "elapsed —") || !strings.Contains(head, "$0 est.") {
		t.Errorf("header %q", head)
	}
	for _, want := range [][]string{
		{"sandbox", "done", "2.0s"},
		{"recon", "failed", "—"},
		{"oracle", "pending", "—"},
		{"attack", "—", "—"},
		{"confirm", "—", "—"}, // not in the manifest
	} {
		if frameLine(frame, want...) == "" {
			t.Errorf("STAGES lacks %q:\n%s", want, frame)
		}
	}

	// No start: elapsed is not known. A year-9999 end saturates its span:
	// unknown, not a duration. A stage listed twice shows twice, in the
	// manifest's order, as report.html and plain list it.
	frame = recordedFrame(t, `{"run_id":"r","manifest":{"ended":"2026-12-01T09:01:07Z","stages":[`+
		`{"stage":"attack","status":"complete","started":"2026-12-01T09:00:09Z","ended":"9999-12-31T23:59:59Z"},`+
		`{"stage":"attack","status":"complete","started":"2026-12-01T09:00:09Z","ended":"2026-12-01T09:00:39Z"}]},`+
		`"usage":{"usd":0.00004},"settings":{"budget_usd":0.25},"confirmed":[]}`)
	ls := lines(frame)
	if !strings.Contains(ls[0], "elapsed —") || !strings.Contains(ls[0], "<$0.0001 / $0.2500") {
		t.Errorf("no start: header %q", ls[0])
	}
	if left := string([]rune(ls[2])[:42]); frameLine(left, "attack", "done", "—") == "" { // the STAGES pane alone
		t.Errorf("first attack entry: %q", ls[2])
	}
	if frameLine(ls[3], "attack", "done", "30.0s") == "" {
		t.Errorf("second attack entry: %q", ls[3])
	}
	if strings.Contains(frame, "2562047") {
		t.Errorf("a saturated span shown as a duration:\n%s", frame)
	}
}

// recordedFrame is the first frame of a run directory with no
// events.jsonl whose run.json is raw.
func recordedFrame(t *testing.T, raw string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	m := replayModel(t, nil, 120, 44, modeNone, false)
	m.opts.NoEvents = true
	m.setArts(loadArtifacts(dir, nil))
	m.done = true
	m.st.merge(&m.arts)
	return plain(m.render())
}
