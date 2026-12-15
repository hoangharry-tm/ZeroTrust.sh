package htmlreport

import (
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// groupDir is one of the synthetic run directories for candidate groups
// (internal/ui/runfs/testdata/groups, see its README).
func groupDir(name string) string { return filepath.Join("..", "runfs", "testdata", "groups", name) }

// groupParts is what the group goldens hold of a page: the masthead and
// the Findings section.
func groupParts(t *testing.T, page string) string {
	t.Helper()
	cut := func(from, to string) string {
		i := strings.Index(page, from)
		j := strings.Index(page[max(i, 0):], to)
		if i < 0 || j < 0 {
			t.Fatalf("page lacks %q ... %q", from, to)
		}
		return page[i : i+j+len(to)]
	}
	return cut(`<header class="mast">`, "</header>") + "\n" + cut(`<section class="s" id="findings">`, "</section>") + "\n"
}

// TestGroupGolden: a group is one <details> row of the findings table,
// with every member's full ID and every member's own row inside it, and
// the masthead's summary line; a run where nothing groups has neither.
func TestGroupGolden(t *testing.T) {
	for _, name := range []string{"mixed", "hostile", "many", "noevents", "none", "pocroute"} {
		t.Run(name, func(t *testing.T) {
			page := writeReport(t, copyDir(t, groupDir(name)))
			got := groupParts(t, page)
			path := filepath.Join("testdata", "golden", "groups-"+name+".html")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden (run with -update to create it): %v", err)
			}
			if got != string(want) {
				t.Fatalf("groups differ from %s; rerun with -update and review the diff", path)
			}
			checkCSP(t, page)
			checkInert(t, page)
		})
	}
}

// TestGroupCountsAndMembers: the page's groups, summary and member IDs
// for the mixed fixture, read from the page.
func TestGroupCountsAndMembers(t *testing.T) {
	page := writeReport(t, copyDir(t, groupDir("mixed")))
	for _, want := range []string{
		`<p class="sub">21 confirmed of 24 candidates</p>`,
		`<p class="sub">21 confirmed · 7 distinct by class and route</p>`,
		// The key, normalised, on the group's row: the class the route
		// names, not the first member's mislabelled "injection" (006), nor
		// the first member's capitalised "Injection" (012).
		`<span class="c-cls"><span class="vh">Class, normalised for counting duplicates: </span>xss</span><span class="c-route"><span class="vh">Route, normalised for counting duplicates: </span>/reflect</span>`,
		`<span class="c-cls"><span class="vh">Class, normalised for counting duplicates: </span>injection</span><span class="c-route"><span class="vh">Route, normalised for counting duplicates: </span>/a%20b</span>`,
		`<span class="vh">Route, normalised for counting duplicates: </span>/api/notes/{id}</span>`,
		`<span class="vh">Route, normalised for counting duplicates: </span>title: blind sql injection, time based</span>`,
		`<p class="muted">` + html.EscapeString(runfs.GroupKeyNote) + `</p>`,
		// Each member as it recorded its class and route.
		`<ul class="plain mono small"><li>20261201-090000-gr01-001 · injection · /items?id=1&#39;</li><li>20261201-090000-gr01-003 · injection · /items?id=0%20UNION%20SELECT%20secret,2%20FROM%20secrets--</li><li>20261201-090000-gr01-005 · injection · /Items/</li><li>20261201-090000-gr01-024 · injection · POST /items</li></ul>`,
		`<ul class="plain mono small"><li>20261201-090000-gr01-006 · injection · /reflect?q=%3Csvg%3E</li><li>20261201-090000-gr01-007 · xss · /reflect?q=&lt;script&gt;</li><li>20261201-090000-gr01-008 · xss · /reflect</li></ul>`,
		`<ul class="plain mono small"><li>20261201-090000-gr01-012 · Injection · /a%20b</li>`,
		`<li>20261201-090000-gr01-015 · injection · (no route)</li>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if n := strings.Count(page, `<span class="vh">Verdict of every candidate in this group: </span>`); n != 6 {
		t.Errorf("%d groups, want 6", n)
	}
	// Every candidate keeps its own row: 24 findings rows, six group rows.
	if n := strings.Count(page, `<span class="vh">Candidate: </span>`); n != 24 {
		t.Errorf("%d candidate rows, want 24", n)
	}
	if strings.Contains(page, "counted on their own") {
		t.Error("a run that refuses no confirmed candidate says it refused some")
	}
	page = writeReport(t, copyDir(t, groupDir("none")))
	if strings.Contains(page, "distinct by class and route") || strings.Contains(page, "in this group") {
		t.Error("a run with no group shows grouping")
	}
}

// TestGroupRefusedNote: when a run groups and some confirmed candidates
// are refused grouping because their text cannot be shown as recorded,
// the masthead says how many, under the summary, as the other views do.
func TestGroupRefusedNote(t *testing.T) {
	page := writeReport(t, copyDir(t, groupDir("hostile")))
	want := `<p class="sub">18 confirmed candidates are counted on their own because their class, route or title cannot be shown as recorded.</p>`
	if !strings.Contains(page, want) {
		t.Errorf("page lacks %s", want)
	}
	if i, j := strings.Index(page, "distinct by class and route"), strings.Index(page, want); i < 0 || j < i {
		t.Error("the refused note is not under the summary")
	}
}

// TestGroupHostileMembersInert: a group whose class, route and member IDs
// are markup (clean text, so they group) renders inert and escaped.
func TestGroupHostileMembersInert(t *testing.T) {
	dir := t.TempDir()
	markup := `</script><script>alert(1)</script> "><img src=x onerror=alert(1)> <svg onload=alert(1)> <a href="javascript:alert(1)">x</a>`
	var confirmed []any
	for i := range 3 {
		confirmed = append(confirmed, map[string]any{"id": "run-x-<img src=x onerror=alert(" + string(rune('1'+i)) + ")>",
			"class": markup, "title": markup, "route": "GET /g?" + markup})
	}
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "run-x", "confirmed": confirmed})
	page := writeReport(t, dir)
	checkCSP(t, page)
	checkInert(t, page)
	if n := strings.Count(page, `<span class="vh">Verdict of every candidate in this group: </span>`); n != 1 {
		t.Fatalf("%d groups, want 1", n)
	}
	for _, want := range []string{
		"<li>run-x-&lt;img src=x onerror=alert(1)&gt; · &lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;",
		"3 candidates · &lt;img src=x onerror=alert(1)&gt;, &lt;img src=x onerror=alert(2)&gt;, &lt;img src=x onerror=alert(3)&gt;",
		" · GET /g?&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;",
		// The key's route: canonical, the method word and the query dropped.
		"<span class=\"vh\">Route, normalised for counting duplicates: </span>/g</span>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
}

// TestGroupBriefCountFirst: a group's row, cut at its end when narrow,
// starts with how many members it names of how many when it cannot name
// them all, so the IDs give way first and the counts are never cut.
func TestGroupBriefCountFirst(t *testing.T) {
	page := writeReport(t, copyDir(t, groupDir("many")))
	want := "first 5 of 55: 001, 002, 003, 004, 005</span>"
	if !strings.Contains(page, want) {
		t.Errorf("page lacks %s", want)
	}
	if strings.Contains(page, " more</span>") || strings.Contains(page, "not named") {
		t.Error("a group row says how many it does not name after its IDs, or at length")
	}
	// Five or fewer members: every one named, nothing more said.
	page = writeReport(t, copyDir(t, groupDir("mixed")))
	if !strings.Contains(page, "4 candidates · 001, 003, 005, 024</span>") || strings.Contains(page, " of 4: ") {
		t.Error("a group of four does not name its members alone")
	}
}

// TestEstimatedCostAndSpans: the usage figure is labelled an estimate, in
// the summary and in the trace; a run with no start, or a year-9999 end,
// shows its duration as unknown, never as a saturated span; a stage the
// manifest lists twice is a row each time, as in the TUI and plain.
func TestEstimatedCostAndSpans(t *testing.T) {
	dir := t.TempDir()
	run := `{"run_id":"r","manifest":{"ended":"2026-12-01T09:01:07Z","stages":[` +
		`{"stage":"attack","status":"complete","started":"2026-12-01T09:00:09Z","ended":"9999-12-31T23:59:59Z"},` +
		`{"stage":"attack","status":"complete","started":"2026-12-01T09:00:09Z","ended":"2026-12-01T09:00:39Z"}]},` +
		`"usage":{"usd":0.0123,"llm_calls":12},"settings":{"budget_usd":0.5},"confirmed":[]}`
	evs := `{"seq":1,"time":"2026-12-01T09:00:10Z","kind":"budget_tick","stage":"attack","usage":{"usd":0.00004,"budget_usd":0.5,"llm_calls":1}}` + "\n"
	for name, body := range map[string]string{"run.json": run, "events.jsonl": evs} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	page := writeReport(t, dir)
	for _, want := range []string{
		`<dt class="lab">Estimated cost (USD, from configured prices)</dt><dd>$0.0123 of $0.5000</dd>`,
		`estimated cost &lt;$0.0001 of $0.5000 (from configured prices)`,
		`<dt class="lab">Duration</dt><dd><span class="empty">—</span></dd>`,
		`<td class="num empty">—</td>`,
		`<td class="num">30.0 s</td>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if n := strings.Count(page, `<td class="mono name known">attack</td>`); n != 2 {
		t.Errorf("%d attack rows, want 2", n)
	}
	for _, bad := range []string{"Spend", "spent", "2562047"} {
		if strings.Contains(page, bad) {
			t.Errorf("page holds %q", bad)
		}
	}
}
