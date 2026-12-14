package htmlreport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	for _, name := range []string{"mixed", "hostile", "many", "noevents", "none"} {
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
		`<p class="sub">19 confirmed of 22 candidates</p>`,
		`<p class="sub">19 confirmed · 13 distinct by class and route</p>`,
		`<ul class="plain mono small"><li>20261201-090000-gr01-001</li><li>20261201-090000-gr01-003</li><li>20261201-090000-gr01-005</li></ul>`,
		`<ul class="plain mono small"><li>20261201-090000-gr01-006</li><li>20261201-090000-gr01-007</li><li>20261201-090000-gr01-008</li></ul>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if n := strings.Count(page, `<span class="vh">Verdict of every candidate in this group: </span>`); n != 2 {
		t.Errorf("%d groups, want 2", n)
	}
	// Every candidate keeps its own row: 22 findings rows, two group rows.
	if n := strings.Count(page, `<span class="vh">Candidate: </span>`); n != 22 {
		t.Errorf("%d candidate rows, want 22", n)
	}
	page = writeReport(t, copyDir(t, groupDir("none")))
	if strings.Contains(page, "distinct by class and route") || strings.Contains(page, "in this group") {
		t.Error("a run with no group shows grouping")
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
		"<li>run-x-&lt;img src=x onerror=alert(1)&gt;</li>",
		"3 candidates · &lt;img src=x onerror=alert(1)&gt;, &lt;img src=x onerror=alert(2)&gt;, &lt;img src=x onerror=alert(3)&gt;",
		"GET /g?&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
}
