package runfs

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/bench/score"
)

// named is a confirmed candidate recorded with class, route and title.
func named(class, route, title string) GroupID {
	return CandidateGroupID(true, class, route, title, "")
}

// scorerKey is the key bench/score's dedup loop gives a finding,
// through its exported Normalize and IdentityKey (bench/score.ScoreRun also
// applies a target's ground-truth class, which needs a target profile the
// views do not have).
func scorerKey(class, route, title, pocRoute string) string {
	cls, rt, _ := score.Normalize(score.DefaultNormRules, "", score.Confirmed{Class: class, Route: route, Title: title, PoCRoute: pocRoute})
	return score.IdentityKey(cls, rt, title)
}

func TestGroupThreshold(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4, 55} {
		ids := make([]GroupID, n)
		for i := range ids {
			ids[i] = named("injection", "/items", "SQL injection in /items")
		}
		g := Groups(ids)
		wantGroups := 0
		if n >= 3 {
			wantGroups = 1
		}
		if len(g.Groups) != wantGroups {
			t.Errorf("%d alike: %d groups, want %d", n, len(g.Groups), wantGroups)
		}
		if g.Confirmed != n {
			t.Errorf("%d alike: Confirmed %d", n, g.Confirmed)
		}
		if want := min(n, 1); g.Distinct != want {
			t.Errorf("%d alike: Distinct %d, want %d", n, g.Distinct, want)
		}
		wantSum := ""
		if n >= 3 {
			wantSum = strconv.Itoa(n) + " confirmed · 1 distinct by class and route"
		}
		if got := g.Summary(); got != wantSum {
			t.Errorf("%d alike: Summary %q, want %q", n, got, wantSum)
		}
	}
	if GroupMin != 3 {
		t.Errorf("GroupMin = %d; Harry's rule is three or more", GroupMin)
	}
}

// TestGroupKeyIsTheScorers holds every key to the benchmark scorer's for
// the same recorded values, on the shapes real runs record.
func TestGroupKeyIsTheScorers(t *testing.T) {
	cases := []struct {
		name                string
		class, route, title string
		key, gClass, gRoute string
		gTitle              string
	}{
		{"payload in the query", "injection", "/items?id=0%20UNION%20SELECT%20secret,2%20FROM%20secrets--", "SQL injection",
			"injection|/items", "injection", "/items", ""},
		{"quote in the query", "injection", "/items?id=1'", "SQL injection", "injection|/items", "injection", "/items", ""},
		{"case and trailing slash", "injection", "/Items/", "x", "injection|/items", "injection", "/items", ""},
		{"numeric id 1", "authz", "/api/notes/1", "IDOR", "authz|/api/notes/{id}", "authz", "/api/notes/{id}", ""},
		{"numeric id 2", "authz", "/api/notes/2", "IDOR", "authz|/api/notes/{id}", "authz", "/api/notes/{id}", ""},
		{"mislabelled class, route rule", "injection", "/reflect?q=%3Csvg%3E", "Reflected XSS", "xss|/reflect", "xss", "/reflect", ""},
		{"mislabelled class, title rule", "injection", "/elsewhere", "Stored XSS in a comment", "xss|/elsewhere", "xss", "/elsewhere", ""},
		{"no rule: raw class lowercased", "SSRF", "/weird", "something", "ssrf|/weird", "ssrf", "/weird", ""},
		{"no route: the title's path", "injection", "", "SQL injection in /items endpoint", "injection|/items", "injection", "/items", ""},
		{"no route, no path in the title", "injection", "", "Blind  SQL injection, TIME based",
			"injection|title:blind sql injection, time based", "injection", "", "blind sql injection, time based"},
		// A leading method word is dropped.
		{"method word", "ssti", "GET /render", "Server-side template injection in /render", "ssti|/render", "ssti", "/render", ""},
		{"method word, numeric id", "injection", "POST /api/notes/2", "IDOR", "authz|/api/notes/{id}", "authz", "/api/notes/{id}", ""},
		{"look-alike path kept", "injection", "/getitems", "x", "injection|/getitems", "injection", "/getitems", ""},
		// The query goes before scheme and host, so a URL in the query
		// stays in the query.
		{"url in the query", "ssrf", "/fetch?url=http://zt-oob/x", "SSRF", "ssrf|/fetch", "ssrf", "/fetch", ""},
		// A route that becomes empty takes the title's path, as no route does.
		{"query alone", "injection", "?id=1", "SQL injection in /items", "injection|/items", "injection", "/items", ""},
		{"absolute url", "ssrf", "HTTP://Target/Render?x=1", "x", "ssti|/render", "ssti", "/render", ""},
	}
	for _, c := range cases {
		id := named(c.class, c.route, c.title)
		if id.Key != c.key || id.Class != c.gClass || id.Route != c.gRoute || id.Title != c.gTitle {
			t.Errorf("%s: key %q class %q route %q title %q; want %q %q %q %q",
				c.name, id.Key, id.Class, id.Route, id.Title, c.key, c.gClass, c.gRoute, c.gTitle)
		}
		if sk := scorerKey(c.class, c.route, c.title, ""); id.Key != sk {
			t.Errorf("%s: key %q, the scorer's %q", c.name, id.Key, sk)
		}
		if id.RecordedClass != c.class || id.RecordedRoute != c.route {
			t.Errorf("%s: recorded %q %q", c.name, id.RecordedClass, id.RecordedRoute)
		}
	}
}

// TestGroupHostileNeverGroups: a value the key is taken from that a view
// does not show as recorded keeps the candidate out of every group, where
// the scorer would count it with others; so does a key part that
// sanitising would change or the cap would cut.
func TestGroupHostileNeverGroups(t *testing.T) {
	long := "/l/" + strings.Repeat("a", MaxRouteBytes)
	cases := map[string][3]string{
		"escape in the route":     {"injection", "/items\u001b[31m", "SQL injection"},
		"bidi in the route":       {"xss", "/q\u202e", "XSS"},
		"zero width in the route": {"xss", "/q\u200b", "XSS"},
		"route over the cap":      {"ssrf", long, "SSRF"},
		"route trailing space":    {"injection", "/items ", "SQL injection"},
		"route leading space":     {"injection", " /items", "SQL injection"},
		"escape in the class":     {"inj\u001b[1mection", "/items", "SQL injection"},
		"class over the cap":      {strings.Repeat("c", MaxGroupClassBytes+1), "/items", "x"},
		"class trailing space":    {"injection ", "/items", "x"},
		"escape in the title":     {"injection", "", "SQL injection \u001b[2Jsomewhere"},
		"NUL in the title":        {"injection", "", "SQL\u0000injection"},
		"title over the cap":      {"injection", "/items", strings.Repeat("t", MaxGroupTitleBytes+1)},
		"title leading space":     {"injection", "/items", " SQL injection"},
		// Each value is clean and within its cap, but lowercasing grows
		// the canonical route past it.
		"canonical route over the cap": {"injection", "/" + strings.Repeat("Ⱥ", (MaxRouteBytes-1)/2), "x"},
	}
	for name, v := range cases {
		ids := []GroupID{named(v[0], v[1], v[2]), named(v[0], v[1], v[2]), named(v[0], v[1], v[2])}
		if ids[0].Key != "" {
			t.Errorf("%s: key %q, want none", name, ids[0].Key)
		}
		g := Groups(ids)
		if len(g.Groups) != 0 || g.Distinct != 3 || g.Summary() != "" {
			t.Errorf("%s: %d groups, %d distinct, summary %q; want none, 3, none", name, len(g.Groups), g.Distinct, g.Summary())
		}
	}
	// A clean value made of markup groups: the views must render it inert.
	if id := named("<img src=x onerror=alert(1)>", "/p/7/<script>alert(1)</script>", "<b>x</b>"); id.Key == "" {
		t.Error("clean markup has no key")
	} else if id.Route != "/p/{id}/<script>alert(1)</script>" {
		t.Errorf("markup route %q", id.Route)
	}
	// Empty values are shown as recorded: no class, no route and no title
	// still make the scorer's key.
	if id := named("", "", ""); id.Key != scorerKey("", "", "", "") || id.Key == "" {
		t.Errorf("empty values: key %q", id.Key)
	}
}

func TestGroupsCountAndOrder(t *testing.T) {
	unc := CandidateGroupID(false, "injection", "/items", "SQL injection", "")
	ids := []GroupID{
		named("injection", "/items?id=1'", "SQL injection"), // 0
		unc,                             // 1
		named("ssrf", "/fetch", "SSRF"), // 2
		named("injection", "/items?id=0%20UNION", "SQL inj."), // 3
		named("injection", "/x\u001b[1m", "SQL injection"),    // 4: never grouped
		unc,                                   // 5
		named("ssrf", "/fetch?url=x", "SSRF"), // 6
		named("injection", "/x\u001b[1m", "SQL injection"), // 7: never grouped
		named("xss", "/items", "Reflected XSS"),            // 8: /items is injection's
		named("injection", "/x\u001b[1m", "SQL injection"), // 9: never grouped
		unc, // 10
	}
	g := Groups(ids)
	if len(g.Groups) != 1 {
		t.Fatalf("%d groups, want 1", len(g.Groups))
	}
	if got := g.Groups[0].Members; !slices.Equal(got, []int{0, 3, 8}) {
		t.Errorf("members %v, want [0 3 8] in order", got)
	}
	if g.Confirmed != 8 {
		t.Errorf("Confirmed %d, want 8", g.Confirmed)
	}
	// injection /items, ssrf /fetch (a pair, not a group), and three
	// candidates never grouped, each its own.
	if g.Distinct != 5 {
		t.Errorf("Distinct %d, want 5", g.Distinct)
	}
	if got, want := g.Summary(), "8 confirmed · 5 distinct by class and route"; got != want {
		t.Errorf("Summary %q, want %q", got, want)
	}
	if got, want := g.RefusedNote(), "3 confirmed candidates are counted on their own because their class, route or title cannot be shown as recorded."; g.Refused != 3 || got != want {
		t.Errorf("Refused %d, RefusedNote %q", g.Refused, got)
	}
	one := Groups(append(ids[:10:10], named("injection", "/x\u001b[2m", "x")))
	if got := one.RefusedNote(); !strings.HasPrefix(got, "4 confirmed") {
		t.Errorf("RefusedNote %q", got)
	}
	if got := Groups([]GroupID{named("a", "/a", "a"), named("a", "/a", "a"), named("a", "/a", "a"), named("b", "/b\u001b[1m", "b")}).RefusedNote(); got != "1 confirmed candidate is counted on its own because its class, route or title cannot be shown as recorded." {
		t.Errorf("RefusedNote for one: %q", got)
	}
	// Refused candidates but no group: no summary, so no note.
	if got := Groups([]GroupID{named("b", "/b\u001b[1m", "b")}).RefusedNote(); got != "" {
		t.Errorf("RefusedNote without a group: %q", got)
	}
	if grp := g.Groups[0]; grp.ClassText() != "injection" || grp.RouteText() != "/items" {
		t.Errorf("group shows %q %q", grp.ClassText(), grp.RouteText())
	}
	for i, id := range ids {
		in := g.Of[i] >= 0
		if !id.Confirmed && in {
			t.Errorf("unconfirmed %d is in a group", i)
		}
		if in && !slices.Contains(g.Groups[g.Of[i]].Members, i) {
			t.Errorf("Of[%d] names a group that does not list it", i)
		}
	}
	seen := map[int]int{}
	for _, grp := range g.Groups {
		for _, m := range grp.Members {
			seen[m]++
		}
	}
	for i, id := range ids {
		if id.Confirmed && g.Of[i] < 0 {
			seen[i]++
		}
	}
	for i, id := range ids {
		if id.Confirmed && seen[i] != 1 {
			t.Errorf("confirmed %d listed %d times", i, seen[i])
		}
	}
}

// TestGroupSummaryOnlyWithAGroup: two alike stay two rows, and with no
// group there is no summary line, even when the counts differ.
func TestGroupSummaryOnlyWithAGroup(t *testing.T) {
	g := Groups([]GroupID{named("ssrf", "/fetch", "SSRF"), named("ssrf", "/fetch?url=y", "SSRF"), named("xss", "/q", "XSS")})
	if len(g.Groups) != 0 || g.Summary() != "" {
		t.Errorf("a pair grouped: %d groups, summary %q", len(g.Groups), g.Summary())
	}
	if g.Confirmed != 3 || g.Distinct != 2 {
		t.Errorf("Confirmed %d Distinct %d, want 3 and 2", g.Confirmed, g.Distinct)
	}
}

// TestScorer53To2 reproduces bench/score/score_test.go:43
// (Test53To2DedupWithGLMMislabel) through Groups and Summary: 53 findings
// all labelled "injection", 30 SQL injection at /items and 23 XSS at
// /reflect, all but the first of each with no route.
func TestScorer53To2(t *testing.T) {
	var ids []GroupID
	ids = append(ids, named("injection", "/items", "SQL injection in /items"))
	for i := 1; i < 30; i++ {
		ids = append(ids, named("injection", "", "SQL injection in /items"))
	}
	ids = append(ids, named("injection", "/reflect", "Reflected XSS in /reflect"))
	for i := 1; i < 23; i++ {
		ids = append(ids, named("injection", "", "Reflected XSS in /reflect"))
	}
	g := Groups(ids)
	if got, want := g.Summary(), "53 confirmed · 2 distinct by class and route"; got != want {
		t.Errorf("Summary %q, want %q", got, want)
	}
	if len(g.Groups) != 2 || len(g.Groups[0].Members) != 30 || len(g.Groups[1].Members) != 23 {
		t.Fatalf("groups %+v", g.Groups)
	}
	if g.Groups[1].Class != "xss" || g.Groups[1].Route != "/reflect" {
		t.Errorf("second group %q %q, want xss /reflect", g.Groups[1].Class, g.Groups[1].Route)
	}
}

// TestGroupFixturesCountAsTheScorer: over each fixture's run.json, the
// distinct count is the one bench/score's dedup loop gives the same
// confirmed list, but for the hostile fixture, whose candidates the views
// never group and so count one by one.
func TestGroupFixturesCountAsTheScorer(t *testing.T) {
	cases := []struct {
		dir                       string
		confirmed, ui, scorer, gs int
	}{
		{"mixed", 21, 7, 7, 6},
		{"many", 56, 2, 2, 1},
		{"noevents", 7, 3, 3, 1},
		{"none", 1, 1, 1, 0},
		{"hostile", 21, 19, 6, 1},
	}
	for _, c := range cases {
		j, err := ReadRunJSON(filepath.Join("testdata", "groups", c.dir, "run.json"))
		if err != nil {
			t.Fatalf("%s: %v", c.dir, err)
		}
		var ids []GroupID
		keys := map[string]bool{}
		for _, f := range j.File.Confirmed {
			ids = append(ids, CandidateGroupID(true, f.Class, f.Route, f.Title, f.PoCRoute))
			keys[scorerKey(f.Class, f.Route, f.Title, f.PoCRoute)] = true
		}
		g := Groups(ids)
		if g.Confirmed != c.confirmed || g.Distinct != c.ui || len(keys) != c.scorer || len(g.Groups) != c.gs {
			t.Errorf("%s: confirmed %d, distinct %d, scorer %d, groups %d; want %d %d %d %d",
				c.dir, g.Confirmed, g.Distinct, len(keys), len(g.Groups), c.confirmed, c.ui, c.scorer, c.gs)
		}
	}
}

func TestGroupTexts(t *testing.T) {
	if got := GroupCountText(52); got != "52 candidates" {
		t.Errorf("GroupCountText(52) = %q", got)
	}
	if got := ShortID("run-1", "run-1-007"); got != "007" {
		t.Errorf("ShortID = %q", got)
	}
	if got := ShortID("run-1", "other-007"); got != "other-007" {
		t.Errorf("ShortID of a foreign ID = %q", got)
	}
	g := Group{Class: "", Route: "", Title: "blind sql injection"}
	if g.ClassText() != "(no class)" || g.RouteText() != "title: blind sql injection" {
		t.Errorf("texts %q %q", g.ClassText(), g.RouteText())
	}
	cls, route := MemberText(named("injection", "", "SQL injection"))
	if cls != "injection" || route != "(no route)" {
		t.Errorf("MemberText %q %q", cls, route)
	}
	// Every step CanonRoute and RouteFromTitle take at the copied commit,
	// and the class rule (score.Normalize).
	for _, w := range []string{"normalised for counting duplicates", "lowercased", "leading method word", "the query", "the fragment",
		"leading scheme://host", "{id}", "trailing slash", "no route, or one that becomes empty, takes the first path in its title", "route or title", "benchmark's rules"} {
		if !strings.Contains(GroupKeyNote, w) {
			t.Errorf("GroupKeyNote lacks %q", w)
		}
	}
	// The clause for a route that is there but canonicalises to nothing
	// ("?q=1", "/"), on its own, so dropping it fails this line and not
	// only the longer phrase above.
	if !strings.Contains(GroupKeyNote, "or one that becomes empty,") {
		t.Errorf("GroupKeyNote lacks the clause for a route that becomes empty")
	}
}
