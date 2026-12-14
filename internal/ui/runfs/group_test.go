package runfs

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// named is a confirmed candidate whose candidate_submitted event names
// class, method and route.
func named(class, method, route string) GroupID {
	return CandidateGroupID(true, class, "", method, route, "", "", "")
}

func TestGroupThreshold(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4, 55} {
		ids := make([]GroupID, n)
		for i := range ids {
			ids[i] = named("injection", "GET", "/items")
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
		wantDistinct := min(n, 1)
		if g.Distinct != wantDistinct {
			t.Errorf("%d alike: Distinct %d, want %d", n, g.Distinct, wantDistinct)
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

// TestGroupRouteIsExact holds grouping to the route as recorded, byte for
// byte: no case folding, no percent-decoding, the query and the method
// kept, and nothing that sanitising would change.
func TestGroupRouteIsExact(t *testing.T) {
	base := named("injection", "GET", "/items")
	if base.Key == "" {
		t.Fatal("a clean route has no key")
	}
	same := []GroupID{
		named("injection", "GET", "/items"),
		// run.json's route, "METHOD target", is the same route.
		CandidateGroupID(true, "", "injection", "", "", "GET /items", "", ""),
		// A run.json class beside the same event class is no dispute.
		CandidateGroupID(true, "injection", "injection", "GET", "/items", "", "", ""),
	}
	for i, id := range same {
		if id.Key != base.Key {
			t.Errorf("same[%d] key %q, want %q", i, id.Key, base.Key)
		}
	}
	differ := map[string]GroupID{
		"case":           named("injection", "GET", "/Items"),
		"encoding":       named("injection", "GET", "/it%65ms"),
		"query":          named("injection", "GET", "/items?id=1"),
		"fragment":       named("injection", "GET", "/items#a"),
		"method":         named("injection", "POST", "/items"),
		"method case":    named("injection", "get", "/items"),
		"no method":      named("injection", "", "/items"),
		"class":          named("xss", "GET", "/items"),
		"class case":     named("Injection", "GET", "/items"),
		"from the PoC":   CandidateGroupID(true, "injection", "", "", "", "", "GET", "/items"),
		"trailing slash": named("injection", "GET", "/items/"),
	}
	for name, id := range differ {
		switch id.Key {
		case "":
			t.Errorf("%s: no key; want a key of its own", name)
		case base.Key:
			t.Errorf("%s: groups with GET /items", name)
		}
	}
	never := map[string]GroupID{
		"unconfirmed":         CandidateGroupID(false, "injection", "", "GET", "/items", "", "", ""),
		"no route":            named("injection", "", ""),
		"blank route":         named("injection", "GET", "   "),
		"escape in route":     named("injection", "GET", "/items\u001b[31m"),
		"bidi in route":       named("injection", "GET", "/items\u202e"),
		"zero width in route": named("injection", "GET", "/it\u200bems"),
		"line break":          named("injection", "GET", "/items\n"),
		"space at the end":    named("injection", "GET", "/items "),
		"long route":          named("injection", "GET", "/"+strings.Repeat("a", MaxRouteBytes)),
		"escape in method":    named("injection", "GET\u001b[1m", "/items"),
		"no class":            named("", "GET", "/items"),
		"escape in class":     named("inj\u001b[1mection", "GET", "/items"),
		"bidi in class":       named("injection\u202e", "GET", "/items"),
		"space in class end":  named("injection ", "GET", "/items"),
		"long class":          named(strings.Repeat("c", MaxGroupClassBytes+1), "GET", "/items"),
		"class in dispute":    CandidateGroupID(true, "injection", "xss", "GET", "/items", "", "", ""),
		"two spaces run.json": CandidateGroupID(true, "injection", "", "", "", "GET  /items", "", ""),
	}
	for name, id := range never {
		if id.Key != "" {
			t.Errorf("%s: key %q; want none", name, id.Key)
		}
	}
	// A placeholder or HTML in a clean route is text: it groups.
	if named("injection", "GET", "/p/{id}?<script>").Key == "" {
		t.Error("a clean route with a placeholder and markup has no key")
	}
	// The route shown is the method and target, or the path alone from a
	// PoC request.
	if got := base.Route; got != "GET /items" {
		t.Errorf("Route %q", got)
	}
	if got := differ["from the PoC"]; got.Route != "/items" || !got.FromPoC {
		t.Errorf("PoC route %q from PoC %v", got.Route, got.FromPoC)
	}
}

// TestGroupsCountAndOrder: unconfirmed candidates are never grouped or
// counted, a candidate with no route is a distinct item of its own, every
// confirmed candidate is a member of one group or on its own, and members
// keep their order.
func TestGroupsCountAndOrder(t *testing.T) {
	unc := CandidateGroupID(false, "injection", "", "GET", "/items", "", "", "")
	ids := []GroupID{
		named("injection", "GET", "/items"), // 0
		unc,                                 // 1
		named("ssrf", "GET", "/fetch"),      // 2
		named("injection", "GET", "/items"), // 3
		named("injection", "", ""),          // 4: no route
		unc,                                 // 5
		named("ssrf", "GET", "/fetch"),      // 6
		named("injection", "", ""),          // 7: no route
		named("injection", "GET", "/items"), // 8
		named("injection", "", ""),          // 9: no route
		unc,                                 // 10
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
	// GET /items, ssrf GET /fetch (a pair, not a group), and three
	// candidates with no route, each its own.
	if g.Distinct != 5 {
		t.Errorf("Distinct %d, want 5", g.Distinct)
	}
	if got, want := g.Summary(), "8 confirmed · 5 distinct by class and route"; got != want {
		t.Errorf("Summary %q, want %q", got, want)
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
	// Every confirmed candidate is listed exactly once: in one group's
	// members or on its own.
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
	g := Groups([]GroupID{named("ssrf", "GET", "/fetch"), named("ssrf", "GET", "/fetch"), named("xss", "GET", "/q")})
	if len(g.Groups) != 0 || g.Summary() != "" {
		t.Errorf("a pair grouped: %d groups, summary %q", len(g.Groups), g.Summary())
	}
	if g.Confirmed != 3 || g.Distinct != 2 {
		t.Errorf("Confirmed %d Distinct %d, want 3 and 2", g.Confirmed, g.Distinct)
	}
}

func TestGroupCountTextAndShortID(t *testing.T) {
	if got := GroupCountText(52); got != "52 candidates" {
		t.Errorf("GroupCountText(52) = %q", got)
	}
	if got := ShortID("run-1", "run-1-007"); got != "007" {
		t.Errorf("ShortID = %q", got)
	}
	if got := ShortID("run-1", "other-007"); got != "other-007" {
		t.Errorf("ShortID of a foreign ID = %q", got)
	}
}
