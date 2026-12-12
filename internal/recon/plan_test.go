package recon

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func planKeys(plan []core.AttackPlanItem) []string {
	out := make([]string, len(plan))
	for i, it := range plan {
		out[i] = fmt.Sprintf("%s %s %s", it.Class, it.Target.Method, it.Target.Path)
	}
	return out
}

func TestDerivePlanPairing(t *testing.T) {
	routes := []route{
		{Route: core.Route{Method: "GET", Path: "/search", Handler: core.Location{File: "h.go", Line: 10}}, start: 10, end: 20},
		{Route: core.Route{Method: "POST", Path: "/items/{id}", Handler: core.Location{File: "h.go", Line: 30}}, start: 30, end: 40},
		{Route: core.Route{Method: "GET", Path: "/health", Handler: core.Location{File: "h.go", Line: 50}}, start: 50, end: 52},
	}
	sinks := []core.Sink{
		{Class: core.ClassXSS, Location: core.Location{File: "h.go", Line: 15}, Detail: "Fprintf"},   // inside /search
		{Class: core.ClassSSTI, Location: core.Location{File: "h.go", Line: 25}, Detail: "Parse"},    // between handlers: unpaired
		{Class: core.ClassXSS, Location: core.Location{File: "other.go", Line: 15}, Detail: "write"}, // same line, other file: unpaired
	}
	signals := []signal{
		// Sink in a helper file, taint source inside /items/{id}: paired via the source.
		{ScannerSignal: core.ScannerSignal{Tool: "opengrep", RuleID: "zt-go-sqli", Location: core.Location{File: "db.go", Line: 5}},
			class: core.ClassInjection, source: &core.Location{File: "h.go", Line: 33}},
		// Same sink as the ast-grep XSS lead: merges into the /search item.
		{ScannerSignal: core.ScannerSignal{Tool: "opengrep", RuleID: "zt-go-xss", Location: core.Location{File: "h.go", Line: 15}}, class: core.ClassXSS},
		// Unclassified (secret) signals never enter the plan.
		{ScannerSignal: core.ScannerSignal{Tool: "gitleaks", RuleID: "github-pat", Location: core.Location{File: "h.go", Line: 51}}},
	}

	plan := derivePlan(routes, sinks, signals)
	want := []string{
		"xss GET /search",            // 2 leads
		"injection POST /items/{id}", // 1 lead
		"authz POST /items/{id}",     // heuristic, after sink-backed items
	}
	if got := planKeys(plan); !slices.Equal(got, want) {
		t.Fatalf("plan = %q\nwant   %q", got, want)
	}
	if r := plan[0].Rationale; !strings.HasPrefix(r, "ast-grep: Fprintf at h.go:15") || !strings.HasSuffix(r, "(+1 more)") {
		t.Errorf("merged rationale = %q", r)
	}
	if r := plan[1].Rationale; r != "opengrep zt-go-sqli at db.go:5" {
		t.Errorf("taint-source rationale = %q", r)
	}
	if plan[1].Target != routes[1].Route {
		t.Errorf("plan target = %+v, want the full route", plan[1].Target)
	}
}

func TestDerivePlanEmpty(t *testing.T) {
	if plan := derivePlan(nil, nil, nil); len(plan) != 0 {
		t.Errorf("plan from nothing = %v", plan)
	}
	sinks := []core.Sink{{Class: core.ClassXSS, Location: core.Location{File: "a.js", Line: 1}}}
	if plan := derivePlan(nil, sinks, nil); len(plan) != 0 {
		t.Errorf("plan without routes = %v", plan)
	}
}

// TestDerivePlanFromFixtures runs the whole static path on real tool output
// for the three fixture stacks: ast-grep routes/sinks plus opengrep hits.
func TestDerivePlanFromFixtures(t *testing.T) {
	sg, err := parseASTGrep(readFixture(t, "astgrep.jsonl"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	og, err := parseOpenGrep(readFixture(t, "opengrep.json"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	routes := normalizeRoutes(sg.routes)
	plan := derivePlan(routes, normalizeSinks(sg.sinks), normalizeSignals(og.signals))

	want := []string{
		// Each fixture handler holds one deliberate sink, found by both tools.
		"injection GET /accounts/{id}",
		"xss GET /accounts/{id}",
		"injection ANY /exec",
		"ssrf GET /fetch",
		"ssrf POST /fetch",
		"xss GET /hello",
		"injection GET /items/{item_id}",
		"injection POST /ping",
		"ssrf GET /proxy",
		"ssti POST /render",
		"injection POST /run",
		"injection GET /users/{id}",
		"ssti GET /greet", // methods=["GET", "POST"]: one item per method
		"ssti POST /greet",
		// Parameterised paths.
		"authz GET /accounts/{id}",
		"authz GET /items/{item_id}",
		"authz GET /users/{id}",
	}
	got := planKeys(plan)
	if !slices.Equal(sortedCopy(got), sortedCopy(want)) {
		t.Fatalf("plan:\n got  %q\n want %q", got, want)
	}
	// Sink-backed items precede authz items.
	firstAuthz := slices.IndexFunc(plan, func(it core.AttackPlanItem) bool { return it.Class == core.ClassAuthz })
	for _, it := range plan[firstAuthz:] {
		if it.Class != core.ClassAuthz {
			t.Errorf("sink-backed item %s after authz items", it.Class)
		}
	}
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}
