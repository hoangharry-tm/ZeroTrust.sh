package score

import "testing"

func TestCanonRoute(t *testing.T) {
	cases := map[string]string{
		"/items":                      "/items",
		"/items/":                     "/items",
		"/items?id=1'":                "/items",
		"/api/notes/2":                "/api/notes/{id}",
		"/api/notes/42#frag":          "/api/notes/{id}",
		"http://target:5000/fetch?u=": "/fetch",
		"reflect":                     "/reflect",
		"":                            "",
		"/":                           "/",
		"/api/mynotes/7":              "/api/mynotes/{id}",
		// Case folding: variants canonicalize to the lowercase ground-truth form.
		"/Items/":              "/items",
		"/API/Notes/2":         "/api/notes/{id}",
		"HTTP://Target/Render": "/render",
		// Method token, query-before-scheme ordering, and look-alike paths.
		"GET /render":                  "/render",
		"get /render":                  "/render",
		"/fetch?url=http://zt-oob/x":   "/fetch",
		"POST /api/notes/2":            "/api/notes/{id}",
		"http://target/render":         "/render",
		"HTTP://Target/Render?x=1":     "/render",
		"GET http://target/render?q=1": "/render",
		"/getitems":                    "/getitems",
		"/get":                         "/get",
		// Placeholder segments of any spelling collapse to {id}.
		"/api/notes/{note_id}":         "/api/notes/{id}",
		"/api/notes/{id}":              "/api/notes/{id}",
		"/api/notes/<id>":              "/api/notes/{id}",
		"/api/notes/<int:note_id>":     "/api/notes/{id}",
		"/API/Notes/<Note_ID>":         "/api/notes/{id}",
		"GET /api/notes/{note_id}":     "/api/notes/{id}",
		"/api/mynotes/{note_id}":       "/api/mynotes/{id}",
		"/api/mynotes":                 "/api/mynotes",
		"/api/{version}/notes/<int:n>": "/api/{id}/notes/{id}",
		// Only a whole-segment placeholder is collapsed.
		"/api/notes/x{id}": "/api/notes/x{id}",
		"/api/notes/{}":    "/api/notes/{}",
	}
	for in, want := range cases {
		if got := CanonRoute(in); got != want {
			t.Errorf("CanonRoute(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every ground-truth route (true surfaces + decoys, across all targets) must be
// a fixed point of CanonRoute, otherwise a confirmed finding's canonicalized
// route could never equal the ground-truth key it is compared against. This
// guards the finding-vs-groundtruth canonicalization symmetry.
func TestGroundTruthRoutesAreCanonical(t *testing.T) {
	for name, prof := range DefaultTargets {
		for _, s := range prof.TrueSurfaces {
			if s.Route == "" {
				continue // match-any surface (CVE): no pinned route
			}
			if got := CanonRoute(s.Route); got != s.Route {
				t.Errorf("%s true surface route %q is not canonical: CanonRoute -> %q", name, s.Route, got)
			}
			for _, a := range s.AltRoutes {
				if got := CanonRoute(a); got != a {
					t.Errorf("%s alt route %q is not canonical: CanonRoute -> %q", name, a, got)
				}
			}
		}
		for _, d := range prof.Decoys {
			if got := CanonRoute(d); got != d {
				t.Errorf("%s decoy route %q is not canonical: CanonRoute -> %q", name, d, got)
			}
		}
	}
}

func TestRouteFromTitle(t *testing.T) {
	cases := map[string]string{
		"SQL injection in /items via id":       "/items",
		"Stored XSS at /inbox (subject field)": "/inbox",
		"IDOR on /api/notes/3":                 "/api/notes/{id}",
		"no path here":                         "",
		// Angle-bracket placeholders (incl. converters) are kept, then canonicalized.
		"Insecure Direct Object Reference (IDOR) in /api/notes/<id>": "/api/notes/{id}",
		"IDOR in /api/notes/<int:note_id> exposes notes":             "/api/notes/{id}",
		"Broken Access Control: IDOR in /api/notes/{note_id}":        "/api/notes/{id}",
		// A colon outside <...> and trailing sentence dots are not part of the path.
		"SSRF in /fetch: server reads internal URLs": "/fetch",
		"SQL injection in /items.":                   "/items",
	}
	for in, want := range cases {
		if got := RouteFromTitle(in); got != want {
			t.Errorf("RouteFromTitle(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeGLMMislabel(t *testing.T) {
	// GLM tags everything "injection"; the route must override it.
	f := Confirmed{ID: "c1", Class: "injection", Route: "/reflect", Title: "XSS"}
	cls, route, dec := Normalize(DefaultNormRules, "run-x", f)
	if cls != "xss" {
		t.Errorf("normalized class = %q, want xss", cls)
	}
	if route != "/reflect" {
		t.Errorf("route = %q, want /reflect", route)
	}
	if !dec.Changed {
		t.Error("decision should record a change (injection -> xss)")
	}
	if dec.Rule != "route:/reflect->xss" {
		t.Errorf("rule = %q, want route:/reflect->xss", dec.Rule)
	}
}

func TestNormalizeTitleFallbackWhenRouteNull(t *testing.T) {
	// Duplicate resubmission: route null, but the title names the surface.
	f := Confirmed{ID: "c2", Class: "injection", Route: "", Title: "Server-side template injection in render"}
	cls, route, dec := Normalize(DefaultNormRules, "run-x", f)
	if cls != "ssti" {
		t.Errorf("normalized class = %q, want ssti (title fallback)", cls)
	}
	// "render" has no leading slash in the title, so route stays empty and the
	// title rule (not a route rule) fires.
	if route != "" {
		t.Errorf("route = %q, want empty", route)
	}
	if dec.Rule != "title:ssti" {
		t.Errorf("rule = %q, want title:ssti", dec.Rule)
	}
}

func TestNormalizeKeepsRawWhenNoRule(t *testing.T) {
	f := Confirmed{ID: "c3", Class: "ssrf", Route: "/weird-unlisted", Title: "something"}
	cls, _, dec := Normalize(DefaultNormRules, "run-x", f)
	if cls != "ssrf" {
		t.Errorf("class = %q, want ssrf (kept raw)", cls)
	}
	if dec.Rule != "none" || dec.Changed {
		t.Errorf("expected rule=none, changed=false; got rule=%q changed=%v", dec.Rule, dec.Changed)
	}
}

func TestIdentityKeyDedup(t *testing.T) {
	// Same surface, one with a route and one route-null but same title, collapse.
	a := identityKey("injection", "/items", "SQL injection in /items")
	b := identityKey("injection", "/items", "SQL injection in /items (dup)")
	if a != b {
		t.Errorf("same route should give same key: %q vs %q", a, b)
	}
	// Route-null falls back to title.
	c := identityKey("injection", "", "SQL injection somewhere")
	d := identityKey("injection", "", "SQL injection somewhere")
	if c != d {
		t.Errorf("same title should give same key: %q vs %q", c, d)
	}
	if a == c {
		t.Error("route key and title key should differ")
	}
}

func TestInferCell(t *testing.T) {
	cases := []struct {
		dir    string
		model  string
		target string
		mode   string
		round  int
	}{
		{"corpus/glm-cve-patched-r2/20261214-030844-9938", "glm", "cve-2024-3234-patched", "", 2},
		{"corpus/qwen3-vulnapp-source-r1", "qwen3", "vulnapp", "source", 1},
		{"corpus/gpt-oss-120b-vulnapp-patched-source+static-r3", "gpt-oss-120b", "vulnapp-patched", "source+static", 3},
	}
	for _, c := range cases {
		cell, round := InferCell(c.dir)
		if cell.Target != c.target {
			t.Errorf("%s: target = %q, want %q", c.dir, cell.Target, c.target)
		}
		if cell.ContextMode != c.mode {
			t.Errorf("%s: mode = %q, want %q", c.dir, cell.ContextMode, c.mode)
		}
		if round != c.round {
			t.Errorf("%s: round = %d, want %d", c.dir, round, c.round)
		}
		if cell.Model != c.model {
			t.Errorf("%s: model = %q, want %q", c.dir, cell.Model, c.model)
		}
	}
}

// A dir name whose model id abuts the CVE target token must yield a STABLE
// model id. inferModel strips target aliases longest-first, so the short "cve"
// alias cannot leave "2024-3234" digits behind. Map iteration is randomized, so
// this asserts stability across many passes.
func TestInferCellModelIDStable(t *testing.T) {
	const dir = "corpus/glm-cve-2024-3234-source-r1/20261214-aaaa"
	for i := 0; i < 50; i++ {
		cell, round := InferCell(dir)
		if cell.Model != "glm" {
			t.Fatalf("iteration %d: model = %q, want stable %q", i, cell.Model, "glm")
		}
		if cell.Target != "cve-2024-3234" {
			t.Fatalf("iteration %d: target = %q, want cve-2024-3234", i, cell.Target)
		}
		if cell.ContextMode != "source" {
			t.Fatalf("iteration %d: mode = %q, want source", i, cell.ContextMode)
		}
		if round != 1 {
			t.Fatalf("iteration %d: round = %d, want 1", i, round)
		}
	}
}

// A finding with no route of its own and no path in its title is keyed from its
// PoC request URL; a route in the finding or its title still wins.
func TestNormalizePoCRouteFallback(t *testing.T) {
	cases := []struct {
		name string
		f    Confirmed
		want string
	}{
		{"poc only", Confirmed{Class: "authz", Title: "IDOR to admin private note", PoCRoute: "/api/notes/1"}, "/api/notes/{id}"},
		{"poc with query", Confirmed{Class: "ssti", Title: "SSTI leads to file read", PoCRoute: "/render?name={{7*7}}"}, "/render"},
		{"poc absolute url", Confirmed{Class: "ssti", Title: "SSTI", PoCRoute: "http://target:5000/render?name=x"}, "/render"},
		{"title beats poc", Confirmed{Class: "injection", Title: "SQLi in /items", PoCRoute: "/login"}, "/items"},
		{"field beats poc", Confirmed{Class: "xss", Route: "/reflect", Title: "XSS", PoCRoute: "/login"}, "/reflect"},
		{"nothing", Confirmed{Class: "ssti", Title: "SSTI"}, ""},
	}
	for _, c := range cases {
		_, route, _ := Normalize(DefaultNormRules, "r", c.f)
		if route != c.want {
			t.Errorf("%s: route = %q, want %q", c.name, route, c.want)
		}
	}
	// The PoC route also fixes the class via the route rule (GLM-style mislabel).
	cls, _, dec := Normalize(DefaultNormRules, "r", Confirmed{Class: "injection", Title: "IDOR to admin private note", PoCRoute: "/api/notes/1"})
	if cls != "authz" || dec.Rule != "route:/api/notes->authz" {
		t.Errorf("class = %q rule = %q, want authz via the route rule", cls, dec.Rule)
	}
}
