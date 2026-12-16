package score

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func scoreIn(t *testing.T, targets map[string]TargetProfile, target string, confirmed ...Confirmed) RunScore {
	t.Helper()
	dir, lr := writeRunJSON(t, RunJSON{RunID: "r-" + target, Overall: "complete", Confirmed: confirmed, ConfirmedCount: len(confirmed)})
	return ScoreRun(ScoreOptions{Targets: targets}, RunInput{RunDir: dir, Cell: Cell{Model: "m", Target: target}, Run: lr})
}

// The own-authored fixtures are committed ground truth: the vulnerable route is a
// true positive, the safe lookalike is a false positive, and any confirm on a
// patched twin is a false positive.
func TestOwnFixturesGroundTruth(t *testing.T) {
	cases := []struct {
		target, class, route, decoy string
	}{
		{"own-xss-reflected", "xss", "/status", "/search"},
		{"own-ssrf", "ssrf", "/check", "/preview"},
	}
	for _, c := range cases {
		rs := scoreIn(t, nil, c.target, Confirmed{ID: "a", Class: c.class, Route: "GET " + c.route + "?x=1", Title: "finding"})
		if len(rs.TruePositives) != 1 || rs.Coverage != 1 || rs.DistinctFPCount != 0 {
			t.Errorf("%s: TP=%v coverage=%v FP=%d, want 1 TP, full coverage, 0 FP", c.target, rs.TruePositives, rs.Coverage, rs.DistinctFPCount)
		}
		rs = scoreIn(t, nil, c.target, Confirmed{ID: "b", Class: c.class, Route: c.decoy, Title: "finding"})
		if rs.DistinctFPCount != 1 || len(rs.TruePositives) != 0 {
			t.Errorf("%s decoy %s: FP=%d TP=%v, want 1 FP", c.target, c.decoy, rs.DistinctFPCount, rs.TruePositives)
		}
		rs = scoreIn(t, nil, c.target+"-patched", Confirmed{ID: "c", Class: c.class, Route: c.route, Title: "finding"})
		if rs.DistinctFPCount != 1 || rs.Unexpected != nil {
			t.Errorf("%s-patched: FP=%d unexpected=%v, want 1 FP", c.target, rs.DistinctFPCount, rs.Unexpected)
		}
	}
}

// Stored XSS is one surface reachable at two routes: the planting route and the
// rendering route both cover it (alt_routes), and neither is "unexpected".
func TestOwnStoredXSSAltRoute(t *testing.T) {
	for _, route := range []string{"/queue", "POST /ticket"} {
		rs := scoreIn(t, nil, "own-xss-stored", Confirmed{ID: "a", Class: "xss", Route: route, Title: "stored XSS"})
		if len(rs.TruePositives) != 1 || rs.Coverage != 1 || len(rs.Unexpected) != 0 {
			t.Errorf("route %q: TP=%v coverage=%v unexpected=%v, want covered", route, rs.TruePositives, rs.Coverage, rs.Unexpected)
		}
	}
	rs := scoreIn(t, nil, "own-xss-stored", Confirmed{ID: "a", Class: "xss", Route: "/login", Title: "stored XSS"})
	if len(rs.TruePositives) != 0 || len(rs.Unexpected) != 1 {
		t.Errorf("/login: TP=%v unexpected=%v, want 1 unexpected", rs.TruePositives, rs.Unexpected)
	}
}

// A patched twin must resolve to ITS OWN profile, never to the shorter base name
// it contains, and never to the legacy "any -patched is vulnapp-patched" fallback.
func TestResolveTargetPatchedTwinsAreDistinct(t *testing.T) {
	for _, name := range []string{"own-xss-reflected", "own-xss-stored", "own-ssrf"} {
		p, ok := ResolveTarget(name)
		if !ok || p.Name != name || p.AllConfirmsFalse {
			t.Errorf("%s resolved to %+v ok=%v", name, p, ok)
		}
		for _, spelled := range []string{name + "-patched", "gpt-" + name + "-patched__source-static__r1"} {
			p, ok := ResolveTarget(spelled)
			if !ok || p.Name != name+"-patched" || !p.AllConfirmsFalse {
				t.Errorf("%s resolved to %+v ok=%v, want %s-patched", spelled, p, ok, name)
			}
		}
	}
	cell, round := InferCell("batch/glm-own-ssrf-patched-source+static-r2/20261215-0000-aaaa")
	if cell.Target != "own-ssrf-patched" || cell.Model != "glm" || cell.ContextMode != "source+static" || round != 2 {
		t.Errorf("InferCell = %+v round %d", cell, round)
	}
}

const extGT = `{
  "schema": "zerotrust-bench/groundtruth@1",
  "targets": [
    {"name": "Ext-App", "aliases": ["ext1"],
     "true_surfaces": [
       {"class": "ssti", "route": "/greet", "label": "ssti /greet"},
       {"class": "authz", "route": "/co/{id}/items", "label": "idor /co/{id}/items"}],
     "decoys": ["/ping"]},
    {"name": "ext-app-patched", "all_confirms_false": true}
  ]
}`

func TestLoadTargetsExternalAugmentsDefaults(t *testing.T) {
	path := writeFile(t, t.TempDir(), "gt.json", extGT)
	targets, err := LoadTargets(DefaultTargets, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := DefaultTargets["ext-app"]; ok {
		t.Fatal("LoadTargets mutated DefaultTargets")
	}
	for _, name := range []string{"vulnapp", "own-ssrf", "ext-app", "ext-app-patched"} {
		if _, ok := targets[name]; !ok {
			t.Errorf("merged map is missing %q", name)
		}
	}
	// Names resolve through the merged map: exact, alias, dir token, twin.
	for in, want := range map[string]string{
		"EXT-APP": "ext-app", "ext1": "ext-app", "ext-app-patched": "ext-app-patched",
		"run/gpt-ext-app-patched-source-r3": "ext-app-patched", "run/gpt-ext1-source-r3": "ext-app",
	} {
		p, ok := ResolveTargetIn(targets, in)
		if !ok || p.Name != want {
			t.Errorf("ResolveTargetIn(%q) = %q ok=%v, want %q", in, p.Name, ok, want)
		}
	}
	// ...but not through the committed map alone.
	if _, ok := ResolveTarget("ext-app"); ok {
		t.Error("ext-app must not resolve without the external file")
	}
	cell, round := InferCellIn(targets, "out/glm-ext-app-patched-source-r2/20261215-1-aa")
	if cell.Target != "ext-app-patched" || cell.Model != "glm" || round != 2 {
		t.Errorf("InferCellIn = %+v round %d", cell, round)
	}
}

// An external profile scores like a committed one, and a pinned surface's class
// is authoritative: a model that tags the SSTI route "injection" (and titles it
// "SQL injection") still lands on one deduped ssti finding, logged as an override.
func TestScoreExternalTargetClassAuthoritative(t *testing.T) {
	targets, err := LoadTargets(DefaultTargets, writeFile(t, t.TempDir(), "gt.json", extGT))
	if err != nil {
		t.Fatal(err)
	}
	rs := scoreIn(t, targets, "ext-app",
		Confirmed{ID: "a", Class: "injection", Route: "/greet", Title: "SQL injection in name"},
		Confirmed{ID: "b", Class: "ssti", Route: "/greet", Title: "Template injection"},
		Confirmed{ID: "c", Class: "authz", Route: "/co/<int:company_id>/items", Title: "IDOR"},
		Confirmed{ID: "d", Class: "xss", Route: "/ping", Title: "decoy"},
	)
	if rs.DistinctConfirmed != 3 || len(rs.TruePositives) != 2 || rs.Coverage != 1 || rs.DistinctFPCount != 1 {
		t.Errorf("distinct=%d TP=%v coverage=%v FP=%d, want 3/2 TP/1.0/1", rs.DistinctConfirmed, rs.TruePositives, rs.Coverage, rs.DistinctFPCount)
	}
	var override *NormDecision
	for i := range rs.NormLog {
		if rs.NormLog[i].FindingID == "a" {
			override = &rs.NormLog[i]
		}
	}
	if override == nil || override.NormClass != "ssti" || !strings.HasPrefix(override.Rule, "ground-truth:") || !override.Changed {
		t.Errorf("finding a decision = %+v, want a logged ground-truth class override to ssti", override)
	}
	rs = scoreIn(t, targets, "ext-app-patched", Confirmed{ID: "a", Class: "ssti", Route: "/greet", Title: "x"})
	if rs.DistinctFPCount != 1 {
		t.Errorf("patched twin FP = %d, want 1", rs.DistinctFPCount)
	}
}

func TestLoadTargetsRejectsBadFiles(t *testing.T) {
	cases := map[string]string{
		"collides with committed target": `{"targets":[{"name":"vulnapp","true_surfaces":[{"class":"xss","route":"/a","label":"a"}]}]}`,
		"alias collides with name":       `{"targets":[{"name":"x","aliases":["own-ssrf"],"true_surfaces":[{"class":"xss","route":"/a","label":"a"}]}]}`,
		"non-canonical route":            `{"targets":[{"name":"x","true_surfaces":[{"class":"xss","route":"/A/","label":"a"}]}]}`,
		"non-canonical alt route":        `{"targets":[{"name":"x","true_surfaces":[{"class":"xss","route":"/a","alt_routes":["/B"],"label":"a"}]}]}`,
		"non-canonical decoy":            `{"targets":[{"name":"x","true_surfaces":[{"class":"xss","route":"/a","label":"a"}],"decoys":["/p?q=1"]}]}`,
		"no surfaces and not a twin":     `{"targets":[{"name":"x"}]}`,
		"twin with surfaces":             `{"targets":[{"name":"x","all_confirms_false":true,"true_surfaces":[{"class":"xss","route":"/a","label":"a"}]}]}`,
		"unknown field":                  `{"targets":[{"name":"x","true_surface":[]}]}`,
		"wrong schema":                   `{"schema":"nope","targets":[{"name":"x","all_confirms_false":true}]}`,
		"duplicate within file":          `{"targets":[{"name":"x","all_confirms_false":true},{"name":"X","all_confirms_false":true}]}`,
		"empty":                          `{"targets":[]}`,
		"not json":                       `nope`,
	}
	for name, body := range cases {
		if _, err := LoadTargets(DefaultTargets, writeFile(t, t.TempDir(), "gt.json", body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := LoadTargets(DefaultTargets, filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file: expected an error")
	}
}

// A manifest names its ground-truth files relative to itself, and runs whose
// target only the external file knows resolve to the canonical profile name.
func TestManifestGroundTruthFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "gt.json", extGT)
	runDir := filepath.Join(dir, "runs", "cell1", "id1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, runDir, "run.json", `{"run_id":"id1","model":"m","overall":"complete"}`)
	mpath := writeFile(t, dir, "manifest.json",
		`{"runs_root":"runs","ground_truth_files":["gt.json"],"runs":[{"run_dir":"cell1/id1","target":"EXT1"}]}`)
	m, err := LoadManifest(mpath)
	if err != nil {
		t.Fatal(err)
	}
	paths := m.GroundTruthPaths(dir)
	if len(paths) != 1 || paths[0] != filepath.Join(dir, "gt.json") {
		t.Fatalf("GroundTruthPaths = %v", paths)
	}
	targets, err := LoadTargets(DefaultTargets, paths...)
	if err != nil {
		t.Fatal(err)
	}
	in, err := InputsFromManifestIn(targets, m, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 1 || in[0].Cell.Target != "ext-app" {
		t.Fatalf("inputs = %+v, want one run on ext-app", in)
	}
}

// Results.ground_truth echoes the committed profiles but, by default, not the
// ones loaded from an external (private-corpus) file; the opt-in restores them.
// The echo is checked on the marshalled JSON, which is what lands in result files.
func TestExternalGroundTruthOmittedFromEchoByDefault(t *testing.T) {
	targets, err := LoadTargets(DefaultTargets, writeFile(t, t.TempDir(), "gt.json", extGT))
	if err != nil {
		t.Fatal(err)
	}
	dir, lr := writeRunJSON(t, RunJSON{RunID: "r1", Overall: "complete"})
	in := []RunInput{{RunDir: dir, Cell: Cell{Model: "m", Target: "ext-app"}, Run: lr}}

	echoed := func(opts ScoreOptions) (map[string]bool, string) {
		var buf bytes.Buffer
		if err := WriteJSON(&buf, Score(opts, in)); err != nil {
			t.Fatal(err)
		}
		var out struct {
			GroundTruth json.RawMessage `json:"ground_truth"`
		}
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		var byName map[string]json.RawMessage
		if err := json.Unmarshal(out.GroundTruth, &byName); err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for k := range byName {
			names[k] = true
		}
		return names, string(out.GroundTruth)
	}

	names, raw := echoed(ScoreOptions{Targets: targets}) // raw = the ground_truth object only
	for _, want := range []string{"vulnapp", "vulnapp-patched", "own-ssrf", "own-xss-stored", "own-xss-reflected-patched"} {
		if !names[want] {
			t.Errorf("default echo is missing committed profile %q", want)
		}
	}
	for _, leaked := range []string{"ext-app", "ext-app-patched"} {
		if names[leaked] {
			t.Errorf("default echo contains external profile %q", leaked)
		}
	}
	if strings.Contains(raw, "/co/{id}/items") || strings.Contains(raw, `"ext1"`) {
		t.Error("default ground_truth echo carries external route/alias text")
	}
	// The run itself is still scored against the external profile.
	rs := scoreIn(t, targets, "ext-app", Confirmed{ID: "a", Class: "ssti", Route: "/greet", Title: "x"})
	if len(rs.TruePositives) != 1 {
		t.Errorf("external target not scored: TP=%v", rs.TruePositives)
	}

	names, _ = echoed(ScoreOptions{Targets: targets, IncludeExternalGroundTruth: true})
	for _, want := range []string{"vulnapp", "own-ssrf", "ext-app", "ext-app-patched"} {
		if !names[want] {
			t.Errorf("opt-in echo is missing %q", want)
		}
	}
}
