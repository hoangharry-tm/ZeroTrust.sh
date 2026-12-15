package runfs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs/scorekey"
)

// refPoCRoute is bench/score's pocRoute at ec32768, copied, for the parity
// checks: it reads any path under the run directory, with no cap.
func refPoCRoute(dir, rel string) string {
	if rel == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		return ""
	}
	var pf pocFile
	if json.Unmarshal(b, &pf) != nil {
		return ""
	}
	for _, r := range pf.PoC.Requests {
		if r.URL != "" {
			return r.URL
		}
	}
	if pf.PoC.Victim != nil {
		return pf.PoC.Victim.URL
	}
	return ""
}

// refScorerKey is the key bench/score gives c as LoadRunJSON loads it:
// the PoC read only for an entry with no route field.
func refScorerKey(dir string, c RunConfirmed) string {
	poc := ""
	if c.Route == "" {
		poc = refPoCRoute(dir, c.PoCPath)
	}
	return scorerKey(c.Class, c.Route, c.Title, poc)
}

func pocrouteDir() string { return filepath.Join("testdata", "groups", "pocroute") }

// TestPoCRouteFixtureKeys: the pocroute fixture, key by key. Each entry's
// UI key is the scorer's, but for the two whose poc_path leaves pocs/ (010,
// 011: the scorer reads outside.json and keys them on /outside-secret; the
// views do not read it) and the one whose PoC URL cannot be shown as
// recorded (014: never grouped).
func TestPoCRouteFixtureKeys(t *testing.T) {
	dir := pocrouteDir()
	j, err := ReadRunJSON(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		// Placeholder routes, in every spelling, with a method word and a
		// path in the title, group together.
		"001": "authz|/api/notes/{id}", "002": "authz|/api/notes/{id}", "003": "authz|/api/notes/{id}",
		"004": "authz|/api/notes/{id}", "005": "authz|/api/notes/{id}",
		// Only a whole segment is a placeholder.
		"006": "authz|/api/notes/x{id}",
		// No route and no path in the title: the PoC's first request, else
		// its victim page.
		"007": "ssti|/render", "008": "ssti|/render", "009": "ssti|/render",
		// A PoC the views will not use: the title.
		"010": "ssrf|title:poc_path climbs out of pocs",
		"011": "ssrf|title:poc_path names a file outside pocs",
		"012": "ssrf|title:poc file is not json",
		"013": "ssrf|title:poc file is missing",
		// A PoC URL with an escape sequence: no key.
		"014": "",
	}
	diverges := map[string]bool{"010": true, "011": true, "014": true}
	var ids []GroupID
	for _, c := range j.File.Confirmed {
		n := c.ID[len(c.ID)-3:]
		id := CandidateGroupID(true, c.Class, c.Route, c.Title, c.PoCRoute)
		ids = append(ids, id)
		if id.Key != want[n] {
			t.Errorf("%s: key %q, want %q", n, id.Key, want[n])
		}
		if sk := refScorerKey(dir, c); (sk == id.Key) == diverges[n] {
			t.Errorf("%s: UI key %q, scorer key %q; diverges expected %v", n, id.Key, sk, diverges[n])
		}
		if wantPoC := n == "007" || n == "008" || n == "009"; id.FromPoC != wantPoC {
			t.Errorf("%s: FromPoC %v", n, id.FromPoC)
		}
	}
	g := Groups(ids)
	if g.Confirmed != 14 || g.Distinct != 8 || len(g.Groups) != 2 || g.Refused != 1 {
		t.Errorf("confirmed %d, distinct %d, groups %d, refused %d; want 14 8 2 1", g.Confirmed, g.Distinct, len(g.Groups), g.Refused)
	}
	// The scorer's distinct count of the same entries, with the same file
	// reads where it reads the same files.
	keys := map[string]bool{}
	for _, c := range j.File.Confirmed {
		keys[refScorerKey(dir, c)] = true
	}
	if len(keys) != 7 || !keys["ssrf|/outside-secret"] {
		t.Errorf("scorer keys %v: want 7 distinct, with /outside-secret", keys)
	}
}

// pocRun writes a run directory in dir with one confirmed entry with no
// route and no path in its title, whose poc_path is rel, and returns its
// run.json path.
func pocRun(t *testing.T, dir, rel string) string {
	t.Helper()
	entry := map[string]any{"id": "r-001", "class": "ssti", "title": "Template injection", "route": "", "poc_path": rel}
	b, err := json.Marshal(map[string]any{"run_id": "r", "confirmed": []any{entry}})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "run.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const pocBody = `{"poc":{"requests":[{"url":"/render?x=1"}]}}`

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// pocRouteOf reads the run in dir and returns its one entry's PoCRoute and
// key.
func pocRouteOf(t *testing.T, path string) (poc, key string) {
	t.Helper()
	j, err := ReadRunJSON(path)
	if err != nil {
		t.Fatalf("a PoC that cannot be read failed the read of run.json: %v", err)
	}
	c := j.File.Confirmed[0]
	return c.PoCRoute, CandidateGroupID(true, c.Class, c.Route, c.Title, c.PoCRoute).Key
}

// TestPoCRouteConfined: a PoC the views must not read leaves the key on the
// title, and never fails the read; the same file at a path they accept is
// used. Every refused case points at a file that holds a route, so a guard
// that fails to refuse is seen in the key.
func TestPoCRouteConfined(t *testing.T) {
	const titleKey = "ssti|title:template injection"
	outside := func(t *testing.T) (root, run string) {
		root = t.TempDir()
		run = filepath.Join(root, "run")
		writeFile(t, filepath.Join(root, "secret.json"), pocBody)
		writeFile(t, filepath.Join(run, "pocs", "ok.json"), pocBody)
		return root, run
	}
	type tc struct {
		name  string
		setup func(t *testing.T, root, run string) string // returns poc_path
		want  string                                      // PoCRoute
	}
	lit := func(rel string) func(*testing.T, string, string) string {
		return func(*testing.T, string, string) string { return rel }
	}
	cases := []tc{
		{"in pocs", lit("pocs/ok.json"), "/render?x=1"},
		{"in a pocs subdirectory", func(t *testing.T, _, run string) string {
			writeFile(t, filepath.Join(run, "pocs", "sub", "x.json"), pocBody)
			return "pocs/sub/x.json"
		}, "/render?x=1"},
		{"dot-dot out of pocs", lit("pocs/../../secret.json"), ""},
		{"dot-dot to the run directory", func(t *testing.T, _, run string) string {
			writeFile(t, filepath.Join(run, "other.json"), pocBody)
			return "pocs/../other.json"
		}, ""},
		{"dot-dot from the start", lit("../secret.json"), ""},
		{"inside the run directory, not in pocs", func(t *testing.T, _, run string) string {
			writeFile(t, filepath.Join(run, "other.json"), pocBody)
			return "other.json"
		}, ""},
		{"absolute path", func(_ *testing.T, root, _ string) string { return filepath.Join(root, "secret.json") }, ""},
		{"leading slash", lit("/pocs/ok.json"), ""},
		{"backslashes", lit(`pocs\ok.json`), ""},
		{"NUL", lit("pocs/ok.json\x00.png"), ""},
		{"empty segment", lit("pocs//ok.json"), ""},
		{"dot segment", lit("pocs/./ok.json"), ""},
		{"a directory", lit("pocs"), ""},
		{"symlink file out of the run directory", func(t *testing.T, root, run string) string {
			if err := os.Symlink(filepath.Join(root, "secret.json"), filepath.Join(run, "pocs", "link.json")); err != nil {
				t.Skip(err)
			}
			return "pocs/link.json"
		}, ""},
		{"symlink pocs directory out of the run directory", func(t *testing.T, root, run string) string {
			writeFile(t, filepath.Join(root, "elsewhere", "x.json"), pocBody)
			if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(run, "linked")); err != nil {
				t.Skip(err)
			}
			return "pocs/../linked/x.json"
		}, ""},
		{"symlink subdirectory of pocs", func(t *testing.T, root, run string) string {
			writeFile(t, filepath.Join(root, "elsewhere", "x.json"), pocBody)
			if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(run, "pocs", "sub")); err != nil {
				t.Skip(err)
			}
			return "pocs/sub/x.json"
		}, ""},
		{"symlink subdirectory of pocs that stays in the run directory", func(t *testing.T, _, run string) string {
			writeFile(t, filepath.Join(run, "inside", "x.json"), pocBody)
			if err := os.Symlink(filepath.Join("..", "inside"), filepath.Join(run, "pocs", "in")); err != nil {
				t.Skip(err)
			}
			return "pocs/in/x.json"
		}, ""},
		{"symlink file that stays in the run directory", func(t *testing.T, _, run string) string {
			if err := os.Symlink("ok.json", filepath.Join(run, "pocs", "same.json")); err != nil {
				t.Skip(err)
			}
			return "pocs/same.json"
		}, ""},
		{"corrupt JSON", func(t *testing.T, _, run string) string {
			writeFile(t, filepath.Join(run, "pocs", "bad.json"), `{"poc":{"requests":[`)
			return "pocs/bad.json"
		}, ""},
		{"wrong shape", func(t *testing.T, _, run string) string {
			writeFile(t, filepath.Join(run, "pocs", "bad.json"), `{"poc":{"requests":"/render"}}`)
			return "pocs/bad.json"
		}, ""},
		{"missing", lit("pocs/missing.json"), ""},
		{"no poc_path", lit(""), ""},
		{"no request URL", func(t *testing.T, _, run string) string {
			writeFile(t, filepath.Join(run, "pocs", "empty.json"), `{"poc":{"requests":[{"url":""}]}}`)
			return "pocs/empty.json"
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, run := outside(t)
			rel := c.setup(t, root, run)
			poc, key := pocRouteOf(t, pocRun(t, run, rel))
			if poc != c.want {
				t.Errorf("PoCRoute %q, want %q", poc, c.want)
			}
			want := titleKey
			if c.want != "" {
				want = "ssti|/render"
			}
			if key != want {
				t.Errorf("key %q, want %q", key, want)
			}
		})
	}
}

// TestPoCRouteCaps: a file over the per-file cap is not used, and the
// total budget stops the reads: a later file that no longer fits is
// skipped, not cut.
func TestPoCRouteCaps(t *testing.T) {
	const titleKey = "ssti|title:template injection"
	t.Run("over the file cap", func(t *testing.T) {
		run := t.TempDir()
		big := `{"poc":{"requests":[{"url":"/render"}]},"pad":"` + strings.Repeat("a", MaxPoCFileBytes) + `"}`
		writeFile(t, filepath.Join(run, "pocs", "big.json"), big)
		poc, key := pocRouteOf(t, pocRun(t, run, "pocs/big.json"))
		if poc != "" || key != titleKey {
			t.Errorf("PoCRoute %q, key %q: an oversized file was used", poc, key)
		}
	})
	t.Run("just within the file cap", func(t *testing.T) {
		run := t.TempDir()
		head := `{"poc":{"requests":[{"url":"/render"}]},"pad":"`
		body := head + strings.Repeat("a", MaxPoCFileBytes-len(head)-2) + `"}`
		if len(body) != MaxPoCFileBytes {
			t.Fatalf("test file is %d bytes", len(body))
		}
		writeFile(t, filepath.Join(run, "pocs", "big.json"), body)
		if poc, _ := pocRouteOf(t, pocRun(t, run, "pocs/big.json")); poc != "/render" {
			t.Errorf("PoCRoute %q for a file at the cap", poc)
		}
	})
	t.Run("total budget", func(t *testing.T) {
		old := pocRouteBudget
		pocRouteBudget = int64(len(pocBody)) + 5
		t.Cleanup(func() { pocRouteBudget = old })
		run := t.TempDir()
		for i := range 3 {
			writeFile(t, filepath.Join(run, "pocs", fmt.Sprintf("%d.json", i)), pocBody)
		}
		var entries []any
		for i := range 3 {
			entries = append(entries, map[string]any{"id": fmt.Sprintf("r-%d", i), "class": "ssti", "title": "t", "poc_path": fmt.Sprintf("pocs/%d.json", i)})
		}
		b, _ := json.Marshal(map[string]any{"run_id": "r", "confirmed": entries})
		writeFile(t, filepath.Join(run, "run.json"), string(b))
		j, err := ReadRunJSON(filepath.Join(run, "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		got := []string{j.File.Confirmed[0].PoCRoute, j.File.Confirmed[1].PoCRoute, j.File.Confirmed[2].PoCRoute}
		if got[0] != "/render?x=1" || got[1] != "" || got[2] != "" {
			t.Errorf("PoCRoutes %q: the budget covers the first file only", got)
		}
	})
}

// TestPoCRouteOnlyWhenNeeded: a finding with a route field, or a path in
// its title, is not read for one, whatever its poc_path names.
func TestPoCRouteOnlyWhenNeeded(t *testing.T) {
	run := t.TempDir()
	writeFile(t, filepath.Join(run, "pocs", "a.json"), pocBody)
	entries := []any{
		map[string]any{"id": "r-1", "class": "ssti", "title": "t", "route": "/x", "poc_path": "pocs/a.json"},
		map[string]any{"id": "r-2", "class": "ssti", "title": "SSTI in /y", "poc_path": "pocs/a.json"},
		map[string]any{"id": "r-3", "class": "ssti", "title": "t", "poc_path": "pocs/a.json"},
	}
	b, _ := json.Marshal(map[string]any{"run_id": "r", "confirmed": entries})
	writeFile(t, filepath.Join(run, "run.json"), string(b))
	j, err := ReadRunJSON(filepath.Join(run, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"", "", "/render?x=1"} {
		if got := j.File.Confirmed[i].PoCRoute; got != want {
			t.Errorf("entry %d: PoCRoute %q, want %q", i+1, got, want)
		}
	}
	// DecodeRunJSON has no directory to read from.
	j2, err := DecodeRunJSON(b)
	if err != nil || j2.File.Confirmed[2].PoCRoute != "" {
		t.Errorf("DecodeRunJSON read a PoC: %v %q", err, j2.File.Confirmed[2].PoCRoute)
	}
}

// TestPoCRouteHostileURL: a PoC URL the key would take its route from is
// held to the rule for a recorded route; one the key does not take is not.
func TestPoCRouteHostileURL(t *testing.T) {
	hostile := []string{"\x1b[31m/render", " /render", "/render ", "/render\u202e", "/" + strings.Repeat("a", MaxRouteRawBytes)}
	for _, u := range hostile {
		if id := CandidateGroupID(true, "ssti", "", "Template injection", u); id.Key != "" {
			t.Errorf("PoC URL %q was grouped on (key %q)", u, id.Key)
		}
		// A path in the title, or a route field, decides the route: the
		// PoC URL is not part of the key.
		if id := CandidateGroupID(true, "ssti", "", "SSTI in /render", u); id.Key != "ssti|/render" {
			t.Errorf("title route with PoC URL %q: key %q", u, id.Key)
		}
		if id := CandidateGroupID(true, "ssti", "/render", "t", u); id.Key != "ssti|/render" {
			t.Errorf("route field with PoC URL %q: key %q", u, id.Key)
		}
	}
	// A clean URL that canonicalises to nothing falls through to the title.
	if id := CandidateGroupID(true, "ssti", "", "Template injection", "?x=1"); id.Key != "ssti|title:template injection" || id.FromPoC {
		t.Errorf("empty PoC route: key %q from PoC %v", id.Key, id.FromPoC)
	}
	// readPoCRoute cuts a long URL one byte past the cap, so it stays one
	// grouping refuses.
	run := t.TempDir()
	long := "/" + strings.Repeat("a", 3*MaxRouteRawBytes)
	writeFile(t, filepath.Join(run, "pocs", "a.json"), `{"poc":{"requests":[{"url":"`+long+`"}]}}`)
	root, err := os.OpenRoot(run)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if u, _ := readPoCRoute(root, "pocs/a.json", MaxPoCFileBytes); len(u) != MaxRouteRawBytes+1 {
		t.Errorf("a %d byte URL kept at %d bytes", len(long), len(u))
	}
}

// TestScorekeyUsedForPoC pins the precedence the views rely on: finding
// route, then title, then PoC.
func TestScorekeyUsedForPoC(t *testing.T) {
	c := scorekey.Confirmed{Class: "ssti", Title: "t", PoCRoute: "/render"}
	if _, rt, _ := scorekey.Normalize(scorekey.DefaultNormRules, "", c); rt != "/render" {
		t.Errorf("route %q", rt)
	}
}
