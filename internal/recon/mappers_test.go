package recon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// The fixtures under testdata/output are real tool output captured from
// testdata/webapp — opengrep 2.1.0 with recon's flags (--taint-intrafile
// --enable-interfile --dataflow-traces), ast-grep 0.44.0, osv-scanner 2.4.0,
// gitleaks 8.30.1 with --redact — with the absolute fixture path rewritten to
// fixtureRoot. opengrep-interfile.json is opengrep 2.1.0 on
// testdata/interfile. osv.json's vulnerability records are trimmed to the
// fields the mapper reads.
const fixtureRoot = "/src"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "output", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseOpenGrep(t *testing.T) {
	f, err := parseOpenGrep(readFixture(t, "opengrep.json"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.gaps) != 0 {
		t.Errorf("unexpected gaps: %v", f.gaps)
	}
	wantRules := []string{
		"zt-go-cmdi", "zt-go-sqli", "zt-go-ssrf", "zt-go-xss",
		"zt-js-cmdi", "zt-js-sqli", "zt-js-ssrf", "zt-js-ssti", "zt-js-xss",
		"zt-py-cmdi", "zt-py-sqli", "zt-py-ssrf", "zt-py-ssti",
	}
	var gotRules []string
	for _, s := range f.signals {
		gotRules = append(gotRules, s.RuleID)
		if s.Tool != "opengrep" || s.class == "" || s.Location.File == "" || s.Location.Line == 0 {
			t.Errorf("incomplete signal: %+v", s)
		}
	}
	slices.Sort(gotRules)
	if !slices.Equal(gotRules, wantRules) {
		t.Fatalf("rules = %v\nwant    %v", gotRules, wantRules)
	}

	i := slices.IndexFunc(f.signals, func(s signal) bool { return s.RuleID == "zt-py-sqli" })
	s := f.signals[i]
	if s.class != core.ClassInjection || s.Location != (core.Location{File: "flask/app.py", Line: 16}) {
		t.Errorf("zt-py-sqli signal = %+v", s)
	}
	if !strings.Contains(s.Message, "CWE-89") {
		t.Errorf("message %q lacks the CWE", s.Message)
	}
	// The taint source (request.args on line 14) is two lines above the sink.
	if s.source == nil || *s.source != (core.Location{File: "flask/app.py", Line: 14}) {
		t.Errorf("taint source = %+v, want flask/app.py:14", s.source)
	}
}

// TestParseOpenGrepErrorsBecomeGap uses the shape opengrep really emits (seen
// with 1.22) for a per-file rule timeout: level "warn", exit 0, no results. Any error
// entry, at any level, must make recon partial.
func TestParseOpenGrepErrorsBecomeGap(t *testing.T) {
	out := `{"results": [], "errors": [
		{"code": 2, "level": "warn", "type": "Timeout", "rule_id": "..zt-js-sqli",
		 "message": "Timeout when running ..zt-js-sqli on /src/big.js:\n ", "path": "/src/big.js"},
		{"code": 2, "level": "warn", "type": "Timeout", "rule_id": "..zt-js-xss",
		 "message": "Timeout when running ..zt-js-xss on /src/big.js:\n ", "path": "/src/big.js"},
		{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/a.py"}]], "message": "Syntax error at line 3"},
		{"code": 2, "level": "error", "type": "OutOfMemory", "message": "Out of memory"},
		{"level": "warn", "message": "no type"}]}`
	f, err := parseOpenGrep([]byte(out), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	want := "opengrep partial: 5 file/rule error(s) (OutOfMemory: 1, PartialParsing: 1, Timeout: 2, unknown: 1), " +
		"first: Timeout when running ..zt-js-sqli on /src/big.js:"
	if len(f.gaps) != 1 || f.gaps[0] != want {
		t.Errorf("gaps = %q\nwant   %q", f.gaps, want)
	}

	clean, err := parseOpenGrep([]byte(`{"results": [], "errors": []}`), fixtureRoot)
	if err != nil || len(clean.gaps) != 0 {
		t.Errorf("clean report: gaps = %q, err = %v", clean.gaps, err)
	}
	if _, err := parseOpenGrep([]byte("not json"), fixtureRoot); err == nil {
		t.Error("parseOpenGrep accepted invalid JSON")
	}
}

func TestRuleName(t *testing.T) {
	for in, want := range map[string]string{
		"..zt-js-sqli":           "zt-js-sqli",
		"tmp.rules.zt-go-xss":    "zt-go-xss",
		"zt-py-ssti":             "zt-py-ssti",
		"":                       "",
		"rules.opengrep.zt-x-ok": "zt-x-ok",
	} {
		if got := ruleName(in); got != want {
			t.Errorf("ruleName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestParseOpenGrepInterfile: under --enable-interfile the hit sits at the
// sink in users.js, and the trace's source node — inside the route handler in
// server.js — is what lets the plan pair it with GET /users.
func TestParseOpenGrepInterfile(t *testing.T) {
	f, err := parseOpenGrep(readFixture(t, "opengrep-interfile.json"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.signals) != 1 {
		t.Fatalf("signals = %+v, want one interfile hit", f.signals)
	}
	s := f.signals[0]
	if s.RuleID != "zt-js-sqli" || s.Location != (core.Location{File: "users.js", Line: 4}) {
		t.Errorf("signal = %+v, want zt-js-sqli at users.js:4", s.ScannerSignal)
	}
	if s.source == nil || *s.source != (core.Location{File: "server.js", Line: 9}) {
		t.Errorf("taint source = %+v, want server.js:9", s.source)
	}
}

func TestTaintSource(t *testing.T) {
	cases := []struct {
		describe, raw string
		file          string
		line          int
		ok            bool
	}{
		{"source first",
			`[{"kind":"source","location":{"path":"/src/a.js","start":{"line":3}},"children":[]},
			  {"kind":"sink","location":{"path":"/src/a.js","start":{"line":5}},"children":[]}]`,
			"/src/a.js", 3, true},
		{"source after through nodes",
			`[{"kind":"through","location":{"path":"/src/b.py","start":{"line":1}}},
			  {"kind":"source","location":{"path":"/src/b.py","start":{"line":2}}}]`,
			"/src/b.py", 2, true},
		{"source nested in an interfile call",
			`[{"kind":"sink_in_call","location":{"path":"/src/h.go","start":{"line":9}},
			   "children":[{"kind":"source","location":{"path":"/src/lib.go","start":{"line":4}}}]}]`,
			"/src/lib.go", 4, true},
		{"no source node", `[{"kind":"sink","location":{"path":"/src/a.js","start":{"line":5}}}]`, "", 0, false},
		{"source without a location", `[{"kind":"source"}]`, "", 0, false},
		{"1.x object shape", `{"taint_source":["CliLoc",[{"path":"/src/a.js","start":{"line":3}},"x"]]}`, "", 0, false},
		{"garbage", `garbage`, "", 0, false},
		{"null", `null`, "", 0, false},
		{"empty", ``, "", 0, false},
	}
	for _, c := range cases {
		file, line, ok := taintSource(json.RawMessage(c.raw))
		if ok != c.ok || file != c.file || line != c.line {
			t.Errorf("%s: taintSource = %q, %d, %v; want %q, %d, %v", c.describe, file, line, ok, c.file, c.line, c.ok)
		}
	}
}

// TestParseOpenGrepToleratesTraceShape is the regression test for opengrep
// 2.x changing dataflow_trace from an object to an array: an unexpected trace
// shape must cost the source anchor, never the whole report.
func TestParseOpenGrepToleratesTraceShape(t *testing.T) {
	for _, trace := range []string{
		`{"taint_source": ["CliLoc", []]}`, `"a string"`, `42`, `[1, 2]`,
	} {
		out := `{"results": [{"check_id": "rules.zt-js-xss", "path": "/src/a.js", "start": {"line": 7},
			"extra": {"message": "m", "metadata": {"zt_class": "xss"}, "dataflow_trace": ` + trace + `}}], "errors": []}`
		f, err := parseOpenGrep([]byte(out), fixtureRoot)
		if err != nil {
			t.Errorf("trace %s: %v", trace, err)
			continue
		}
		if len(f.signals) != 1 || f.signals[0].source != nil || f.signals[0].Location != (core.Location{File: "a.js", Line: 7}) {
			t.Errorf("trace %s: signals = %+v", trace, f.signals)
		}
	}
}

func TestParseASTGrep(t *testing.T) {
	f, err := parseASTGrep(readFixture(t, "astgrep.jsonl"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.gaps) != 0 {
		t.Errorf("unexpected gaps: %v", f.gaps)
	}

	type r struct {
		method, path, handler, auth string
		start, end                  int
	}
	var got []r
	for _, rt := range normalizeRoutes(f.routes) {
		got = append(got, r{rt.Method, rt.Path, fmtLoc(rt.Handler), rt.AuthHint, rt.start, rt.end})
	}
	want := []r{
		// Inline handlers: handler = registration, span = the whole call.
		{"GET", "/users/{id}", "express/server.js:11", "", 11, 15},
		{"POST", "/ping", "express/server.js:17", "auth middleware: requireAuth", 17, 21},
		{"GET", "/fetch", "express/server.js:23", "", 23, 25},
		{"GET", "/hello", "express/server.js:27", "", 27, 29},
		// Named handler resolved to its definition.
		{"POST", "/render", "express/server.js:33", "", 33, 35},
		// Flask: the decorated function is the handler; methods= expands.
		{"GET", "/items/{item_id}", "flask/app.py:12", "", 12, 17},
		{"POST", "/run", "flask/app.py:20", "auth decorator: @login_required", 20, 24},
		{"GET", "/proxy", "flask/app.py:27", "", 27, 29},
		{"GET", "/greet", "flask/app.py:32", "", 32, 35},
		{"POST", "/greet", "flask/app.py:32", "", 32, 35},
		// Go: inline func literal, and named handlers resolved to their funcs.
		{"ANY", "/exec", "gohttp/main.go:17", "", 17, 21},
		{"GET", "/accounts/{id}", "gohttp/main.go:26", "", 26, 34},
		{"POST", "/fetch", "gohttp/main.go:36", "", 36, 43},
	}
	if !slices.Equal(got, want) {
		t.Errorf("routes:\n got  %+v\n want %+v", got, want)
	}

	sinksByClass := map[core.VulnClass]int{}
	for _, s := range f.sinks {
		sinksByClass[s.Class]++
		if s.Location.File == "" || s.Location.Line == 0 || s.Detail == "" {
			t.Errorf("incomplete sink: %+v", s)
		}
	}
	wantSinks := map[core.VulnClass]int{
		core.ClassInjection: 6, // js sql+cmd, py sql+cmd, go sql+shell
		core.ClassSSRF:      3,
		core.ClassXSS:       2, // js res.send, go Fprintf
		core.ClassSSTI:      2, // ejs.render, render_template_string
	}
	for c, n := range wantSinks {
		if sinksByClass[c] != n {
			t.Errorf("%s sinks = %d, want %d (all: %v)", c, sinksByClass[c], n, sinksByClass)
		}
	}
	if !slices.Contains(f.sinks, core.Sink{
		Class:    core.ClassInjection,
		Location: core.Location{File: "gohttp/main.go", Line: 28},
		Detail:   "SQL query built from a non-literal string",
	}) {
		t.Errorf("missing Go SQL sink at main.go:28 in %+v", f.sinks)
	}
}

func TestParseASTGrepEdgeCases(t *testing.T) {
	f, err := parseASTGrep(nil, fixtureRoot)
	if err != nil || len(f.gaps) != 1 || !strings.Contains(f.gaps[0], "no HTTP routes") {
		t.Errorf("empty output: gaps = %v, err = %v", f.gaps, err)
	}
	bad := `{"file":"/src/a.js","ruleId":"zt-sink-x","metadata":{"zt_kind":"sink","zt_class":"rce"},"range":{"start":{"line":0},"end":{"line":0}}}`
	if _, err := parseASTGrep([]byte(bad), fixtureRoot); err == nil {
		t.Error("sink with an unknown class was accepted")
	}
	if _, err := parseASTGrep([]byte("{truncated"), fixtureRoot); err == nil {
		t.Error("invalid JSON was accepted")
	}
}

func TestResolveHandlersAmbiguity(t *testing.T) {
	reg := func(file, name string) registration {
		return registration{route: route{Route: core.Route{Method: "GET", Path: "/x", Handler: core.Location{File: file, Line: 5}}, start: 5, end: 5}, handlerName: name}
	}
	defs := []funcDef{
		{name: "list", file: "a.go", start: 10, end: 20},
		{name: "list", file: "b.go", start: 30, end: 40},
		{name: "show", file: "c.go", start: 50, end: 60},
	}
	got := resolveHandlers([]registration{
		reg("a.go", "list"),  // same-file definition wins
		reg("z.go", "list"),  // two candidates elsewhere: ambiguous, unresolved
		reg("z.go", "show"),  // unique definition in another file
		reg("z.go", "nope"),  // unknown name: unresolved
		reg("z.go", ""),      // inline: unresolved
		reg("b.go", "list"),  // same-file again
		reg("c.go", "other"), // unknown
	}, defs)
	want := []string{"a.go:10", "z.go:5", "c.go:50", "z.go:5", "z.go:5", "b.go:30", "c.go:5"}
	for i, r := range got {
		if fmtLoc(r.Handler) != want[i] {
			t.Errorf("route %d handler = %s, want %s", i, fmtLoc(r.Handler), want[i])
		}
	}
}

func TestRouteHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"/users/:id":              "/users/{id}",
		"/a/:x/b/:y":              "/a/{x}/b/{y}",
		"/items/<int:item_id>":    "/items/{item_id}",
		"/files/<path:p>":         "/files/{p}",
		"/u/<name>":               "/u/{name}",
		"/static/{path...}":       "/static/{path}",
		"/{$}":                    "/",
		"/accounts/{id}":          "/accounts/{id}",
		"/time/12:30":             "/time/12:30",
		"":                        "/",
		"/api/v1/users/:userId/x": "/api/v1/users/{userId}/x",
	} {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q", in, got, want)
		}
	}

	for in, want := range map[string][2]string{
		"GET /accounts/{id}": {"GET", "/accounts/{id}"},
		"POST  /fetch":       {"POST", "/fetch"},
		"/exec":              {"ANY", "/exec"},
		"get /x":             {"ANY", "get /x"},
	} {
		m, p := splitMethodPattern(in)
		if m != want[0] || p != want[1] {
			t.Errorf("splitMethodPattern(%q) = %q, %q; want %q", in, m, p, want)
		}
	}

	for in, want := range map[string]string{
		`"/x"`: "/x", `'/x'`: "/x", "`/x`": "/x", `r"/x"`: "/x", `u'/x'`: "/x", `/x`: "/x", `"`: `"`,
	} {
		if got := unquote(in); got != want {
			t.Errorf("unquote(%q) = %q, want %q", in, got, want)
		}
	}

	for in, want := range map[string][]string{
		``:                                {"GET"},
		`methods=["POST"]`:                {"POST"},
		`methods=['get', 'put']`:          {"GET", "PUT"},
		`strict_slashes=False`:            {"GET"},
		`methods=("DELETE",), x=1`:        {"DELETE"},
		`endpoint="e", methods=["PATCH"]`: {"PATCH"},
	} {
		if got := flaskMethods(in); !slices.Equal(got, want) {
			t.Errorf("flaskMethods(%q) = %v, want %v", in, got, want)
		}
	}

	cases := []struct {
		args       []string
		name, hint string
	}{
		{[]string{"getUser"}, "getUser", ""},
		{[]string{"controller.list"}, "list", ""},
		{[]string{"requireAuth", "(req, res) => {}"}, "", "auth middleware: requireAuth"},
		{[]string{"passport.authenticate('jwt')", "h.show"}, "show", "auth middleware: passport.authenticate('jwt')"},
		{[]string{"withAuth(http.HandlerFunc(items))"}, "items", "auth wrapper: withAuth"},
		{[]string{"func(w http.ResponseWriter, r *http.Request) {}"}, "", ""},
		{[]string{"http.StripPrefix(\"/s/\", fs)"}, "", ""},
		{nil, "", ""},
	}
	for _, c := range cases {
		name, hint := handlerOf(c.args)
		if name != c.name || hint != c.hint {
			t.Errorf("handlerOf(%q) = %q, %q; want %q, %q", c.args, name, hint, c.name, c.hint)
		}
	}

	text := "@app.route(\"/login\", methods=[\"POST\"])\n@csrf.exempt\ndef login():\n    @requires_auth\n    def inner(): pass"
	if got := decoratorAuthHint(text); got != "" {
		t.Errorf("decoratorAuthHint ignored the route decorator / body: got %q", got)
	}
	if got := decoratorAuthHint("@bp.get('/x')\n@jwt_required()\ndef x(): pass"); got != "auth decorator: @jwt_required()" {
		t.Errorf("decoratorAuthHint = %q", got)
	}
}

func TestParseOSV(t *testing.T) {
	f, err := parseOSV(readFixture(t, "osv.json"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range f.signals {
		ids = append(ids, s.RuleID)
		if s.Tool != "osv-scanner" || s.Location.File != "express/package-lock.json" || s.class != "" {
			t.Errorf("signal = %+v", s)
		}
		if !strings.HasPrefix(s.Message, "npm lodash@4.17.20: ") {
			t.Errorf("message = %q", s.Message)
		}
	}
	slices.Sort(ids)
	want := []string{"GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm", "GHSA-r5fr-rjxr-66jc", "GHSA-xxjr-mmjv-4gpg"}
	if !slices.Equal(ids, want) {
		t.Errorf("ids = %v, want %v", ids, want)
	}
	i := slices.IndexFunc(f.signals, func(s signal) bool { return s.RuleID == "GHSA-35jh-r3h4-6jhm" })
	if !strings.Contains(f.signals[i].Message, "Command Injection") || !strings.Contains(f.signals[i].Message, "[CVE-2021-23337]") {
		t.Errorf("GHSA-35jh message = %q", f.signals[i].Message)
	}

	empty, err := parseOSV([]byte(`{"results": null}`), fixtureRoot)
	if err != nil || len(empty.signals) != 0 {
		t.Errorf("empty report: %+v, %v", empty, err)
	}
}

func TestParseGitleaks(t *testing.T) {
	raw := readFixture(t, "gitleaks.json")
	f, err := parseGitleaks(raw, fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	want := core.ScannerSignal{
		Tool:     "gitleaks",
		RuleID:   "github-pat",
		Message:  "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure.",
		Location: core.Location{File: "config/settings.py", Line: 2},
	}
	if len(f.signals) != 1 || f.signals[0].ScannerSignal != want {
		t.Fatalf("signals = %+v, want [%+v]", f.signals, want)
	}

	// Even an unredacted report must not carry the secret into a signal.
	leaky := `[{"RuleID":"generic-api-key","Description":"Generic API Key","File":"/src/a.env","StartLine":1,"Secret":"s3cr3t-value","Match":"KEY=s3cr3t-value"}]`
	f, err = parseGitleaks([]byte(leaky), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(f.signals[0].ScannerSignal)
	if strings.Contains(string(b), "s3cr3t-value") {
		t.Errorf("secret value leaked into the signal: %s", b)
	}
	if empty, err := parseGitleaks([]byte("[]"), fixtureRoot); err != nil || len(empty.signals) != 0 {
		t.Errorf("empty report: %+v, %v", empty, err)
	}
}

func TestRelPath(t *testing.T) {
	src := filepath.FromSlash("/work/app")
	for in, want := range map[string]string{
		filepath.FromSlash("/work/app/src/a.go"): "src/a.go",
		filepath.FromSlash("src/a.go"):           "src/a.go",
		filepath.FromSlash("/work/app"):          ".",
		filepath.FromSlash("/work/other/a.go"):   "",
		filepath.FromSlash("/etc/passwd"):        "",
		filepath.FromSlash("../escape.go"):       "",
		"":                                       "",
	} {
		if got := relPath(src, in); got != want {
			t.Errorf("relPath(%q) = %q, want %q", in, got, want)
		}
	}
}
