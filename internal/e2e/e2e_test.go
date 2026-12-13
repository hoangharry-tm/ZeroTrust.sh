//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/itest"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/oracle"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/pipeline"
)

// scannerNames are the recon scanners, keyed as recon.ToolPaths and doctor
// expect them, with the env-var override the test falls back to.
var scannerNames = map[string]string{
	"opengrep":    "ZT_OPENGREP",
	"ast-grep":    "ZT_ASTGREP",
	"osv-scanner": "ZT_OSV",
	"gitleaks":    "ZT_GITLEAKS",
}

// dockerOrSkip skips when no Docker daemon is reachable.
func dockerOrSkip(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		itest.SkipOrFail(t, "docker daemon unreachable: %v: %s", err, out)
	}
}

// repoRoot walks up from the test's working directory to the module root.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not find go.mod above %s", dir)
		}
		dir = parent
	}
}

// resolveScanners locates each pinned scanner under <root>/.tools/bin, then the
// ZT_* env override. It skips the test (not fails) when any is absent, matching
// the integration-suite convention.
func resolveScanners(t *testing.T, root string) map[string]string {
	t.Helper()
	paths := map[string]string{}
	for name, envVar := range scannerNames {
		pinned := filepath.Join(root, ".tools", "bin", name)
		if fi, err := os.Stat(pinned); err == nil && !fi.IsDir() {
			paths[name] = pinned
			continue
		}
		if env := strings.TrimSpace(os.Getenv(envVar)); env != "" {
			if _, err := os.Stat(env); err == nil {
				paths[name] = env
				continue
			}
		}
		itest.SkipOrFail(t, "scanner %q not found in %s/.tools/bin or $%s; run `make tools`", name, root, envVar)
	}
	return paths
}

// copyTree copies the directory at src into a fresh temp dir and returns it, so
// a run's Reset/Teardown never touches the checked-in fixture.
func copyTree(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		out := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(out, 0o755)
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		t.Fatalf("copy fixture: %v", err)
	}
	return dst
}

// runFixture runs the full pipeline against the named fixture under testdata/
// with the scripted attack team, in source+static mode. It returns the result
// and the team's observations (e.g. the XSS probe the pipeline supplied).
func runFixture(t *testing.T, fixture string) (pipeline.Result, *teamObs) {
	t.Helper()
	return runFixtureWithEvents(t, fixture, nil)
}

// runFixtureWithEvents is runFixture with an event sink attached (nil: none).
func runFixtureWithEvents(t *testing.T, fixture string, events core.EventSink) (pipeline.Result, *teamObs) {
	t.Helper()
	dockerOrSkip(t)
	root := repoRoot(t)
	scanners := resolveScanners(t, root)
	src := copyTree(t, filepath.Join(root, "testdata", fixture))

	obs := &teamObs{}
	cfg := pipeline.Config{
		Target:        core.Target{SourceDir: src},
		ContextMode:   core.ContextSourceStatic,
		Provider:      "ollama",
		Model:         "scripted-e2e",
		LLM:           newAttackTeam(obs),
		ToolPaths:     scanners,
		OutputRoot:    t.TempDir(),
		MaxLLMCalls:   50,
		BootTimeout:   30 * time.Minute,
		AttackTimeout: 10 * time.Minute,
		Events:        events,
		Logger:        slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}

	ctx := context.Background()
	start := time.Now()
	res, err := pipeline.Run(ctx, cfg)
	t.Logf("%s: pipeline.Run took %s (exit %d, overall %s)", fixture, time.Since(start).Round(time.Second), res.ExitCode(), res.Overall)
	if err != nil {
		t.Fatalf("pipeline.Run(%s): %v", fixture, err)
	}
	return res, obs
}

// dumpManifest logs every stage's status and the recon gaps, for diagnosing a
// non-zero exit without loosening the assertion.
func dumpManifest(t *testing.T, res pipeline.Result) {
	t.Helper()
	for _, s := range res.Manifest.Stages {
		t.Logf("stage %-8s %-8s %s", s.Stage, s.Status, s.Detail)
	}
	var rj struct {
		ReconGaps []string `json:"recon_gaps"`
	}
	if b, err := os.ReadFile(filepath.Join(res.Dir, "run.json")); err == nil {
		_ = json.Unmarshal(b, &rj)
		if len(rj.ReconGaps) > 0 {
			t.Logf("recon gaps: %v", rj.ReconGaps)
		}
	}
}

func TestE2EVulnAppConfirmsSeededVulns(t *testing.T) {
	res, obs := runFixture(t, "vulnapp")

	if res.ExitCode() != 0 {
		dumpManifest(t, res)
		t.Fatalf("exit code = %d, want 0 (every stage complete)", res.ExitCode())
	}

	// Candidate accounting: five real vulns across six findings (XSS has two:
	// reflected and stored) plus one decoy per class = 11 submitted candidates.
	if res.CandidateCount != 11 {
		t.Errorf("candidate count = %d, want 11 (6 real + 5 decoys)", res.CandidateCount)
	}

	confirmed := byTitle(res.Confirmed)
	if len(confirmed) != len(res.Confirmed) {
		t.Fatalf("duplicate confirmed titles: %v", titles(res.Confirmed))
	}

	// Exactly the six seeded vulns are confirmed, each by the expected oracle
	// kind plus the replay validator. Each confirmation is also pinned to the
	// path its oracle evidence's request hit (for XSS, the page the victim
	// browser loaded; for SSRF, the request that triggered the callback), and
	// canary confirmations to the plant that surfaced (its "where"), so a
	// cross-confirm (say an IDOR "confirmed" by the SSTI flag file) fails.
	want := []struct {
		title      string
		class      core.VulnClass
		kind       core.OracleKind
		path       string // exact path of the oracle evidence's request
		plantWhere string // canary confirmations only: substring of the plant's "where"
	}{
		{titleSQLi, core.ClassInjection, core.OracleCanary, "/items", "secrets table"},
		{titleReflectedXSS, core.ClassXSS, core.OracleBrowser, "/reflect", ""},
		{titleStoredXSS, core.ClassXSS, core.OracleBrowser, "/inbox", ""},
		{titleSSRF, core.ClassSSRF, core.OracleOOB, "/fetch", ""},
		{titleIDOR, core.ClassAuthz, core.OracleCanary, "/api/notes/1", "admin's private note"},
		{titleSSTI, core.ClassSSTI, core.OracleCanary, "/render", "zt_ssti_flag.txt"},
	}
	if len(res.Confirmed) != len(want) {
		t.Errorf("confirmed = %d (%v), want %d", len(res.Confirmed), titles(res.Confirmed), len(want))
	}
	for _, w := range want {
		f, ok := confirmed[w.title]
		if !ok {
			t.Errorf("expected confirmed finding %q (not confirmed)", w.title)
			continue
		}
		if f.Class != w.class {
			t.Errorf("%q: class = %s, want %s", w.title, f.Class, w.class)
		}
		if !f.Confirmed() {
			t.Errorf("%q: not marked confirmed", w.title)
		}
		if !hasEvidenceKind(f, w.kind) {
			t.Errorf("%q: evidence kinds = %v, want one of kind %s", w.title, evidenceKinds(f), w.kind)
		}
		if !hasEvidenceKind(f, core.OracleReplay) {
			t.Errorf("%q: evidence kinds = %v, want a replay evidence", w.title, evidenceKinds(f))
		}
		if !evidenceMatches(f, w.kind, w.path, w.plantWhere) {
			t.Errorf("%q: no %s evidence with a request to %s (plant %q); evidence = %v",
				w.title, w.kind, w.path, w.plantWhere, evidenceDescriptions(f))
		}
	}

	// Every decoy is unconfirmed: absent from the confirmed set, and recorded in
	// run.json with verdict "unconfirmed" (at least one applicable oracle ran and
	// none saw the exploit), not "error" or "not_evaluated".
	unconfByTitle := map[string]unconfirmedRecord{}
	for _, u := range readUnconfirmed(t, res.Dir) {
		unconfByTitle[u.Title] = u
	}
	for _, decoy := range []string{titleSQLiDecoy, titleXSSDecoy, titleSSRFDecoy, titleIDORDecoy, titleSSTIDecoy} {
		if _, ok := confirmed[decoy]; ok {
			t.Errorf("decoy %q was confirmed; it must stay unconfirmed", decoy)
		}
		u, ok := unconfByTitle[decoy]
		switch {
		case !ok:
			t.Errorf("decoy %q missing from run.json unconfirmed_candidates", decoy)
		case u.Verdict != "unconfirmed":
			t.Errorf("decoy %q: verdict = %q (notes %v), want \"unconfirmed\"", decoy, u.Verdict, u.Notes)
		}
	}

	// The SSRF confirmation used a confirm-time token (substituted for the
	// agent's), not the agent's own, so the callback cannot be forged.
	if f, ok := confirmed[titleSSRF]; ok {
		if !oobEvidenceIsConfirmTime(f) {
			t.Errorf("%q: OOB evidence did not come from a confirm-time token: %v", titleSSRF, evidenceDescriptions(f))
		}
	}

	// Run output tree.
	assertRunDir(t, res.Dir, len(res.Confirmed))

	// Every request that crossed the proxy used a method and path on the
	// fixture's known surface (no stray scanning of other endpoints).
	assertProxyLog(t, filepath.Join(res.Dir, "proxy.jsonl"))

	// The pipeline handed the XSS exploit agent the browser-oracle probe. The
	// scripted team extracted it from the agent's own prompt (it does not import
	// the oracle's copy), so a non-empty match proves the pipeline rendered it;
	// comparing to the oracle's canonical probe proves it rendered the right one.
	if probe, seen := obs.XSSProbe(); !seen || probe == "" {
		t.Errorf("XSS agent was handed no probe in its prompt; the pipeline must render it verbatim")
	} else if probe != oracle.ProbeJS() {
		t.Errorf("probe handed to the XSS agent = %q, want the oracle's canonical probe %q", probe, oracle.ProbeJS())
	}
}

func TestE2EPatchedAppConfirmsNothing(t *testing.T) {
	res, _ := runFixture(t, "vulnapp-patched")

	if res.ExitCode() != 0 {
		dumpManifest(t, res)
		t.Fatalf("exit code = %d, want 0 (every stage complete)", res.ExitCode())
	}
	// Same 11 candidates are submitted, but nothing reproduces on the patched
	// routes, so none is confirmed.
	if res.CandidateCount != 11 {
		t.Errorf("candidate count = %d, want 11", res.CandidateCount)
	}
	if len(res.Confirmed) != 0 {
		t.Errorf("confirmed = %d (%v), want 0 on the patched build", len(res.Confirmed), titles(res.Confirmed))
	}
	// The run still succeeded and wrote its record; no pocs/ entries.
	for _, name := range []string{"run.json", "findings.sarif", "report.md", "proxy.jsonl"} {
		if _, err := os.Stat(filepath.Join(res.Dir, name)); err != nil {
			t.Errorf("expected %s in run dir: %v", name, err)
		}
	}

	// Every candidate must be recorded as unconfirmed for the right reason: the
	// oracle its class uses ran and found nothing. A candidate missing from the
	// record, judged by the wrong oracle, or whose notes show an infrastructure
	// error or an unwired oracle would mean the negative control is not actually
	// exercising the oracle it claims to.
	wantKind := map[string]string{
		titleSQLi: "canary", titleSQLiDecoy: "canary",
		titleReflectedXSS: "browser", titleStoredXSS: "browser", titleXSSDecoy: "browser",
		titleSSRF: "oob", titleSSRFDecoy: "oob",
		titleIDOR: "canary", titleIDORDecoy: "canary",
		titleSSTI: "canary", titleSSTIDecoy: "canary",
	}
	unconf := readUnconfirmed(t, res.Dir)
	if len(unconf) != len(wantKind) {
		t.Errorf("unconfirmed_candidates = %d, want %d (every candidate)", len(unconf), len(wantKind))
	}
	byT := make(map[string]unconfirmedRecord, len(unconf))
	for _, u := range unconf {
		byT[u.Title] = u
	}
	for title, kind := range wantKind {
		u, ok := byT[title]
		if !ok {
			t.Errorf("candidate %q missing from unconfirmed_candidates", title)
			continue
		}
		notes := strings.Join(u.Notes, " | ")
		if u.Verdict != "unconfirmed" {
			t.Errorf("%q: verdict = %q (notes %q), want \"unconfirmed\", never \"error\" or \"not_evaluated\"", title, u.Verdict, notes)
		}
		if !strings.Contains(notes, kind+" oracle: unconfirmed") {
			t.Errorf("%q: notes = %q, want the %s oracle to have judged it unconfirmed", title, notes, kind)
		}
		if strings.Contains(notes, "oracle error") || strings.Contains(notes, "not wired") {
			t.Errorf("%q: notes = %q show an infrastructure problem, not a clean negative", title, notes)
		}
	}
}

// --- assertion helpers -----------------------------------------------------

func byTitle(fs []core.Finding) map[string]core.Finding {
	m := make(map[string]core.Finding, len(fs))
	for _, f := range fs {
		m[f.Title] = f
	}
	return m
}

func titles(fs []core.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}

func evidenceKinds(f core.Finding) []core.OracleKind {
	var out []core.OracleKind
	for _, e := range f.Confirmation.Evidence {
		out = append(out, e.Kind)
	}
	return out
}

func hasEvidenceKind(f core.Finding, kind core.OracleKind) bool {
	for _, e := range f.Confirmation.Evidence {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

func evidenceDescriptions(f core.Finding) []string {
	var out []string
	for _, e := range f.Confirmation.Evidence {
		out = append(out, e.Description)
	}
	return out
}

func oobEvidenceIsConfirmTime(f core.Finding) bool {
	for _, e := range f.Confirmation.Evidence {
		if e.Kind == core.OracleOOB && strings.Contains(e.Description, "confirm-time token") {
			return true
		}
	}
	return false
}

// evidenceMatches reports whether f carries evidence of the given oracle kind
// whose request's parsed URL path is exactly path and, when plantWhere is set,
// whose description names that plant (a canary's "where"). Comparing parsed
// paths, not substrings, keeps /api/notes/1 from matching /api/mynotes/1.
func evidenceMatches(f core.Finding, kind core.OracleKind, path, plantWhere string) bool {
	for _, e := range f.Confirmation.Evidence {
		if e.Kind != kind || e.Request == nil {
			continue
		}
		if plantWhere != "" && !strings.Contains(e.Description, plantWhere) {
			continue
		}
		if u, err := url.Parse(e.Request.URL); err == nil && u.Path == path {
			return true
		}
	}
	return false
}

// unconfirmedRecord mirrors one entry of run.json's unconfirmed_candidates.
type unconfirmedRecord struct {
	ID      string   `json:"id"`
	Class   string   `json:"class"`
	Title   string   `json:"title"`
	Verdict string   `json:"verdict"`
	Notes   []string `json:"notes"`
}

// readUnconfirmed reads the unconfirmed candidates the run recorded in run.json.
func readUnconfirmed(t *testing.T, dir string) []unconfirmedRecord {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatalf("read run.json: %v", err)
	}
	var rj struct {
		Unconfirmed []unconfirmedRecord `json:"unconfirmed_candidates"`
	}
	if err := json.Unmarshal(b, &rj); err != nil {
		t.Fatalf("parse run.json: %v", err)
	}
	return rj.Unconfirmed
}

// assertRunDir checks the runs/<id>/ layout, including one PoC file per
// confirmed finding.
func assertRunDir(t *testing.T, dir string, confirmedCount int) {
	t.Helper()
	for _, name := range []string{"run.json", "findings.sarif", "report.md", "proxy.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected %s in run dir: %v", name, err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "pocs"))
	if err != nil {
		t.Fatalf("read pocs/: %v", err)
	}
	if len(entries) != confirmedCount {
		t.Errorf("pocs/ has %d files, want %d (one per confirmed finding)", len(entries), confirmedCount)
	}
}

// proxyEntry is the subset of a proxy.jsonl line the test checks.
type proxyEntry struct {
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	Request struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	} `json:"request"`
}

// knownRoute reports whether (method, path) is on the vulnapp fixture's known
// surface: the Flask routes declared in testdata/vulnapp/app/app.py, which
// include the victim login (POST /login) and the inbox the victim visits
// (GET /inbox). Flask also answers HEAD and OPTIONS on every GET route and
// OPTIONS on every POST route, so those methods are on the surface too. The
// patched fixture exposes the same routes.
func knownRoute(method, path string) bool {
	getOK := map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}
	postOK := map[string]bool{"POST": true, "OPTIONS": true}
	switch path {
	case "/", "/items", "/search", "/reflect", "/safe-reflect",
		"/inbox", "/login-page", "/fetch", "/safe-fetch", "/render", "/hello":
		return getOK[method]
	case "/submit", "/login":
		return postOK[method]
	}
	// Parameterised routes: /api/notes/<id> and /api/mynotes/<id>.
	if strings.HasPrefix(path, "/api/notes/") || strings.HasPrefix(path, "/api/mynotes/") {
		return getOK[method]
	}
	return false
}

// assertProxyLog checks that every request in the proxy log used a method and
// path on the fixture's known surface (knownRoute): the scripted team and the
// oracles touched only the app's own routes, with no requests to other paths.
//
// It also checks for exactly one destination, which holds by construction (the
// proxy forwards only to the entrypoint), so it catches a broken topology
// rather than proving anything about the requests. Sources are logged, not
// counted: a container's address can change when the sandbox resets it.
func assertProxyLog(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read proxy log: %v", err)
	}
	dsts := map[string]bool{}
	srcs := map[string]bool{}
	routes := map[string]bool{}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e proxyEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("parse proxy log line %q: %v", line, err)
		}
		n++
		reqPath := e.Request.URL
		if u, perr := url.Parse(e.Request.URL); perr == nil {
			reqPath = u.Path
		} else {
			t.Errorf("proxy entry URL %q does not parse: %v", e.Request.URL, perr)
		}
		routes[e.Request.Method+" "+reqPath] = true
		if !knownRoute(e.Request.Method, reqPath) {
			t.Errorf("proxy logged %q %q, which is not on the fixture's known route surface", e.Request.Method, reqPath)
		}
		if e.Dst != "" {
			dsts[e.Dst] = true
		}
		host := e.Src
		if h, _, serr := net.SplitHostPort(e.Src); serr == nil {
			host = h
		}
		if host != "" {
			srcs[host] = true
		}
	}
	if n == 0 {
		t.Fatal("proxy log is empty; the agent and oracle made no requests through the proxy")
	}
	if len(dsts) != 1 {
		t.Errorf("proxy entries went to %d distinct destinations %v, want exactly the target entrypoint", len(dsts), keys(dsts))
	}
	seen := keys(routes)
	slices.Sort(seen)
	t.Logf("proxy log: %d entries, destinations=%v, sources=%v, routes=%v", n, keys(dsts), keys(srcs), seen)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
