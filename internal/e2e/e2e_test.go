//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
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
		t.Skipf("docker daemon unreachable: %v: %s", err, out)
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
		t.Skipf("scanner %q not found in %s/.tools/bin or $%s; run `make tools`", name, root, envVar)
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
// with the scripted attack team, in source+static mode.
func runFixture(t *testing.T, fixture string) pipeline.Result {
	t.Helper()
	dockerOrSkip(t)
	root := repoRoot(t)
	scanners := resolveScanners(t, root)
	src := copyTree(t, filepath.Join(root, "testdata", fixture))

	cfg := pipeline.Config{
		Target:        core.Target{SourceDir: src},
		ContextMode:   core.ContextSourceStatic,
		Provider:      "ollama",
		Model:         "scripted-e2e",
		LLM:           newAttackTeam(),
		ToolPaths:     scanners,
		OutputRoot:    t.TempDir(),
		MaxLLMCalls:   50,
		BootTimeout:   30 * time.Minute,
		AttackTimeout: 10 * time.Minute,
		Logger:        slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}

	ctx := context.Background()
	start := time.Now()
	res, err := pipeline.Run(ctx, cfg)
	t.Logf("%s: pipeline.Run took %s (exit %d, overall %s)", fixture, time.Since(start).Round(time.Second), res.ExitCode(), res.Overall)
	if err != nil {
		t.Fatalf("pipeline.Run(%s): %v", fixture, err)
	}
	return res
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
	res := runFixture(t, "vulnapp")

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
	// kind plus the replay validator.
	want := []struct {
		title string
		class core.VulnClass
		kind  core.OracleKind
	}{
		{titleSQLi, core.ClassInjection, core.OracleCanary},
		{titleReflectedXSS, core.ClassXSS, core.OracleBrowser},
		{titleStoredXSS, core.ClassXSS, core.OracleBrowser},
		{titleSSRF, core.ClassSSRF, core.OracleOOB},
		{titleIDOR, core.ClassAuthz, core.OracleCanary},
		{titleSSTI, core.ClassSSTI, core.OracleCanary},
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
	}

	// Every decoy is unconfirmed (never appears in the confirmed set).
	for _, decoy := range []string{titleSQLiDecoy, titleXSSDecoy, titleSSRFDecoy, titleIDORDecoy, titleSSTIDecoy} {
		if _, ok := confirmed[decoy]; ok {
			t.Errorf("decoy %q was confirmed; it must stay unconfirmed", decoy)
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

	// Everything that crossed the proxy went to the target entrypoint, from at
	// most two sources (the attacker and the oracle — the only containers the
	// topology lets reach it).
	assertProxyLog(t, filepath.Join(res.Dir, "proxy.jsonl"))
}

func TestE2EPatchedAppConfirmsNothing(t *testing.T) {
	res := runFixture(t, "vulnapp-patched")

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
		URL string `json:"url"`
	} `json:"request"`
}

// assertProxyLog checks that every logged request went to the one target
// entrypoint and came from at most two sources. On this topology only the
// attacker (attack net) and the oracle (oracle net) can reach the proxy, and
// they sit on different networks with different addresses, so "nothing else
// crossed" shows up as a single destination and no more than two source IPs.
func assertProxyLog(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read proxy log: %v", err)
	}
	dsts := map[string]bool{}
	srcs := map[string]bool{}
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
		if e.Dst == "" {
			t.Errorf("proxy entry has no destination: %+v", e)
		}
		dsts[e.Dst] = true
		host := e.Src
		if h, _, serr := net.SplitHostPort(e.Src); serr == nil {
			host = h
		}
		if host == "" {
			t.Errorf("proxy entry has no source: %+v", e)
		}
		srcs[host] = true
	}
	if n == 0 {
		t.Fatal("proxy log is empty; the agent and oracle made no requests through the proxy")
	}
	if len(dsts) != 1 {
		t.Errorf("proxy entries went to %d distinct destinations %v, want exactly the target entrypoint", len(dsts), keys(dsts))
	}
	if len(srcs) > 2 {
		t.Errorf("proxy entries came from %d distinct sources %v, want at most 2 (attacker + oracle)", len(srcs), keys(srcs))
	}
	t.Logf("proxy log: %d entries, destinations=%v, sources=%v", n, keys(dsts), keys(srcs))
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
