//go:build integration

// Integration tests run the real scanners against testdata/webapp. Each test
// skips when its tool is missing or older than the pinned minimum, so
// `go test -tags integration ./internal/recon/...` is safe anywhere; it is
// only meaningful where the tools are installed. The osv-scanner test needs
// network access to the OSV API.

package recon

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/itest"
)

func requireTool(t *testing.T, tl tool) {
	t.Helper()
	if _, err := tl.locate(context.Background()); err != nil {
		if errors.Is(err, errUnavailable) {
			itest.SkipOrFail(t, "skipping: %v", err)
			return
		}
		t.Fatal(err)
	}
}

func fixtureApp(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("testdata", "webapp"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func itContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func TestIntegrationASTGrep(t *testing.T) {
	requireTool(t, toolASTGrep)
	src := fixtureApp(t)
	got, err := astGrep{}.run(itContext(t), src)
	if err != nil {
		t.Fatal(err)
	}
	// The live run must agree with the committed fixture the unit tests use.
	want, err := parseASTGrep(readFixture(t, "astgrep.jsonl"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	if g, w := normalizeRoutes(got.routes), normalizeRoutes(want.routes); !slices.Equal(g, w) {
		t.Errorf("routes differ from fixture:\n live    %+v\n fixture %+v", g, w)
	}
	if g, w := normalizeSinks(got.sinks), normalizeSinks(want.sinks); !slices.Equal(g, w) {
		t.Errorf("sinks differ from fixture:\n live    %+v\n fixture %+v", g, w)
	}
}

func TestIntegrationOpenGrep(t *testing.T) {
	requireTool(t, toolOpenGrep)
	got, err := openGrep{}.run(itContext(t), fixtureApp(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.gaps) != 0 {
		t.Errorf("gaps: %v", got.gaps)
	}
	want, err := parseOpenGrep(readFixture(t, "opengrep.json"), fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture is 2.1.0 output; a newer opengrep may find more, never less.
	for _, w := range want.signals {
		if !slices.ContainsFunc(got.signals, func(g signal) bool {
			return g.RuleID == w.RuleID && g.Location == w.Location
		}) {
			t.Errorf("live run missed %s at %s", w.RuleID, fmtLoc(w.Location))
		}
	}
}

// TestIntegrationOpenGrepInterfile checks the rules' interfile option and the
// --enable-interfile flag really follow a flow across files, and that the
// trace's source anchor survives the live JSON.
func TestIntegrationOpenGrepInterfile(t *testing.T) {
	requireTool(t, toolOpenGrep)
	src, err := filepath.Abs(filepath.Join("testdata", "interfile"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := openGrep{}.run(itContext(t), src)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(got.signals, func(s signal) bool {
		return s.RuleID == "zt-js-sqli" && s.Location == (core.Location{File: "users.js", Line: 4}) &&
			s.source != nil && *s.source == (core.Location{File: "server.js", Line: 9})
	}) {
		t.Errorf("cross-file flow server.js:9 -> users.js:4 not reported: %+v", got.signals)
	}
}

func TestIntegrationOSV(t *testing.T) {
	requireTool(t, toolOSV)
	// The target ships an osv-scanner.toml ignoring the advisory; recon's
	// pinned --config must override it.
	src := t.TempDir()
	lock, err := os.ReadFile(filepath.Join(fixtureApp(t), "express", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(src, "package-lock.json"), string(lock))
	writeFile(t, filepath.Join(src, "osv-scanner.toml"), "[[IgnoredVulns]]\nid = \"GHSA-35jh-r3h4-6jhm\"\n")

	got, err := osvScanner{}.run(itContext(t), src)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(got.signals, func(s signal) bool {
		return s.RuleID == "GHSA-35jh-r3h4-6jhm" && s.Location.File == "package-lock.json"
	}) {
		t.Errorf("lodash 4.17.20 command-injection advisory not reported (target config honoured?): %+v", got.signals)
	}
}

func TestIntegrationGitleaks(t *testing.T) {
	requireTool(t, toolGitleaks)
	// The token is generated at test time so no secret-shaped string is
	// committed to the repo.
	const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	tok := make([]byte, 36)
	for i := range tok {
		tok[i] = alnum[rand.IntN(len(alnum))]
	}
	token := "ghp_" + string(tok)
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "config", "settings.py"), "DEBUG = True\nGITHUB_TOKEN = \""+token+"\"\n")
	// A target config allowlisting every path must not suppress the finding.
	writeFile(t, filepath.Join(src, ".gitleaks.toml"), "[allowlist]\npaths = ['''.*''']\n")

	got, err := gitleaks{}.run(itContext(t), src)
	if err != nil {
		t.Fatal(err)
	}
	want := core.ScannerSignal{Tool: "gitleaks", RuleID: "github-pat", Location: core.Location{File: "config/settings.py", Line: 2}}
	if !slices.ContainsFunc(got.signals, func(s signal) bool {
		return s.Tool == want.Tool && s.RuleID == want.RuleID && s.Location == want.Location
	}) {
		t.Errorf("signals = %+v, want %+v", got.signals, want)
	}
	for _, s := range got.signals {
		if strings.Contains(s.Message, token) {
			t.Error("secret value reached a signal")
		}
	}
}

// TestIntegrationBuild runs the full Builder in plan mode and reports which
// scanners were skipped, so a run's coverage is visible in the test log.
func TestIntegrationBuild(t *testing.T) {
	pack, err := New().Build(itContext(t), core.Target{SourceDir: fixtureApp(t)}, core.ContextSourceStaticPlan)
	if err != nil {
		t.Fatal(err)
	}
	if err := pack.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, g := range pack.Gaps {
		t.Logf("gap: %s", g)
	}
	t.Logf("routes=%d sinks=%d signals=%d plan=%d", len(pack.Routes), len(pack.Sinks), len(pack.ScannerFindings), len(pack.Plan))
	if len(pack.Gaps) == 4 {
		itest.SkipOrFail(t, "no scanner available; nothing to check")
	}
}
