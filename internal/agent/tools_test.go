package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"google.golang.org/adk/v2/tool"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func toolNames(tools []tool.Tool) []string {
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Name()
	}
	return names
}

func TestResolveExploitToolsGatesOnCapability(t *testing.T) {
	// A sandbox but no OOB listener, no browser, and black-box mode (no source):
	// the SSRF module's source and OOB tools are skipped and reported as gaps,
	// but the sandbox-backed tools and submit_finding are wired.
	deps := toolDeps{
		sandbox:  &fakeSandbox{},
		mode:     core.ContextBlackbox,
		runTools: defaultRunTools,
		findings: &findingSink{},
	}
	tools, gaps, err := resolveExploitTools(ssrfModule, deps)
	if err != nil {
		t.Fatalf("resolveExploitTools: %v", err)
	}
	names := toolNames(tools)
	for _, want := range []string{toolHTTPRequest, toolRunTool, toolSubmitFinding} {
		if !slices.Contains(names, want) {
			t.Errorf("expected %s to be wired, got %v", want, names)
		}
	}
	for _, unwanted := range []string{toolReadCode, toolSearchCode, toolOOBToken, toolOOBPoll} {
		if slices.Contains(names, unwanted) {
			t.Errorf("%s should have been gated off, got %v", unwanted, names)
		}
	}
	if len(gaps) == 0 {
		t.Error("expected gaps for the skipped source/OOB tools")
	}
}

func TestResolveExploitToolsWiresSourceAndOOBWhenAvailable(t *testing.T) {
	deps := toolDeps{
		sandbox:   &fakeSandbox{},
		oob:       &fakeOOB{token: "t"},
		sourceDir: t.TempDir(),
		mode:      core.ContextSourceStatic,
		runTools:  defaultRunTools,
		findings:  &findingSink{},
	}
	tools, _, err := resolveExploitTools(ssrfModule, deps)
	if err != nil {
		t.Fatalf("resolveExploitTools: %v", err)
	}
	names := toolNames(tools)
	for _, want := range []string{toolReadCode, toolSearchCode, toolOOBToken, toolOOBPoll} {
		if !slices.Contains(names, want) {
			t.Errorf("expected %s to be wired in source mode with an OOB listener, got %v", want, names)
		}
	}
}

func TestResolveExploitToolsRejectsUnknownTool(t *testing.T) {
	m := module{class: core.ClassXSS, tools: []string{"definitely_not_a_tool"}, tag: "x"}
	if _, _, err := resolveExploitTools(m, toolDeps{sandbox: &fakeSandbox{}, findings: &findingSink{}}); err == nil {
		t.Fatal("want an error for an unknown tool name")
	}
}

func TestResolveExploitToolsRequiresSandbox(t *testing.T) {
	m := module{class: core.ClassXSS, tools: []string{toolHTTPRequest}, tag: "x"}
	if _, _, err := resolveExploitTools(m, toolDeps{findings: &findingSink{}}); err == nil {
		t.Fatal("want an error when a sandbox-backed tool has no sandbox")
	}
}

func TestRelWithinRootRejectsAbsoluteAndEmpty(t *testing.T) {
	for _, bad := range []string{"", "   ", "/etc/passwd"} {
		if _, err := relWithinRoot(bad); err == nil {
			t.Errorf("relWithinRoot(%q): want error", bad)
		}
	}
	if got, err := relWithinRoot("a/../b/c.go"); err != nil || got != "b/c.go" {
		t.Errorf("relWithinRoot cleaned = %q, %v; want b/c.go", got, err)
	}
}

func TestSearchTreeConfinesAndSkips(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app.py", "x = needle\n")
	mustMkdir(t, filepath.Join(root, "sub"))
	writeFile(t, filepath.Join(root, "sub"), "b.py", "y = needle\n")
	mustMkdir(t, filepath.Join(root, "node_modules"))
	writeFile(t, filepath.Join(root, "node_modules"), "vendored.py", "z = needle\n")

	// A secret outside the tree, reachable only through a symlink planted inside
	// it. os.Root must refuse to follow the symlink out of the root.
	outside := t.TempDir()
	writeFile(t, outside, "secret.py", "TOPSECRET = needle\n")
	_ = os.Symlink(filepath.Join(outside, "secret.py"), filepath.Join(root, "link.py"))

	hits, err := searchTree(root, regexp.MustCompile("needle"), ".py")
	if err != nil {
		t.Fatalf("searchTree: %v", err)
	}
	joined := strings.Join(hits, "\n")
	if !strings.Contains(joined, "app.py") || !strings.Contains(joined, filepath.ToSlash("sub/b.py")) {
		t.Errorf("expected in-tree matches, got:\n%s", joined)
	}
	if strings.Contains(joined, "node_modules") {
		t.Errorf("node_modules should be skipped, got:\n%s", joined)
	}
	if strings.Contains(joined, "TOPSECRET") {
		t.Errorf("symlink escaped the source root, leaking outside content:\n%s", joined)
	}
}

func TestParseSeverityDefaultsToMedium(t *testing.T) {
	if parseSeverity("") != core.SeverityMedium {
		t.Error("empty severity should default to medium")
	}
	if parseSeverity("CRITICAL") != core.SeverityCritical {
		t.Error("severity parse should fold case")
	}
	if parseSeverity("nonsense") != core.SeverityMedium {
		t.Error("unknown severity should default to medium")
	}
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
}
