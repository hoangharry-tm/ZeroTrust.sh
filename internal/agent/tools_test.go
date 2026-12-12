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

func TestSliceLinesHandlesReversedAndOutOfRange(t *testing.T) {
	var lines []string
	for i := 1; i <= 10; i++ {
		lines = append(lines, "line"+string(rune('0'+i%10)))
	}
	s := strings.Join(lines, "\n")
	// Reversed range (start > end) must not panic — regression for a
	// model-supplied range slicing out of bounds.
	if got := sliceLines(s, 5, 3); got != "" {
		t.Errorf("reversed range = %q, want empty", got)
	}
	if got := sliceLines(s, 100, 200); got != "" {
		t.Errorf("out-of-range start = %q, want empty", got)
	}
	if got := sliceLines(s, 2, 3); got != lines[1]+"\n"+lines[2] {
		t.Errorf("normal range = %q", got)
	}
}

func TestReadSourceFileConfinesSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app.py", "ok\n")

	outside := t.TempDir()
	writeFile(t, outside, "secret.py", "TOPSECRET\n")
	if err := os.Symlink(filepath.Join(outside, "secret.py"), filepath.Join(root, "link.py")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// An in-tree read works.
	if data, _, err := readSourceFile(root, "app.py"); err != nil || string(data) != "ok\n" {
		t.Fatalf("readSourceFile(app.py) = %q, %v", data, err)
	}
	// A symlink pointing outside the root must be refused, never followed.
	data, _, err := readSourceFile(root, "link.py")
	if err == nil {
		t.Fatalf("readSourceFile followed a symlink out of the root: %q", data)
	}
	if strings.Contains(string(data), "TOPSECRET") {
		t.Fatalf("symlink escape leaked outside content: %q", data)
	}
}

func TestReadSourceFileSignalsTruncation(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "small.txt", "tiny")
	if _, truncated, err := readSourceFile(root, "small.txt"); err != nil || truncated {
		t.Errorf("small file: truncated=%v err=%v, want false/nil", truncated, err)
	}

	big := strings.Repeat("A", maxReadBytes+10)
	writeFile(t, root, "big.txt", big)
	data, truncated, err := readSourceFile(root, "big.txt")
	if err != nil {
		t.Fatalf("readSourceFile(big): %v", err)
	}
	if !truncated {
		t.Error("over-limit file should report truncated=true")
	}
	if len(data) != maxReadBytes {
		t.Errorf("truncated data len = %d, want %d", len(data), maxReadBytes)
	}
}

func TestSafeOOBProtocolWhitelists(t *testing.T) {
	for _, p := range []string{"http", "https", "dns"} {
		if safeOOBProtocol(p) != p {
			t.Errorf("safeOOBProtocol(%q) should pass through", p)
		}
	}
	if safeOOBProtocol("javascript:alert(1)") != "unknown" {
		t.Error("unexpected protocol should clamp to unknown")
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

// TestDefaultRunToolsMatchToolbox pins run_tool's default allow-list to what
// the attacker image (internal/sandbox/toolbox/Dockerfile) installs. If this
// fails, change the Dockerfile and the list together.
func TestDefaultRunToolsMatchToolbox(t *testing.T) {
	want := []string{"curl", "sqlmap", "ffuf", "nuclei"}
	if !slices.Equal(defaultRunTools, want) {
		t.Errorf("defaultRunTools = %v, want %v (the toolbox image's tools)", defaultRunTools, want)
	}
}
