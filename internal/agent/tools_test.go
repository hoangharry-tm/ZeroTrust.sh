package agent

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"google.golang.org/adk/v2/tool"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestEncodeRequestTargetMakesInjectionValidAndFaithful is the regression for
// the malformed-request-line bug: a model's human-style SQLi URL with raw
// spaces and quotes must become a request-target the proxy's HTTP server
// accepts (so the probe reaches the target and is logged), while the payload's
// meaning survives verbatim after the server percent-decodes it.
func TestEncodeRequestTargetMakesInjectionValidAndFaithful(t *testing.T) {
	raw := "/items?id=1' UNION SELECT secret FROM secrets WHERE id = 'x'--"
	got := encodeRequestTarget(raw)

	// No raw space survives: that is the character that breaks the request line.
	if strings.ContainsAny(got, " ") {
		t.Fatalf("encoded target still contains a raw space: %q", got)
	}
	// The result is a valid origin-form request-target.
	if _, err := url.ParseRequestURI(got); err != nil {
		t.Fatalf("encoded target does not parse as a request URI: %q: %v", got, err)
	}
	// Round-trip: percent-decoding (what the target's HTTP stack does) yields the
	// original human-style URL exactly, so the SQLi payload fires unchanged.
	back, err := url.PathUnescape(got)
	if err != nil {
		t.Fatalf("PathUnescape(%q): %v", got, err)
	}
	if back != raw {
		t.Errorf("round-trip mismatch:\n got %q\nwant %q", back, raw)
	}
	// The payload's meaning is intact: the quote, the keywords and the comment
	// are all still there once decoded.
	for _, want := range []string{"1'", "UNION SELECT", "secret", "--"} {
		if !strings.Contains(back, want) {
			t.Errorf("decoded payload lost %q: %q", want, back)
		}
	}
	// Spaces specifically became %20.
	if !strings.Contains(got, "%20") {
		t.Errorf("expected raw spaces to become %%20: %q", got)
	}
}

// TestEncodeRequestTargetIdempotentAndPreservesValidURLs proves the encoder
// never double-encodes and leaves an already-valid or already-encoded URL
// byte-identical — the invariant that keeps existing passing probes unchanged.
func TestEncodeRequestTargetIdempotentAndPreservesValidURLs(t *testing.T) {
	// unchanged[*] must be returned byte-for-byte: already-valid or
	// already-encoded request-targets, including payloads whose structure the
	// encoder must not disturb.
	unchanged := []string{
		"/items?id=1",                                     // plain
		"/items?id=1&name=a",                              // query structure
		"/items?id=1%27%20UNION%20SELECT",                 // already percent-encoded
		"/reflect?q=%3Cscript%3E0%20UNION%3C%2Fscript%3E", // url.QueryEscape-style payload
		"/fetch?url=http://zt-oob-token-abc123.oob.test/", // SSRF: http:// in the query
		"/..%2f..%2fetc/passwd",                           // path-traversal payload
		"http://zt-target:8080/items?id=1",                // absolute URL, authority preserved
		"http://zt-target:8080",                           // bare scheme://authority, no path
		"",                                                // empty
	}
	for _, in := range unchanged {
		if got := encodeRequestTarget(in); got != in {
			t.Errorf("encodeRequestTarget(%q) = %q, want unchanged", in, got)
		}
	}

	// Idempotence on inputs that DO need encoding: f(f(x)) == f(x).
	for _, in := range []string{
		"/items?id=1' UNION SELECT x--",
		"/x?q=<script>alert(1)</script>",
		"http://zt-target:8080/a b?x=1 2",
		"/weird?p=a%zz%2", // a bare '%' and a short escape are themselves encoded
	} {
		once := encodeRequestTarget(in)
		twice := encodeRequestTarget(once)
		if once != twice {
			t.Errorf("not idempotent for %q:\n once  %q\n twice %q", in, once, twice)
		}
		if _, err := url.ParseRequestURI(once); err != nil {
			t.Errorf("encoded %q -> %q does not parse: %v", in, once, err)
		}
	}
}

// TestEncodeRequestTargetEncodesInvalidCharsOnly checks the component split and
// the specific unsafe characters: an absolute URL's authority is preserved,
// only path/query are encoded, and a literal '#' is encoded (not read as a
// fragment boundary).
func TestEncodeRequestTargetEncodesInvalidCharsOnly(t *testing.T) {
	cases := map[string]string{
		"http://zt-target:8080/a b?x=<1>": "http://zt-target:8080/a%20b?x=%3C1%3E",
		"/comment?q=1'--#frag":            "/comment?q=1'--%23frag", // '#' -> %23, quote kept
		"/p?q=a+b":                        "/p?q=a+b",               // '+' is a valid sub-delim, left as-is
	}
	for in, want := range cases {
		if got := encodeRequestTarget(in); got != want {
			t.Errorf("encodeRequestTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func toolNames(tools []tool.Tool) []string {
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Name()
	}
	return names
}

// TestRunToolDescriptionNamesTheReachableBaseURL covers (c): the run_tool tool
// description must state the exact reachable base URL and that no other hostname
// resolves, so a model stops pointing sqlmap/curl at a bare "target".
func TestRunToolDescriptionNamesTheReachableBaseURL(t *testing.T) {
	sb := &fakeSandbox{base: "http://zt-target:8080"}
	tl, err := newRunToolTool(sb, defaultRunTools, nil)
	if err != nil {
		t.Fatalf("newRunToolTool: %v", err)
	}
	desc := tl.Description()
	if !strings.Contains(desc, "http://zt-target:8080") {
		t.Errorf("run_tool description does not name the reachable base URL:\n%s", desc)
	}
	if !strings.Contains(desc, "localhost") && !strings.Contains(desc, "target") {
		t.Errorf("run_tool description does not warn against a bare host:\n%s", desc)
	}
}

// TestExploitContractPinsTargetHost covers (c) on the trusted, class-independent
// side: the contract tells every specialist to reach the target only at the
// task's base URL and warns that a bare host does not resolve.
func TestExploitContractPinsTargetHost(t *testing.T) {
	if !strings.Contains(exploitContract, "base URL given in your task") {
		t.Error("exploit contract no longer pins probes to the task's base URL")
	}
	if !strings.Contains(exploitContract, "A bare host such as") {
		t.Error("exploit contract no longer warns that a bare host does not resolve")
	}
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

// TestTruncateToolBodyBoundsLargePayloads is the context-window guard: a tool
// result at or under the cap is passed through untouched, while a larger one is
// cut to head + marker + tail so a specialist's conversation cannot grow without
// bound as it probes.
func TestTruncateToolBodyBoundsLargePayloads(t *testing.T) {
	// At or under the cap: unchanged.
	small := []byte(strings.Repeat("a", maxToolBodyBytes))
	if got := truncateToolBody(small); !slices.Equal(got, small) {
		t.Errorf("a body at the cap (%d bytes) must pass through unchanged", maxToolBodyBytes)
	}

	// Over the cap: head and tail kept, an explicit counted marker between them,
	// and the whole thing bounded to roughly the cap (plus the short marker).
	head := strings.Repeat("H", toolBodyHeadBytes)
	mid := strings.Repeat("M", 50_000) // the dropped middle
	tail := strings.Repeat("T", toolBodyTailBytes)
	big := []byte(head + mid + tail)

	out := string(truncateToolBody(big))
	wantMarker := "…[truncated 50000 bytes]…"
	if !strings.Contains(out, wantMarker) {
		t.Errorf("truncated body missing the marker %q; got head %q...", wantMarker, out[:40])
	}
	if !strings.HasPrefix(out, head) {
		t.Error("truncated body must keep the head verbatim")
	}
	if !strings.HasSuffix(out, tail) {
		t.Error("truncated body must keep the tail verbatim")
	}
	if strings.Contains(out, mid) {
		t.Error("the dropped middle must not survive")
	}
	if len(out) >= len(big) {
		t.Errorf("truncated len = %d, want well under the original %d", len(out), len(big))
	}
}

// TestRenderResponseTruncatesLargeBody checks that http_request's rendered
// response keeps the status line and headers whole but bounds a large body with
// the truncation marker, before any of it reaches the agent's context.
func TestRenderResponseTruncatesLargeBody(t *testing.T) {
	resp := core.HTTPResponse{
		Status:  200,
		Headers: map[string][]string{"Content-Type": {"text/html"}},
		Body:    []byte(strings.Repeat("B", maxToolBodyBytes*4)),
	}
	out := renderResponse(resp)
	if !strings.Contains(out, "HTTP 200") {
		t.Error("status line must survive")
	}
	if !strings.Contains(out, "Content-Type: text/html") {
		t.Error("headers must survive")
	}
	if !strings.Contains(out, "[truncated ") {
		t.Error("a large body must be truncated with the marker")
	}
	// Far smaller than the raw body, which would otherwise flood the context.
	if len(out) > maxToolBodyBytes+1024 {
		t.Errorf("rendered response len = %d, want ~<= cap %d", len(out), maxToolBodyBytes)
	}
}
