package agent

import (
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/tool"
	"google.golang.org/adk/v2/tool/functiontool"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Typed tool bindings. Each tool is a thin, typed wrapper around a core
// interface — the agent's only means of acting on the world. The tools depend
// solely on the core interfaces (Sandbox, OOBListener, VictimBrowser) and the
// resolved Target source dir; they never import the sandbox/oracle/recon
// implementations. Everything a tool returns to the model that originated from
// the target or from tool output is fenced as untrusted data.

// Tool names. The specialist modules name the tools they use with these
// constants, and the engine resolves the names to the implementations below.
const (
	toolHTTPRequest   = "http_request"
	toolRunTool       = "run_tool"
	toolReadCode      = "read_code"
	toolSearchCode    = "search_code"
	toolOOBToken      = "oob_token"
	toolOOBPoll       = "oob_poll"
	toolXSSCheck      = "xss_check"
	toolSubmitFinding = "submit_finding"
	toolSubmitPlan    = "submit_plan"
)

// Bounds for the source-reading tools, so a huge or deeply nested tree cannot
// flood the model's context.
const (
	maxReadBytes   = 256 * 1024
	maxSearchBytes = 1024 * 1024
	maxSearchHits  = 200
	maxSearchFiles = 20000
)

// Bound for a single probe result (an HTTP response body, a command's
// stdout/stderr) appended to a specialist's conversation. A specialist runs many
// turns and ADK appends every tool result verbatim to its context, so an
// unbounded body per turn makes the prompt grow monotonically until it overflows
// the model's served context window — at which point the backend answers with
// neither text nor a tool call and the turn fails (handled soft; see
// engine.ErrContentlessResponse). Capping each payload keeps the per-turn
// contribution flat so the running context stays bounded for a sane per-agent
// call budget. The cap is generous: a typical page, JSON error, or reflected
// canary arrives whole, and when a large body is cut both its head and tail are
// kept so a signal at either end survives. This is independent of the sandbox's
// own per-stream exec cap (defaultOutputLimit) and the USD/call budget plugin;
// it is purely a context-window guard.
const (
	maxToolBodyBytes  = 8 * 1024
	toolBodyHeadBytes = 6 * 1024
	toolBodyTailBytes = maxToolBodyBytes - toolBodyHeadBytes
)

// truncateToolBody bounds b to maxToolBodyBytes before it enters an agent's
// context. A body at or under the cap is returned unchanged (same slice). A
// larger body keeps its head and tail with an explicit, counted marker between
// them, so the model reads that the payload was cut rather than mistaking a
// partial body for the whole. Like the source-read cap it slices on a byte
// boundary; invalid UTF-8 at the cut renders as U+FFFD, which is acceptable for
// analysis.
func truncateToolBody(b []byte) []byte {
	if len(b) <= maxToolBodyBytes {
		return b
	}
	dropped := len(b) - toolBodyHeadBytes - toolBodyTailBytes
	marker := fmt.Sprintf("\n…[truncated %d bytes]…\n", dropped)
	out := make([]byte, 0, toolBodyHeadBytes+len(marker)+toolBodyTailBytes)
	out = append(out, b[:toolBodyHeadBytes]...)
	out = append(out, marker...)
	out = append(out, b[len(b)-toolBodyTailBytes:]...)
	return out
}

// skipDirs are directory names the code tools never descend into.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".svn": true,
	"dist": true, "build": true, ".hg": true, ".idea": true,
}

// findingSink collects the findings submitted during a run. It is safe for
// concurrent use. Exploit specialists run serially (one per plan item), but
// ADK's default task runner can execute a single specialist's tool calls on
// concurrent goroutines, so two submit_finding calls in one turn may race here.
type findingSink struct {
	mu       sync.Mutex
	findings []core.Finding
	seq      int

	events core.EventSink // nil: no candidate_submitted events
	runID  string         // for the candidate's run-unique ID in events

	gaps []string // observable anomalies noticed while recording, in order
}

// noteGap records an observable anomaly (such as a declared class that was not
// recognised) so the engine can surface it in the attack gaps.
func (s *findingSink) noteGap(g string) {
	s.mu.Lock()
	s.gaps = append(s.gaps, g)
	s.mu.Unlock()
}

// gapList returns a copy of the recorded gaps.
func (s *findingSink) gapList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.gaps)
}

// add records a finding, assigns it a provisional run-local ID, and returns the
// ID. The pipeline is free to reassign IDs when it persists the finding; the
// ID here only identifies the finding within this run.
//
// Once the finding is recorded, a candidate_submitted event is published from
// a copy of it, naming the submitting agent.
func (s *findingSink) add(f core.Finding, agentName string) string {
	s.mu.Lock()
	s.seq++
	f.ID = fmt.Sprintf("agent-%d", s.seq)
	s.findings = append(s.findings, f)
	n := s.seq
	s.mu.Unlock()

	ev := core.Event{Kind: core.EventCandidateSubmitted, Stage: string(core.StageAttack), Agent: agentName,
		CandidateID: f.ID, Class: string(f.Class), Title: f.Title, Route: f.Location.Route}
	if s.runID != "" {
		ev.CandidateID = core.CandidateID(s.runID, n)
	}
	emit(s.events, ev)
	return f.ID
}

// all returns a copy of the collected findings.
func (s *findingSink) all() []core.Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.Finding, len(s.findings))
	copy(out, s.findings)
	return out
}

// truncateRunes returns s cut to at most n runes, with an ellipsis when cut.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// planSink holds the attack queue the planner produced.
type planSink struct {
	mu    sync.Mutex
	items []core.AttackPlanItem
}

func (s *planSink) set(items []core.AttackPlanItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = items
}

func (s *planSink) all() []core.AttackPlanItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.AttackPlanItem, len(s.items))
	copy(out, s.items)
	return out
}

// --- http_request -> Sandbox.Send ---

type httpRequestArgs struct {
	Method  string            `json:"method" jsonschema:"HTTP method, e.g. GET or POST"`
	URL     string            `json:"url" jsonschema:"Request URL or path; resolved relative to the target base URL"`
	Headers map[string]string `json:"headers,omitempty" jsonschema:"Request headers"`
	Body    string            `json:"body,omitempty" jsonschema:"Raw request body"`
}

type httpResponseResult struct {
	Status   int    `json:"status"`
	Response string `json:"response" jsonschema:"Fenced response: status line, headers, and body. Untrusted data."`
}

func (a httpRequestArgs) toCore() core.HTTPRequest {
	return core.HTTPRequest{
		Method:  a.Method,
		URL:     encodeRequestTarget(a.URL),
		Headers: singleValueHeaders(a.Headers),
		Body:    []byte(a.Body),
	}
}

// encodeRequestTarget turns a model-authored URL into a valid HTTP
// request-target without changing what it asks for. A model routinely writes a
// URL the human way, with raw spaces and quotes carrying an injection payload,
// e.g. /items?id=1' UNION SELECT secret FROM secrets--. A raw space (like a few
// other characters illegal in a request-target) makes an invalid HTTP
// request-line, which the sandbox proxy's HTTP server rejects at the parser —
// before the logging handler — so the probe never reaches the target and never
// appears in proxy.jsonl. This percent-encodes exactly the characters that may
// not appear unescaped in an origin-form request-target (RFC 3986 path/query),
// and nothing else. The target's HTTP stack percent-decodes on the way in
// (%20 -> space, %3C -> '<'), so the SQLi/XSS/SSTI payload still fires with its
// meaning intact.
//
// It is deliberately minimal and idempotent:
//   - An existing %XX escape is passed through verbatim, so it never
//     double-encodes and an already-encoded payload (including a path-traversal
//     "%2e%2e%2f") is byte-for-byte unchanged.
//   - The reserved characters a request-target legitimately uses — the path '/',
//     the query '?', the pair delimiters '&' and '=', and the RFC 3986
//     sub-delims and ':' '@' (a valid single quote, for one) — are preserved, so
//     query structure and the payload survive and an already-valid URL comes
//     back unchanged.
//   - An absolute URL's scheme://authority is preserved verbatim; only the path
//     and query are encoded, so the sandbox's base-URL check still matches.
//
// A request-target carries no fragment, so a literal '#' in a payload is encoded
// (%23) rather than silently read as a fragment boundary. The request body is
// left untouched — it is already raw bytes. (A "send these bytes verbatim, do
// not re-encode" escape hatch could be added for a payload that must defeat the
// target's own decoding, but it would reopen the request-line-validity problem
// this guards against; left as a follow-up rather than built here.)
func encodeRequestTarget(raw string) string {
	if raw == "" {
		return raw
	}
	prefix, rest := splitURLAuthority(raw)
	path, query, hasQuery := strings.Cut(rest, "?")
	out := prefix + encodeURLComponent(path, false)
	if hasQuery {
		out += "?" + encodeURLComponent(query, true)
	}
	return out
}

// splitURLAuthority separates an optional "scheme://authority" (or
// protocol-relative "//authority") prefix, returned verbatim, from the
// path+query remainder. The authority runs to the first '/', '?' or '#'. A URL
// with no such prefix yields an empty prefix and the whole string as the rest.
func splitURLAuthority(raw string) (prefix, rest string) {
	var authStart int
	switch {
	case strings.HasPrefix(strings.ToLower(raw), "http://"):
		authStart = len("http://")
	case strings.HasPrefix(strings.ToLower(raw), "https://"):
		authStart = len("https://")
	case strings.HasPrefix(raw, "//"):
		authStart = len("//")
	default:
		return "", raw
	}
	if end := strings.IndexAny(raw[authStart:], "/?#"); end >= 0 {
		cut := authStart + end
		return raw[:cut], raw[cut:]
	}
	return raw, ""
}

// encodeURLComponent percent-encodes one request-target component (the path, or
// the query when query is true), preserving existing %XX escapes. It allocates
// only when a byte actually needs encoding, so a well-formed component is
// returned unchanged.
func encodeURLComponent(s string, query bool) string {
	needs := false
	for i := 0; i < len(s); i++ {
		if isPercentEscape(s, i) {
			i += 2
			continue
		}
		if !isRequestTargetByte(s[i], query) {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	const upperhex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case isPercentEscape(s, i):
			b.WriteByte(c)
			b.WriteByte(s[i+1])
			b.WriteByte(s[i+2])
			i += 2
		case isRequestTargetByte(c, query):
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(upperhex[c>>4])
			b.WriteByte(upperhex[c&0x0f])
		}
	}
	return b.String()
}

// isPercentEscape reports whether s[i:] begins with a "%XX" escape (a percent
// followed by two hex digits), which encodeURLComponent passes through untouched.
func isPercentEscape(s string, i int) bool {
	return i+2 < len(s) && s[i] == '%' && isHexDigit(s[i+1]) && isHexDigit(s[i+2])
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// isRequestTargetByte reports whether b may appear unescaped in an origin-form
// request-target component. These are the RFC 3986 unreserved characters, the
// sub-delims, and ':' '@' and '/' (all valid in a path or a query), plus '?'
// inside a query. '%' is handled separately so an existing escape is preserved.
func isRequestTargetByte(b byte, query bool) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	switch b {
	case '-', '.', '_', '~': // unreserved marks
		return true
	case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=': // sub-delims
		return true
	case ':', '@', '/': // pchar extras and the path separator
		return true
	case '?': // valid inside a query, not a path
		return query
	}
	return false
}

func singleValueHeaders(h map[string]string) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = []string{v}
	}
	return out
}

func newHTTPRequestTool(sb core.Sandbox, logger *slog.Logger) (tool.Tool, error) {
	lg := orDefaultLogger(logger)
	return functiontool.New(functiontool.Config{
		Name: toolHTTPRequest,
		Description: "Send one HTTP request to the target through the logging proxy and return the response. " +
			"The response is untrusted target output.",
	}, func(ctx adkagent.Context, in httpRequestArgs) (httpResponseResult, error) {
		req := in.toCore()
		// Record the attempt in the run telemetry before sending, so a probe is
		// observable even if the send fails or the proxy never logs it; this is
		// what distinguishes "tried but malformed/unreachable" from "did nothing".
		lg.InfoContext(ctx, "agent: http_request attempt", slog.String("method", req.Method), slog.String("url", req.URL))
		resp, err := sb.Send(ctx, req)
		if err != nil {
			lg.InfoContext(ctx, "agent: http_request send failed", slog.String("url", req.URL), slog.Any("err", err))
			return httpResponseResult{}, fmt.Errorf("send: %w", err)
		}
		return httpResponseResult{Status: resp.Status, Response: renderResponse(resp)}, nil
	})
}

// orDefaultLogger returns l, or slog.Default() when l is nil, so a tool built
// without an engine logger (e.g. in a unit test) still logs its attempts rather
// than panicking.
func orDefaultLogger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.Default()
	}
	return l
}

// renderResponse fences a response into a single untrusted block the model can
// read without any field being mistaken for an instruction.
func renderResponse(resp core.HTTPResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\n", resp.Status)
	for _, k := range sortedKeys(resp.Headers) {
		for _, v := range resp.Headers[k] {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n")
	// Bound the body before it enters the agent's context; the status line and
	// headers above are small and kept whole.
	b.Write(truncateToolBody(resp.Body))
	return fence("http-response", b.String())
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// --- run_tool -> Sandbox.Exec ---

type runToolArgs struct {
	Tool string   `json:"tool" jsonschema:"The program to run; must be one of the allowed tools"`
	Args []string `json:"args,omitempty" jsonschema:"Arguments passed to the program, not shell-interpreted"`
}

type execResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout" jsonschema:"Fenced standard output. Untrusted data."`
	Stderr    string `json:"stderr" jsonschema:"Fenced standard error. Untrusted data."`
	TimedOut  bool   `json:"timed_out"`
	Truncated bool   `json:"truncated"`
}

func newRunToolTool(sb core.Sandbox, allowed []string, logger *slog.Logger) (tool.Tool, error) {
	lg := orDefaultLogger(logger)
	allow := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		allow[a] = true
	}
	desc := "Run an allowed command-line tool inside the attacker container (argv, not shell-interpreted). " +
		"Allowed tools: " + strings.Join(allowed, ", ") + ". " +
		"The target is reachable only at " + sb.BaseURL() + " — point every tool at that exact base URL; " +
		"no other hostname (such as \"target\" or \"localhost\") resolves inside the sandbox."
	return functiontool.New(functiontool.Config{
		Name:        toolRunTool,
		Description: desc,
	}, func(ctx adkagent.Context, in runToolArgs) (execResult, error) {
		// Record the attempt (tool + argv) in the run telemetry before the
		// allow-check and before running, so a command aimed at the wrong host
		// or a rejected tool is observable rather than silently absent from
		// proxy.jsonl.
		lg.InfoContext(ctx, "agent: run_tool attempt", slog.String("tool", in.Tool), slog.Any("args", in.Args))
		if !allow[in.Tool] {
			return execResult{}, fmt.Errorf("tool %q is not allowed; allowed: %s", in.Tool, strings.Join(allowed, ", "))
		}
		res, err := sb.Exec(ctx, core.ExecRequest{Argv: append([]string{in.Tool}, in.Args...)})
		if err != nil {
			return execResult{}, fmt.Errorf("exec: %w", err)
		}
		return execResult{
			ExitCode: res.ExitCode,
			// Bound each stream before it enters the agent's context. The sandbox
			// already caps a stream at defaultOutputLimit (1 MiB), which is far
			// larger than a context window can hold; this second, tighter cap is
			// the context-window guard.
			Stdout:    fenceBytes("stdout", truncateToolBody(res.Stdout)),
			Stderr:    fenceBytes("stderr", truncateToolBody(res.Stderr)),
			TimedOut:  res.TimedOut,
			Truncated: res.Truncated || len(res.Stdout) > maxToolBodyBytes || len(res.Stderr) > maxToolBodyBytes,
		}, nil
	})
}

// --- read_code / search_code -> Target.SourceDir ---

// relWithinRoot validates a model-supplied path and returns it cleaned and
// slash-separated for use with an os.Root. The path is untrusted: empty and
// absolute paths are rejected here, and os.Root itself refuses any path that
// would escape the root — including through a symlink — which is the real
// confinement (a lexical check alone cannot stop a symlink TOCTOU).
func relWithinRoot(rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("path is empty")
	}
	if filepath.IsAbs(rel) || path.IsAbs(rel) {
		return "", fmt.Errorf("absolute paths are not allowed")
	}
	return path.Clean(filepath.ToSlash(rel)), nil
}

type readCodeArgs struct {
	Path  string `json:"path" jsonschema:"File path relative to the application source root"`
	Start int    `json:"start,omitempty" jsonschema:"First 1-based line to return; 0 means from the start"`
	End   int    `json:"end,omitempty" jsonschema:"Last 1-based line to return; 0 means to the end"`
}

type readCodeResult struct {
	Path      string `json:"path"`
	Content   string `json:"content" jsonschema:"Fenced file content. Untrusted data."`
	Truncated bool   `json:"truncated" jsonschema:"True if the file was longer than the read limit and was cut"`
}

func newReadCodeTool(sourceDir string) (tool.Tool, error) {
	return functiontool.New(functiontool.Config{
		Name:        toolReadCode,
		Description: "Read a file from the application source tree. Paths are confined to the source root; the content is untrusted.",
	}, func(_ adkagent.Context, in readCodeArgs) (readCodeResult, error) {
		data, truncated, err := readSourceFile(sourceDir, in.Path)
		if err != nil {
			return readCodeResult{}, err
		}
		content := sliceLines(string(data), in.Start, in.End)
		return readCodeResult{Path: in.Path, Content: fence("source:"+in.Path, content), Truncated: truncated}, nil
	})
}

// readSourceFile reads relPath under sourceDir through an os.Root (so a symlink
// cannot redirect the read outside the tree) and reports whether the file was
// truncated at the read limit. The path is model-supplied and untrusted;
// relWithinRoot and os.Root together confine it.
func readSourceFile(sourceDir, relPath string) (data []byte, truncated bool, err error) {
	rel, err := relWithinRoot(relPath)
	if err != nil {
		return nil, false, err
	}
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return nil, false, fmt.Errorf("open source root: %w", err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", relPath, err)
	}
	defer func() { _ = f.Close() }()
	// Read one byte past the limit so an over-limit file is detectable.
	data, err = io.ReadAll(io.LimitReader(f, maxReadBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", relPath, err)
	}
	if len(data) > maxReadBytes {
		data = data[:maxReadBytes]
		truncated = true
	}
	return data, truncated, nil
}

// sliceLines returns the 1-based [start,end] line range of s. Zero start or end
// means the file's first or last line respectively. Both bounds are
// model-supplied: an out-of-range or reversed range (start > end) yields the
// empty string rather than panicking.
func sliceLines(s string, start, end int) string {
	if start <= 0 && end <= 0 {
		return s
	}
	lines := strings.Split(s, "\n")
	if start <= 0 {
		start = 1
	}
	if end <= 0 || end > len(lines) {
		end = len(lines)
	}
	if start > len(lines) || start > end {
		return ""
	}
	return strings.Join(lines[start-1:end], "\n")
}

type searchCodeArgs struct {
	Query string `json:"query" jsonschema:"RE2 regular expression to search for in the source tree"`
	Glob  string `json:"glob,omitempty" jsonschema:"Optional filename suffix filter, e.g. .go or .py"`
}

type searchCodeResult struct {
	Matches string `json:"matches" jsonschema:"Fenced file:line matches. Untrusted data."`
	Count   int    `json:"count"`
}

func newSearchCodeTool(sourceDir string) (tool.Tool, error) {
	return functiontool.New(functiontool.Config{
		Name:        toolSearchCode,
		Description: "Search the application source tree with a regular expression and return matching file:line snippets (untrusted).",
	}, func(_ adkagent.Context, in searchCodeArgs) (searchCodeResult, error) {
		re, err := regexp.Compile(in.Query)
		if err != nil {
			return searchCodeResult{}, fmt.Errorf("invalid regexp: %w", err)
		}
		hits, err := searchTree(sourceDir, re, in.Glob)
		if err != nil {
			return searchCodeResult{}, err
		}
		return searchCodeResult{Matches: fence("search-results", strings.Join(hits, "\n")), Count: len(hits)}, nil
	})
}

// searchTree walks the source root through an os.Root (so a symlink cannot
// redirect a read outside the tree) and returns up to maxSearchHits
// "path:line: text" entries for lines matching re. It skips vendored/VCS
// directories and oversized files.
func searchTree(sourceDir string, re *regexp.Regexp, glob string) ([]string, error) {
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return nil, fmt.Errorf("open source root: %w", err)
	}
	defer func() { _ = root.Close() }()
	fsys := root.FS()

	var hits []string
	files := 0
	walkErr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // skip unreadable entries rather than abort the search
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if glob != "" && !strings.HasSuffix(d.Name(), glob) {
			return nil
		}
		files++
		if files > maxSearchFiles || len(hits) >= maxSearchHits {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxSearchBytes {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil
		}
		for i, line := range strings.Split(string(data), "\n") {
			if re.MatchString(line) {
				hits = append(hits, fmt.Sprintf("%s:%d: %s", p, i+1, strings.TrimSpace(line)))
				if len(hits) >= maxSearchHits {
					return fs.SkipAll
				}
			}
		}
		return nil
	})
	return hits, walkErr
}

// --- oob_token / oob_poll -> OOBListener ---

type oobTokenResult struct {
	Token string `json:"token" jsonschema:"The out-of-band token to embed in a payload"`
	Kind  string `json:"kind"`
	Where string `json:"where,omitempty"`
}

func newOOBTokenTool(l core.OOBListener) (tool.Tool, error) {
	return functiontool.New(functiontool.Config{
		Name:        toolOOBToken,
		Description: "Mint a fresh out-of-band token. Embed it where the target may resolve it, then poll with oob_poll to confirm a callback.",
	}, func(ctx adkagent.Context, _ struct{}) (oobTokenResult, error) {
		c, err := l.NewToken(ctx)
		if err != nil {
			return oobTokenResult{}, fmt.Errorf("oob token: %w", err)
		}
		return oobTokenResult{Token: c.Token, Kind: string(c.Kind), Where: c.Where}, nil
	})
}

type oobPollArgs struct {
	Token string `json:"token" jsonschema:"The token previously minted by oob_token"`
}

type oobHit struct {
	Protocol string `json:"protocol"`
	Detail   string `json:"detail,omitempty" jsonschema:"Fenced callback detail. Untrusted data."`
	Time     string `json:"time"`
}

type oobPollResult struct {
	Hits []oobHit `json:"hits"`
}

func newOOBPollTool(l core.OOBListener) (tool.Tool, error) {
	return functiontool.New(functiontool.Config{
		Name:        toolOOBPoll,
		Description: "Poll for out-of-band callbacks made to a token. A callback is proof the target itself reached the listener.",
	}, func(ctx adkagent.Context, in oobPollArgs) (oobPollResult, error) {
		hits, err := l.Hits(ctx, in.Token)
		if err != nil {
			return oobPollResult{}, fmt.Errorf("oob poll: %w", err)
		}
		out := make([]oobHit, 0, len(hits))
		for _, h := range hits {
			out = append(out, oobHit{
				// Protocol is whitelisted to a known set (the listener sets it,
				// so it is untrusted); Detail is fenced; Time is formatted by us
				// from a time.Time, so it carries no attacker-controlled text.
				Protocol: safeOOBProtocol(h.Protocol),
				Detail:   fence("oob-detail", h.Detail),
				Time:     h.Time.Format(time.RFC3339),
			})
		}
		return oobPollResult{Hits: out}, nil
	})
}

// safeOOBProtocol clamps a callback's protocol to a known set so an unexpected
// value from the listener cannot ride into the prompt unfenced.
func safeOOBProtocol(p string) string {
	switch p {
	case "http", "https", "dns":
		return p
	default:
		return "unknown"
	}
}

// --- xss_check -> VictimBrowser ---

type xssCheckResult struct {
	ScriptExecuted bool   `json:"script_executed"`
	CanaryObserved bool   `json:"canary_observed"`
	Detail         string `json:"detail,omitempty" jsonschema:"Fenced browser detail. Untrusted data."`
}

func newXSSCheckTool(b core.VictimBrowser) (tool.Tool, error) {
	return functiontool.New(functiontool.Config{
		Name:        toolXSSCheck,
		Description: "Load a page in a victim browser and report whether injected script executed (script_executed) and whether the required probe read the victim's canary cookie (canary_observed). Only canary_observed confirms XSS.",
	}, func(ctx adkagent.Context, in httpRequestArgs) (xssCheckResult, error) {
		res, err := b.Visit(ctx, in.toCore())
		if err != nil {
			return xssCheckResult{}, fmt.Errorf("xss check: %w", err)
		}
		return xssCheckResult{
			ScriptExecuted: res.ScriptExecuted,
			CanaryObserved: res.CanaryObserved,
			Detail:         fence("browser-detail", res.Detail),
		}, nil
	})
}

// --- submit_finding -> findingSink ---

type httpReqArg struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// toCore normalises a PoC request the same way as a live probe: the URL a model
// authored in a submit_finding call is encoded into a valid request-target so
// the oracle's replay reaches the reset target instead of being rejected at the
// proxy parser. The encoding is idempotent, so a PoC the model copied from a
// probe it already sent is unchanged.
func (a httpReqArg) toCore() core.HTTPRequest {
	return core.HTTPRequest{
		Method:  a.Method,
		URL:     encodeRequestTarget(a.URL),
		Headers: singleValueHeaders(a.Headers),
		Body:    []byte(a.Body),
	}
}

type pocArg struct {
	Requests []httpReqArg `json:"requests" jsonschema:"Ordered HTTP requests that reproduce the exploit"`
	Victim   *httpReqArg  `json:"victim,omitempty" jsonschema:"Page a victim browser loads to confirm stored/reflected XSS"`
	Expect   []string     `json:"expect,omitempty" jsonschema:"Signals the oracle should observe, e.g. seeded canary values or OOB tokens"`
	Notes    string       `json:"notes,omitempty"`
}

type submitFindingArgs struct {
	Class    string `json:"class,omitempty" jsonschema:"Vulnerability class; defaults to this specialist's class"`
	Title    string `json:"title" jsonschema:"Short title of the vulnerability"`
	Severity string `json:"severity,omitempty" jsonschema:"info, low, medium, high, or critical"`
	CWE      string `json:"cwe,omitempty" jsonschema:"CWE identifier, e.g. CWE-89"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Route    string `json:"route,omitempty"`
	PoC      pocArg `json:"poc" jsonschema:"Replayable proof of concept"`
}

type submitFindingResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

func newSubmitFindingTool(m core.SpecialistModule, sink *findingSink) (tool.Tool, error) {
	return functiontool.New(functiontool.Config{
		Name: toolSubmitFinding,
		Description: "Record a confirmed-ready finding with a replayable PoC. Submit only when you have a concrete request " +
			"sequence and the signal (canary, OOB token, or browser execution) the oracle can confirm.",
	}, func(ctx adkagent.Context, in submitFindingArgs) (submitFindingResult, error) {
		if strings.TrimSpace(in.Title) == "" {
			return submitFindingResult{}, fmt.Errorf("title is required")
		}
		class := m.Class()
		if in.Class != "" {
			if c, err := core.ParseVulnClass(in.Class); err == nil {
				class = c
			} else {
				// Not one of the canonical classes: keep the specialist's class
				// (oracle selection must not depend on a free-text label) but
				// make the mislabel observable. The text is the agent's, so it
				// is quoted and bounded.
				sink.noteGap(fmt.Sprintf("candidate %s declared non-canonical class %s; kept %s",
					strconv.Quote(truncateRunes(in.Title, 80)), strconv.Quote(truncateRunes(in.Class, 40)), class))
			}
		}
		reqs := make([]core.HTTPRequest, 0, len(in.PoC.Requests))
		for _, r := range in.PoC.Requests {
			reqs = append(reqs, r.toCore())
		}
		var victim *core.HTTPRequest
		if in.PoC.Victim != nil {
			v := in.PoC.Victim.toCore()
			victim = &v
		}
		f := core.Finding{
			Class:    class,
			Title:    in.Title,
			Severity: parseSeverity(in.Severity),
			CWE:      in.CWE,
			Location: core.Location{File: in.File, Line: in.Line, Route: in.Route},
			PoC: core.PoC{
				Requests: reqs,
				Victim:   victim,
				Expect:   in.PoC.Expect,
				Notes:    in.PoC.Notes,
			},
			Specialist: m.BenchmarkTag(),
		}
		id := sink.add(f, agentName(ctx))
		return submitFindingResult{ID: id, Status: "recorded"}, nil
	})
}

// parseSeverity maps a free-text severity to a core.Severity, defaulting to
// medium. Severity is advisory and never gates reporting, so a loose parse is
// fine.
func parseSeverity(s string) core.Severity {
	switch core.Severity(strings.ToLower(strings.TrimSpace(s))) {
	case core.SeverityInfo:
		return core.SeverityInfo
	case core.SeverityLow:
		return core.SeverityLow
	case core.SeverityHigh:
		return core.SeverityHigh
	case core.SeverityCritical:
		return core.SeverityCritical
	default:
		return core.SeverityMedium
	}
}

// --- submit_plan -> planSink ---

type planItemArg struct {
	Class     string `json:"class" jsonschema:"Vulnerability class to attack at this surface"`
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Rationale string `json:"rationale,omitempty"`
}

type submitPlanArgs struct {
	Items []planItemArg `json:"items" jsonschema:"Ordered attack queue: which class to try at which surface"`
}

type submitPlanResult struct {
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
}

func newSubmitPlanTool(reg *Registry, sink *planSink) (tool.Tool, error) {
	return functiontool.New(functiontool.Config{
		Name: toolSubmitPlan,
		Description: "Record the attack queue: an ordered list of (class, surface) items to probe. " +
			"Only classes with a registered specialist are accepted.",
	}, func(ctx adkagent.Context, in submitPlanArgs) (submitPlanResult, error) {
		var items []core.AttackPlanItem
		rejected := 0
		for _, it := range in.Items {
			c, err := core.ParseVulnClass(it.Class)
			if err != nil {
				rejected++
				continue
			}
			if _, ok := reg.Module(c); !ok {
				rejected++
				continue
			}
			items = append(items, core.AttackPlanItem{
				Class:     c,
				Target:    core.Route{Method: it.Method, Path: it.Path},
				Rationale: it.Rationale,
			})
		}
		sink.set(items)
		// A valid plan is the planner's whole job: end the invocation so the
		// model is not re-prompted into submitting plan after plan (each
		// replacing the last). Escalate ends it even if the planner is ever
		// nested; SkipSummarization ends this single-agent run without the
		// extra summarize-the-result model call. An all-rejected plan does not
		// end the loop — the planner may retry — and the per-invocation call cap
		// (plannerCallCap) bounds that.
		if len(items) > 0 {
			if a := ctx.Actions(); a != nil {
				a.Escalate = true
				a.SkipSummarization = true
			}
		}
		return submitPlanResult{Accepted: len(items), Rejected: rejected}, nil
	})
}
