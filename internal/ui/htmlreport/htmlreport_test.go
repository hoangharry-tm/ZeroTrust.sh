package htmlreport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

var update = flag.Bool("update", false, "rewrite the golden report")

const fixtureDir = "testdata/vulnapp-run"
const goldenPath = "testdata/golden/vulnapp-run.html"

// copyDir copies a fixture run directory into a fresh temp dir, so Write's
// report.html never lands in testdata.
func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func writeReport(t *testing.T, dir string) string {
	t.Helper()
	path, err := Write(dir)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if path != filepath.Join(dir, "report.html") {
		t.Fatalf("Write returned %q", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGolden(t *testing.T) {
	dir := copyDir(t, fixtureDir)
	got := writeReport(t, dir)

	// Deterministic: a second run over the same inputs is byte-identical.
	again := writeReport(t, dir)
	if got != again {
		t.Fatal("two renders of the same run directory differ")
	}

	t.Logf("fixture report.html: %d bytes", len(got))
	if *update {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden (run with -update to create it): %v", err)
	}
	if got != string(want) {
		t.Fatalf("report.html differs from %s; rerun with -update and review the diff", goldenPath)
	}
	for _, s := range []string{
		"4 confirmed of 7 candidates",
		"CONFIRMED", "UNCONFIRMED", "NOT EVALUATED", "ERROR",
		"px-000057", "Untrusted", "zt-canary-4f1c9e0b7a2d",
		"proxy.jsonl contains the victim's per-run credentials",
		"zerotrust v0.0.0-fixture",
		"Every confirmed finding was re-run against a freshly reset copy of the target and reproduced (replay oracle).",
		`<div class="row head" aria-hidden="true">`,
		`<a href="#ev-001-1">px-000041</a>`, `id="ev-001-1"`,
		"Agent-written",
		"PoC request 1 of 1 is byte-identical to the Evidence 1 request above and is not repeated.",
		`content: "+" / ""`,
		// narrow screens reflow these tables instead of scrolling them
		`<table class="grid flow evid">`, `<table class="grid flow stages">`, `<table class="grid flow trace">`,
		`table.flow, table.flow tbody, table.flow td { display: block; }`,
		// a short identifier column keeps its width
		`table.grid td.mono.brk { min-width: calc(10ch + 24px); }`,
	} {
		if !strings.Contains(got, s) {
			t.Errorf("report lacks %q", s)
		}
	}
	// PoC requests read in index order: a request left out as a repeat of
	// an evidence request is noted where it would have been.
	first := strings.Index(got, ">PoC request 1 of 2<")
	dup := strings.Index(got, "PoC request 2 of 2 is byte-identical")
	if first < 0 || dup < 0 || dup < first {
		t.Errorf("PoC request 2 of 2's note (at %d) should follow PoC request 1 of 2 (at %d)", dup, first)
	}
}

// The fixture's events.jsonl is a copy of the events package's fixture; keep
// them identical so the two never drift.
func TestFixtureEventsMatchSource(t *testing.T) {
	a, err := os.ReadFile(filepath.Join(fixtureDir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../events/testdata/vulnapp-full.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("testdata/vulnapp-run/events.jsonl differs from internal/ui/events/testdata/vulnapp-full.jsonl")
	}
}

// Confirmed rows sort first, then error, unconfirmed and not evaluated.
func TestFindingOrder(t *testing.T) {
	in, err := load(fixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	p := build(in)
	var got []string
	for _, f := range p.Findings {
		got = append(got, f.Short+":"+f.Verdict)
	}
	want := "001:confirmed 003:confirmed 006:confirmed 007:confirmed 004:error 002:unconfirmed 005:not_evaluated"
	if strings.Join(got, " ") != want {
		t.Fatalf("order = %s\nwant    %s", strings.Join(got, " "), want)
	}
	if p.Findings[1].Oracle != "browser" {
		t.Errorf("finding 003 oracle = %q", p.Findings[1].Oracle)
	}
	// One route source for every row: method and path from events.jsonl.
	var routes []string
	for _, f := range p.Findings {
		routes = append(routes, f.Route)
	}
	wantRoutes := "GET /items|GET /reflect|GET /api/notes/1|GET /render|POST /submit|GET /search|GET /fetch"
	if strings.Join(routes, "|") != wantRoutes {
		t.Errorf("routes = %s\nwant     %s", strings.Join(routes, "|"), wantRoutes)
	}
	if len(in.notes) != 0 {
		t.Errorf("fixture produced notes: %q", in.notes)
	}
}

// inline is one inline element's exact text content.
type inline struct{ tag, body string }

// parsePage tokenises the page, returning the CSP meta content, every
// inline <style>/<script> body, and every start tag with its attributes.
func parsePage(t *testing.T, page string) (csp string, inl []inline, tags []html.Token) {
	t.Helper()
	z := html.NewTokenizer(strings.NewReader(page))
	var open string
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return csp, inl, tags
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			tags = append(tags, tok)
			if tok.Data == "meta" {
				var equiv, content string
				for _, a := range tok.Attr {
					switch strings.ToLower(a.Key) {
					case "http-equiv":
						equiv = a.Val
					case "content":
						content = a.Val
					}
				}
				if strings.EqualFold(equiv, "Content-Security-Policy") {
					if csp != "" {
						t.Fatal("more than one CSP meta element")
					}
					csp = content
				}
			}
			if tok.Data == "style" || tok.Data == "script" {
				open = tok.Data
				inl = append(inl, inline{tag: tok.Data})
			}
		case html.TextToken:
			if open != "" {
				inl[len(inl)-1].body += string(z.Raw())
			}
		case html.EndTagToken:
			open = ""
		}
	}
}

func directives(csp string) map[string][]string {
	out := map[string][]string{}
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(d)
		if len(f) == 0 {
			continue
		}
		out[f[0]] = f[1:]
	}
	return out
}

func TestCSPHashesMatchInlineContent(t *testing.T) {
	checkCSP(t, writeReport(t, copyDir(t, fixtureDir)))
}

// checkCSP holds page to its policy: no script, one hashed stylesheet
// whose hash matches, no style attribute, the meta before the style.
func checkCSP(t *testing.T, page string) {
	t.Helper()
	csp, inl, tags := parsePage(t, page)
	if csp == "" {
		t.Fatal("no CSP meta element")
	}
	d := directives(csp)
	want := map[string]string{
		"default-src": "'none'", "img-src": "data:", "font-src": "data:",
		"base-uri": "'none'", "form-action": "'none'",
	}
	for k, v := range want {
		if strings.Join(d[k], " ") != v {
			t.Errorf("CSP %s = %q, want %q", k, d[k], v)
		}
	}
	var styleHashes, scriptHashes []string
	for _, el := range inl {
		sum := sha256.Sum256([]byte(el.body))
		h := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if el.tag == "style" {
			styleHashes = append(styleHashes, h)
		} else {
			scriptHashes = append(scriptHashes, h)
		}
	}
	sort.Strings(styleHashes)
	got := append([]string(nil), d["style-src"]...)
	sort.Strings(got)
	if len(styleHashes) == 0 || strings.Join(got, " ") != strings.Join(styleHashes, " ") {
		t.Errorf("style-src = %q, recomputed %q", got, styleHashes)
	}
	if len(scriptHashes) != 0 {
		t.Errorf("page has %d inline scripts; it should have none", len(scriptHashes))
	}
	if _, ok := d["script-src"]; ok {
		t.Errorf("script-src present (%q) though the page has no script", d["script-src"])
	}
	// A hashed style-src blocks style attributes, so the page must use none.
	for _, tok := range tags {
		for _, a := range tok.Attr {
			if strings.EqualFold(a.Key, "style") {
				t.Errorf("<%s> has a style attribute", tok.Data)
			}
		}
	}
	// The CSP meta must precede the style it governs.
	if strings.Index(page, "Content-Security-Policy") > strings.Index(page, "<style>") {
		t.Error("CSP meta comes after the <style> element")
	}
}

// Payloads used across every untrusted field.
var payloads = []string{
	`</script><script>alert(1)</script>`,
	`"><img src=x onerror=alert(1)>`,
	`javascript:alert(document.domain)`,
	`<svg onload=alert(1)>`,
	`<a href="javascript:alert(1)">x</a>`,
	"\u202eevil\u202c \x1b[2J\x1b]8;;http://e.example\x07link\x1b]8;;\x07 nul\x00 cr\rover",
}

func allPayloads() string { return strings.Join(payloads, " ") }

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// hostileRun builds a run directory whose every free-text field carries the
// payloads.
func hostileRun(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	p := allPayloads()
	runID := "run-x"
	hdrs := map[string][]string{p: {p}, "X-Ok": {p}}
	reqv := map[string]any{"method": "GET", "url": "javascript:alert(1)//" + p, "headers": hdrs, "body": []byte(p)}
	respv := map[string]any{"status": 200, "headers": hdrs, "body": []byte("<html><body>" + p + "</body></html>")}
	finding := map[string]any{
		"id": runID + "-001", "class": "xss", "title": p, "severity": p, "cwe": p,
		"location": map[string]any{"file": p, "line": 3, "route": p},
		"poc":      map[string]any{"requests": []any{reqv}, "victim": reqv, "expect": []string{p}, "notes": p},
		"confirmation": map[string]any{"verdict": "confirmed", "evidence": []any{
			map[string]any{"kind": "browser", "description": p, "request": reqv, "response": respv, "proxy_log_ref": "px-1"},
			map[string]any{"kind": p, "description": p, "proxy_log_ref": p},
			map[string]any{"kind": "replay", "description": p},
		}},
		"specialist": p,
	}
	writeJSON(t, filepath.Join(dir, "pocs", runID+"-001.json"), finding)
	run := map[string]any{
		"run_id": runID, "zerotrust_version": p, "overall": p, "provider": p, "model": p, "context_mode": p,
		"stop_reason": p, "settings": map[string]any{"target_dir": p, "compose_file": p, "attack_timeout": p},
		"entry": map[string]any{"service": p, "port": 1},
		"manifest": map[string]any{"run_id": runID, "started": "2026-01-01T00:00:00Z",
			"stages": []any{map[string]any{"stage": p, "status": p, "detail": p}}},
		"environment":            map[string]any{"docker_version": p, "scanners": map[string]any{p: map[string]any{"version": p}}},
		"recon_gaps":             []string{p},
		"oracle_notes":           []string{p},
		"attack_gaps":            []string{p},
		"safety_rewrite_changes": []string{p},
		"confirmed": []any{map[string]any{"id": runID + "-001", "class": p, "title": p, "route": p,
			"file": p, "severity": p, "cwe": p, "specialist": p, "poc_path": p}},
		"unconfirmed_candidates": []any{map[string]any{"id": runID + "-002", "class": p, "title": p, "verdict": p, "notes": []string{p}}},
	}
	writeJSON(t, filepath.Join(dir, "run.json"), run)
	proxy, _ := json.Marshal(map[string]any{"id": "px-1", "time": "2026-01-01T00:00:01Z", "src": p, "dst": p, "request": reqv, "response": respv})
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), append(proxy, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	var evs []byte
	for i, kind := range []string{"stage_started", "execute_tool", "tool_returned", "candidate_submitted", "oracle_verdict", "gap", "warning", p} {
		e, _ := json.Marshal(map[string]any{"seq": i + 1, "time": "2026-01-01T00:00:02Z", "kind": kind, "stage": p,
			"agent": p, "tool": p, "method": p, "route": p, "candidate_id": runID + "-002", "class": p, "title": p,
			"oracle": p, "verdict": p, "detail": p, "status": p})
		evs = append(append(evs, e...), '\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), evs, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestHostileContentRendersInert(t *testing.T) {
	page := writeReport(t, hostileRun(t))
	checkInert(t, page)
	// The payloads are shown, escaped, not dropped.
	for _, want := range []string{"&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;svg onload=alert(1)&gt;", "⟦U&#43;202E⟧", "⟦OSC⟧", "␀", "␍"} {
		if !strings.Contains(page, want) {
			t.Errorf("escaped payload %q not shown", want)
		}
	}
}

// checkInert holds page to the elements and attributes report.html may
// carry: no script, no event handler, no off-page link or source, and no
// raw markup, control or bidi character from the run directory.
func checkInert(t *testing.T, page string) {
	t.Helper()
	_, inl, tags := parsePage(t, page)

	allowed := map[string]bool{
		"html": true, "head": true, "meta": true, "title": true, "style": true, "body": true, "div": true,
		"header": true, "nav": true, "a": true, "h1": true, "h2": true, "h3": true, "h4": true, "p": true, "span": true,
		"section": true, "dl": true, "dt": true, "dd": true, "ul": true, "li": true, "details": true,
		"summary": true, "table": true, "thead": true, "tbody": true, "tr": true, "th": true, "td": true,
		"figure": true, "figcaption": true, "pre": true, "footer": true,
	}
	for _, tok := range tags {
		if !allowed[tok.Data] {
			t.Errorf("unexpected element <%s> survived", tok.Data)
		}
		for _, a := range tok.Attr {
			k := strings.ToLower(a.Key)
			if strings.HasPrefix(k, "on") {
				t.Errorf("<%s> carries event handler attribute %s", tok.Data, a.Key)
			}
			if strings.Contains(strings.ToLower(a.Val), "javascript:") {
				t.Errorf("<%s %s=%q> contains javascript:", tok.Data, a.Key, a.Val)
			}
			if k == "href" && !strings.HasPrefix(a.Val, "#") {
				t.Errorf("<a href=%q> is not an in-page anchor", a.Val)
			}
			if k == "src" || k == "srcset" || k == "action" || k == "formaction" || k == "style" {
				t.Errorf("<%s> carries %s", tok.Data, a.Key)
			}
		}
	}
	for _, el := range inl {
		if el.tag == "script" {
			t.Errorf("a <script> element survived: %q", el.body)
		}
	}
	lower := strings.ToLower(page)
	for _, bad := range []string{"<script", "<img", "<svg", "</script><script", "\x1b", "\u202e", "\u202c", "\x07", "\x00", "\r"} {
		if strings.Contains(lower, bad) {
			t.Errorf("raw %q present in output", bad)
		}
	}
}

func setupMinimal(t *testing.T) string {
	t.Helper()
	dir := copyDir(t, fixtureDir)
	return dir
}

func TestMissingAndCorruptInputs(t *testing.T) {
	t.Run("no events, proxy or pocs", func(t *testing.T) {
		dir := setupMinimal(t)
		for _, f := range []string{"events.jsonl", "proxy.jsonl"} {
			if err := os.Remove(filepath.Join(dir, f)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.RemoveAll(filepath.Join(dir, "pocs")); err != nil {
			t.Fatal(err)
		}
		page := writeReport(t, dir)
		for _, want := range []string{
			"events.jsonl not present (run predates the events seam)",
			"pocs/ not present",
			"was not readable, so this finding",
			"Report notes",
		} {
			if !strings.Contains(page, want) {
				t.Errorf("page lacks %q", want)
			}
		}
	})
	t.Run("no proxy log", func(t *testing.T) {
		dir := setupMinimal(t)
		if err := os.Remove(filepath.Join(dir, "proxy.jsonl")); err != nil {
			t.Fatal(err)
		}
		page := writeReport(t, dir)
		for _, want := range []string{"proxy.jsonl not present", "cites proxy.jsonl, which is not present"} {
			if !strings.Contains(page, want) {
				t.Errorf("page lacks %q", want)
			}
		}
	})
	t.Run("corrupt poc, events and proxy", func(t *testing.T) {
		dir := setupMinimal(t)
		mustWrite := func(rel, s string) {
			if err := os.WriteFile(filepath.Join(dir, rel), []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite("pocs/20261212-153000-a1b2-003.json", "{not json")
		mustWrite("pocs/zz-empty.json", "")
		mustWrite("events.jsonl", "{\"seq\":1,\"kind\":\"stage_started\",\"stage\":\"sandbox\"}\n[1,2]\n")
		mustWrite("proxy.jsonl", "{\"id\":\"px-000041\"}\n{oops\n")
		page := writeReport(t, dir)
		for _, want := range []string{
			"pocs/20261212-153000-a1b2-003.json is not a valid finding",
			"pocs/zz-empty.json is not a valid finding",
			"events.jsonl was read only up to a problem (1 events kept)",
			"proxy.jsonl: 1 line(s) could not be decoded and were skipped",
			"was not found in proxy.jsonl",
		} {
			if !strings.Contains(page, want) {
				t.Errorf("page lacks %q", want)
			}
		}
	})
	t.Run("run.json missing or invalid", func(t *testing.T) {
		for name, content := range map[string]*string{
			"missing": nil, "not json": ptr("{"), "no run id": ptr(`{"overall":"complete"}`), "array": ptr(`[]`),
		} {
			dir := t.TempDir()
			if content != nil {
				if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(*content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Write(dir); err == nil {
				t.Errorf("%s: Write returned nil error", name)
			}
			if _, err := os.Stat(filepath.Join(dir, "report.html")); err == nil {
				t.Errorf("%s: report.html written despite the error", name)
			}
		}
	})
	t.Run("bare run.json", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(`{"run_id":"r1"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		page := writeReport(t, dir)
		for _, want := range []string{"No candidates were recorded", "run.json has no manifest", "events.jsonl not present"} {
			if !strings.Contains(page, want) {
				t.Errorf("page lacks %q", want)
			}
		}
	})
}

func ptr(s string) *string { return &s }

func TestLargeBodyIsTruncated(t *testing.T) {
	big := bytes.Repeat([]byte("A"), paneBodyCap+12345)
	p := responsePane(nil, "")
	if p.Empty == "" {
		t.Fatal("nil response should be empty")
	}
	text, cut := body(big)
	if cut != 12345 || len(text) != paneBodyCap {
		t.Fatalf("cut = %d, len = %d", cut, len(text))
	}
	dir := copyDir(t, fixtureDir)
	var f map[string]any
	path := filepath.Join(dir, "pocs", "20261212-153000-a1b2-001.json")
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	ev := f["confirmation"].(map[string]any)["evidence"].([]any)[0].(map[string]any)
	ev["response"].(map[string]any)["body"] = big
	writeJSON(t, path, f)
	page := writeReport(t, dir)
	if !strings.Contains(page, "truncated 12345 bytes") {
		t.Error("page lacks the truncation note")
	}
}

func TestReportSize(t *testing.T) {
	page := writeReport(t, copyDir(t, fixtureDir))
	fonts := 0
	for _, m := range regexp.MustCompile(`base64,([A-Za-z0-9+/=]+)`).FindAllStringSubmatch(page, -1) {
		fonts += len(m[1])
	}
	t.Logf("report.html %d bytes, of which %d are inlined fonts", len(page), fonts)
	if len(page) > 512<<10 {
		t.Errorf("fixture report is %d bytes; expected well under 512 KiB", len(page))
	}
}

func TestMoneyFormatting(t *testing.T) {
	for _, c := range []struct {
		got, want string
	}{
		{usd(0), "$0"}, {usd(0.035912), "$0.0359"}, {usd(2), "$2.00"}, {usd(1e9), "$1000000000.00"},
		{usd(-0.5), "invalid"}, {usd(1e300), "invalid"}, {usd(-3e12), "invalid"},
		{usd(math.NaN()), "invalid"}, {usd(math.Inf(1)), "invalid"}, {usd(math.Inf(-1)), "invalid"},
		{priceUSD(0.6), "$0.60"}, {priceUSD(0.125), "$0.125"}, {priceUSD(1e15), "invalid"}, {priceUSD(-1), "invalid"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

func TestRouteHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"GET /items?id=1":                   "GET /items",
		"GET http://zt-target:5000/a/b?q=1": "GET /a/b",
		"/api/notes/{id}":                   "/api/notes/{id}",
		"POST /submit#frag":                 "POST /submit",
	} {
		if got := methodPath(runfs.SplitRoute(in)); got != want {
			t.Errorf("methodPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTraceKeepsFirstRowsAndCountsTheRest(t *testing.T) {
	in, err := load(fixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	rows, note := buildTrace(in.events[:3], in.evTotal, in.final)
	if len(rows) != 3 || !strings.Contains(note, fmt.Sprintf("%d more events in events.jsonl", in.evTotal-3)) {
		t.Fatalf("rows = %d, note = %q", len(rows), note)
	}
	if len(in.ix.submitted) != 7 || len(in.ix.verdict) != 7 {
		t.Fatalf("index holds %d submitted / %d verdicts", len(in.ix.submitted), len(in.ix.verdict))
	}
}

// Inputs that are symlinks are never followed, and a FIFO never blocks Write.
func TestSymlinksAndFIFOsAreRefused(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.jsonl")
	if err := os.WriteFile(secret, []byte(`{"seq":1,"time":"2026-01-01T00:00:00Z","kind":"warning","detail":"OUTSIDE-SECRET"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "pocs"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Run("symlinked inputs", func(t *testing.T) {
		dir := copyDir(t, fixtureDir)
		for _, f := range []string{"events.jsonl", "proxy.jsonl", "pocs/20261212-153000-a1b2-003.json"} {
			if err := os.Remove(filepath.Join(dir, f)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(secret, filepath.Join(dir, f)); err != nil {
				t.Fatal(err)
			}
		}
		page := writeReport(t, dir)
		if strings.Contains(page, "OUTSIDE-SECRET") {
			t.Fatal("a symlinked input was followed outside the run directory")
		}
		for _, want := range []string{
			"events.jsonl was skipped: not a regular file: it is a symlink (not followed)",
			"proxy.jsonl was skipped: not a regular file: it is a symlink (not followed)",
			"pocs/20261212-153000-a1b2-003.json was skipped: it is a symlink (not followed)",
		} {
			if !strings.Contains(page, want) {
				t.Errorf("page lacks %q", want)
			}
		}
	})
	t.Run("symlinked pocs dir", func(t *testing.T) {
		dir := copyDir(t, fixtureDir)
		if err := os.RemoveAll(filepath.Join(dir, "pocs")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "pocs"), filepath.Join(dir, "pocs")); err != nil {
			t.Fatal(err)
		}
		if page := writeReport(t, dir); !strings.Contains(page, "pocs/ was skipped: it is a symlink (not followed), not a directory") {
			t.Error("symlinked pocs/ not reported")
		}
	})
	t.Run("symlinked run.json", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "run.json"), []byte(`{"run_id":"x"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "run.json"), filepath.Join(dir, "run.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := Write(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("Write = %v, want a symlink refusal", err)
		}
	})
	t.Run("fifo events", func(t *testing.T) {
		dir := copyDir(t, fixtureDir)
		ev := filepath.Join(dir, "events.jsonl")
		if err := os.Remove(ev); err != nil {
			t.Fatal(err)
		}
		if err := mkfifo(ev); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		done := make(chan string, 1)
		go func() {
			path, err := Write(dir)
			if err != nil {
				done <- "error: " + err.Error()
				return
			}
			b, _ := os.ReadFile(path)
			done <- string(b)
		}()
		select {
		case page := <-done:
			if !strings.Contains(page, "events.jsonl was skipped: not a regular file: it is a FIFO") {
				t.Errorf("FIFO not reported; got %.200q", page)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Write hung on a FIFO at events.jsonl")
		}
	})
}
