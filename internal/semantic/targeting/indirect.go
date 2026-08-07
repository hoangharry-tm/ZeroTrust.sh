// Copyright 2026 Minh Hoang Ton
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package targeting

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
)

// findIndirectSourceSeeds finds methods referenced by name inside a
// source-boundary-tagged file and returns their IDs as additional forward-BFS
// seeds, alongside the normal file-boundary seeds.
//
// Real-world motivation: frameworks are commonly wired via function-value
// registration — mux.HandleFunc(path, MyHandler) — rather than a direct,
// statically-visible call to MyHandler from the glue code that imports the
// framework. Joern's call graph only has an edge for an actual invocation
// Joern can resolve, so MyHandler never becomes forward-reachable from the
// source seed that registers it, and a real source→sink surface goes
// missing entirely — not down-ranked, just absent (see
// TestRun_KnownGap_IndirectHandlerRegistrationInvisible, which this fixes).
//
// This is a bounded, conservative heuristic, not a general points-to
// analysis or a new CPG query: it only looks inside files ALREADY
// classified as BoundarySource by the existing import-prefix scan (not the
// whole codebase), and matches a method name as a whole identifier token
// (not a substring), to keep the false-positive blast radius contained to
// files that already import a recognized framework package. A name
// collision (two unrelated methods sharing a common name, one of them
// mentioned incidentally in a boundary file) can still over-include a
// method as a seed — that costs an extra pass through Enrichment/Contracts/
// Analysis for a surface that turns out irrelevant, which is the same
// recall-over-precision trade every other gate in this pipeline already
// makes; it never fabricates a finding on its own, since downstream stages
// still have to confirm exploitability.
func findIndirectSourceSeeds(fileClasses map[string]FileClass, methods []cpg.Node, root string) []string {
	// name -> candidate methods sharing that name, keyed by their own
	// (resolved absolute) file so self-references can be excluded below.
	byName := make(map[string][]cpg.Node, len(methods))
	for _, m := range methods {
		if m.Name == "" {
			continue
		}
		byName[m.Name] = append(byName[m.Name], m)
	}

	var seeds []string
	seen := make(map[string]bool)

	for absPath, fc := range fileClasses {
		if fc.Bound&BoundarySource == 0 {
			continue
		}
		content, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		idents := extractCallArgIdentifiers(string(content))

		for name, candidates := range byName {
			if !idents[name] {
				continue
			}
			for _, cand := range candidates {
				candAbs := cand.File
				if !filepath.IsAbs(candAbs) {
					candAbs = filepath.Join(root, cand.File)
				}
				if candAbs == absPath {
					continue // defined in this same file — not a cross-file handoff
				}
				if !seen[cand.ID] {
					seen[cand.ID] = true
					seeds = append(seeds, cand.ID)
				}
			}
		}
	}
	return seeds
}

// extractCallArgIdentifiers tokenizes text into the set of distinct
// identifier-shaped words that appear in a bare-call-argument syntactic
// position: immediately preceded by ',' or '(' and immediately followed by
// ')' or ',' (whitespace around the identifier is allowed and skipped). This
// directly encodes the shape of the pattern findIndirectSourceSeeds exists to
// catch — mux.HandleFunc(path, MyHandler), where MyHandler sits as a bare
// argument token — while excluding the two dominant false-positive shapes:
// dotted method/field access (obj.Get — 'Get' is preceded by '.', not ','/'('),
// and identifiers that only appear inside comments or string literals (text
// and comments are stripped before scanning; see stripCommentsAndStrings).
//
// One pass over the (comment/string-stripped) file, independent of how many
// method names are being checked against it — this is what keeps
// findIndirectSourceSeeds's cost roughly linear in total boundary-file size
// rather than quadratic in files × method names.
func extractCallArgIdentifiers(text string) map[string]bool {
	clean := stripCommentsAndStrings(text)
	idents := make(map[string]bool)
	n := len(clean)

	var lastNonSpace byte
	for i := 0; i < n; {
		c := clean[i]
		if isIdentByte(c) {
			start := i
			for i < n && isIdentByte(clean[i]) {
				i++
			}
			prev := lastNonSpace
			j := i
			for j < n && isSpaceByte(clean[j]) {
				j++
			}
			var next byte
			if j < n {
				next = clean[j]
			}
			if (prev == ',' || prev == '(') && (next == ')' || next == ',') {
				idents[string(clean[start:i])] = true
			}
			lastNonSpace = clean[i-1]
			continue
		}
		if !isSpaceByte(c) {
			lastNonSpace = c
		}
		i++
	}
	return idents
}

// stripCommentsAndStrings returns a copy of text with // and /* */ comment
// bodies and the contents of string/char/backtick literals blanked out (the
// delimiters themselves are dropped too), so extractCallArgIdentifiers never
// matches an identifier that only appears inside a comment or a string
// literal. This is a lightweight, single-pass scan — not a full lexer for
// Go/Java — good enough to avoid the obvious false-positive cases without
// taking on multi-language tokenizer complexity for what remains an advisory
// heuristic.
func stripCommentsAndStrings(text string) []byte {
	out := make([]byte, 0, len(text))
	n := len(text)
	for i := 0; i < n; {
		c := text[i]
		switch {
		case c == '/' && i+1 < n && text[i+1] == '/':
			for i < n && text[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && text[i+1] == '*':
			i += 2
			for i+1 < n && !(text[i] == '*' && text[i+1] == '/') {
				i++
			}
			i += 2
			if i > n {
				i = n
			}
		case c == '"' || c == '\'' || c == '`':
			quote := c
			i++
			for i < n && text[i] != quote {
				if quote != '`' && text[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			i++ // skip closing quote (or run past EOF on an unterminated literal)
		default:
			out = append(out, c)
			i++
		}
	}
	return out
}

func isIdentByte(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// ── Dynamic-dispatch advisory ────────────────────────────────────────────────
//
// findIndirectSourceSeeds (above) recovers the case where a handler is
// registered by function VALUE but its name still appears literally as text
// in the boundary file (mux.HandleFunc(path, MyHandler)). It cannot recover
// the case where the target method name is never spelled out anywhere —
// e.g. resolved through reflection (reflect.ValueOf(x).MethodByName(computed))
// or a runtime string-keyed dispatch table built from a computed key. That
// class is out of reach for this cost tier: the underlying CPG wrapper
// (internal/shared/cpg_engine's NodeType/EdgeType enums) has no
// reflection/dynamic-call concept to query in the first place, so there is
// no static structure here to resolve — only text to notice.
//
// dynamicDispatchAdvisories does not attempt resolution. It is a bounded,
// flag-only detector: it looks for reflection/dynamic-dispatch call syntax
// textually inside a file ALREADY classified BoundarySource (same bounded
// scope as findIndirectSourceSeeds — never a whole-codebase scan), and only
// raises an advisory when that syntax appears reasonably close to what looks
// like framework registration/routing usage in the same file, to keep this
// from firing on a boundary file that merely happens to use reflection for
// something unrelated to routing elsewhere. The result is a human-readable
// "go look at this" hint, structured like the rest of this package's
// annotation-style checks (see isAuthMethod in targeting.go), not a new
// finding and not a resolved call edge.
//
// Scope decision: Go and Java only for v1. Python's closest analog —
// getattr(obj, computed_name) — is far noisier than reflect.MethodByName or
// Method.invoke because getattr is also the idiomatic way to do ordinary,
// unrelated attribute access throughout Python code, so a proximity-only
// filter would produce too many false positives to be a useful advisory;
// left out rather than shipped noisy.
var dynamicDispatchPatterns = map[string][]string{
	".go":   {"reflect.ValueOf(", ".MethodByName(", "reflect.Value.Call(", "reflect.Method"},
	".java": {".getMethod(", ".invoke(", "Method.invoke", "Class.forName("},
}

// registrationMarkers are lightweight textual signals that a line looks like
// framework routing/registration usage, derived from the same framework
// families sourcePkgPrefixes (import_boundary.go) already recognizes for
// BoundarySource classification. sourcePkgPrefixes itself holds import path
// strings ("net/http", "org.springframework.web", …), which typically appear
// only once at the top of a file and not again at the call site doing the
// actual registration — so it can't be reused verbatim as a per-line
// proximity signal. These markers are the call-site syntax those same
// framework families use in practice, kept intentionally small since this is
// advisory noise-reduction, not a second classification pass.
var registrationMarkers = map[string][]string{
	".go": {
		"HandleFunc", ".Handle(", ".GET(", ".POST(", ".PUT(", ".DELETE(",
		"http.", "gin.", "echo.", "fiber.", "mux.", "httprouter.", "chi.", "fasthttp.",
	},
	".java": {
		"@RequestMapping", "@GetMapping", "@PostMapping", "@PutMapping", "@DeleteMapping",
		"@Path(", "@Route", ".get(", ".post(",
	},
}

// dynamicDispatchProximityLines bounds how "near" a reflection/dynamic-
// dispatch pattern must be to a registration-shaped line to be flagged,
// keeping the advisory scoped to plausibly-related code rather than any
// reflection usage anywhere in a large boundary file.
const dynamicDispatchProximityLines = 20

// findDynamicDispatchAdvisories scans files already classified BoundarySource
// for reflection/dynamic-dispatch syntax near routing-shaped usage, and
// returns one human-readable advisory string per hit: "possible dynamic
// dispatch near boundary file X, function Y — manual review recommended for
// indirect handler registration". It never resolves what the dynamic call
// actually targets and never mutates seeds/surfaces — it is purely advisory,
// surfaced the same way Pipeline.alerts surfaces other non-finding
// degradation conditions.
func findDynamicDispatchAdvisories(fileClasses map[string]FileClass) []string {
	var advisories []string

	for absPath, fc := range fileClasses {
		if fc.Bound&BoundarySource == 0 {
			continue
		}
		ext := strings.ToLower(filepath.Ext(absPath))
		dynPatterns := dynamicDispatchPatterns[ext]
		if len(dynPatterns) == 0 {
			continue
		}
		regMarkers := registrationMarkers[ext]
		if len(regMarkers) == 0 {
			continue
		}
		content, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		lines := strings.Split(string(content), "\n")

		var regLineIdx []int
		for i, line := range lines {
			if containsAny(line, regMarkers) {
				regLineIdx = append(regLineIdx, i)
			}
		}
		if len(regLineIdx) == 0 {
			continue // no registration-shaped usage anywhere in this file
		}

		flaggedLines := make(map[int]bool)
		for i, line := range lines {
			if !containsAny(line, dynPatterns) {
				continue
			}
			if flaggedLines[i] {
				continue
			}
			if !nearAny(i, regLineIdx, dynamicDispatchProximityLines) {
				continue
			}
			flaggedLines[i] = true
			fn := enclosingFunctionName(lines, i, ext)
			advisories = append(advisories, fmt.Sprintf(
				"possible dynamic dispatch near boundary file %s, function %s (line %s) — manual review recommended for indirect handler registration",
				absPath, fn, strconv.Itoa(i+1),
			))
		}
	}
	return advisories
}

// containsAny reports whether line contains any of patterns as a substring.
func containsAny(line string, patterns []string) bool {
	for _, p := range patterns {
		if strings.Contains(line, p) {
			return true
		}
	}
	return false
}

// nearAny reports whether idx is within window lines of any value in idxs.
func nearAny(idx int, idxs []int, window int) bool {
	for _, other := range idxs {
		d := idx - other
		if d < 0 {
			d = -d
		}
		if d <= window {
			return true
		}
	}
	return false
}

// enclosingFunctionName does a best-effort backward text scan from line idx
// for the nearest Go "func " or Java method-signature-shaped line, purely to
// make the advisory message actionable ("go look at function Y") — never
// used for anything structural. Falls back to "<unknown>" if none is found
// within a short backward window.
func enclosingFunctionName(lines []string, idx int, ext string) string {
	const backwardWindow = 200
	limit := max(idx-backwardWindow, 0)
	for i := idx; i >= limit; i-- {
		line := strings.TrimSpace(lines[i])
		switch ext {
		case ".go":
			if strings.HasPrefix(line, "func ") {
				if name := extractGoFuncName(line); name != "" {
					return name
				}
			}
		case ".java":
			if name := extractJavaMethodName(line); name != "" {
				return name
			}
		}
	}
	return "<unknown>"
}

// extractGoFuncName pulls the function/method name out of a "func " line,
// e.g. "func Serve() {" -> "Serve", "func (s *Server) Serve() {" -> "Serve".
func extractGoFuncName(line string) string {
	rest := strings.TrimPrefix(line, "func ")
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "(") {
		// method receiver — skip past ") " to the method name.
		if close := strings.Index(rest, ")"); close >= 0 {
			rest = strings.TrimSpace(rest[close+1:])
		}
	}
	if paren := strings.Index(rest, "("); paren > 0 {
		return strings.TrimSpace(rest[:paren])
	}
	return ""
}

// extractJavaMethodName does a shallow, textual best-effort match for a
// method declaration line (visibility modifier + return type + name + '(').
// Deliberately conservative — misses are acceptable since this only feeds an
// advisory message, not detection logic.
func extractJavaMethodName(line string) string {
	if !strings.Contains(line, "(") {
		return ""
	}
	if !strings.Contains(line, "public ") &&
		!strings.Contains(line, "private ") &&
		!strings.Contains(line, "protected ") &&
		!strings.Contains(line, "static ") {
		return ""
	}
	paren := strings.Index(line, "(")
	head := strings.TrimSpace(line[:paren])
	fields := strings.Fields(head)
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}
