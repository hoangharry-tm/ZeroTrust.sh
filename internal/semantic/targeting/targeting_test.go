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
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hoangharry-tm/zerotrust/internal/shared/config"
	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
	"github.com/hoangharry-tm/zerotrust/pkg/util"
)

// ── mock graph ───────────────────────────────────────────────────────────────

type mockGraph struct {
	nodes   []cpg.Node
	edges   []cpg.Edge
	callees map[string][]cpg.Node
	callers map[string][]cpg.Node
}

func (m *mockGraph) QueryNodes(nt cpg.NodeType) ([]cpg.Node, error) {
	var out []cpg.Node
	for _, n := range m.nodes {
		if n.Type == nt {
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *mockGraph) QueryNodesByFile(relPath string, nt cpg.NodeType) ([]cpg.Node, error) {
	var out []cpg.Node
	for _, n := range m.nodes {
		if n.File == relPath && n.Type == nt {
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *mockGraph) QueryEdges(fromID, toID string) ([]cpg.Edge, error) {
	var out []cpg.Edge
	for _, e := range m.edges {
		fromMatch := fromID == "" || e.FromID == fromID
		toMatch := toID == "" || e.ToID == toID
		if fromMatch && toMatch {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *mockGraph) GetCallGraph() (cpg.CallGraph, error) {
	cg := make(cpg.CallGraph)
	for id, callees := range m.callees {
		for _, c := range callees {
			cg[id] = append(cg[id], c.ID)
		}
	}
	return cg, nil
}

func (m *mockGraph) GetCallers(id string) ([]cpg.Node, error) { return m.callers[id], nil }
func (m *mockGraph) GetCallees(id string) ([]cpg.Node, error) { return m.callees[id], nil }
func (m *mockGraph) GetNeighboursAtDepth(_ string, _ int) ([]cpg.Node, error) { return nil, nil }
func (m *mockGraph) TaintPaths(_ []cpg.TaintSource, _ []cpg.TaintSink) ([]cpg.TaintPath, error) {
	return nil, nil
}
func (m *mockGraph) ProjectWideTaintPaths(_ []string, _ string) ([]cpg.TaintPath, error) {
	return nil, nil
}
func (m *mockGraph) PreFlaggedSinks() ([]cpg.TaintSink, error) { return nil, nil }
func (m *mockGraph) GetParameters(_ string) ([]cpg.Node, error)      { return nil, nil }

// helpers

func method(id, name, file string) cpg.Node {
	return cpg.Node{ID: id, Type: cpg.NodeMethod, Name: name, File: file, Line: 10}
}

// writeTempFile creates path (relative to dir) with content.
func writeTempFile(t *testing.T, dir, rel, content string) string {
	t.Helper()
	abs := filepath.Join(dir, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(abs), 0o755))
	require.NoError(t, os.WriteFile(abs, []byte(content), 0o644))
	return abs
}

// ── T1: AnalyzeImports ───────────────────────────────────────────────────────

func TestAnalyzeImports_Java_SourceBoundary(t *testing.T) {
	dir := t.TempDir()
	writeTempFile(t, dir, "Controller.java", "import org.springframework.web.bind.annotation.RestController;\n")
	classes, err := AnalyzeImports(context.Background(), dir)
	require.NoError(t, err)
	key := filepath.Join(dir, "Controller.java")
	require.Contains(t, classes, key)
	assert.True(t, classes[key].Bound&BoundarySource != 0, "spring controller should be source boundary")
}

func TestAnalyzeImports_Python_SinkBoundary(t *testing.T) {
	dir := t.TempDir()
	writeTempFile(t, dir, "db.py", "import psycopg2\n")
	classes, err := AnalyzeImports(context.Background(), dir)
	require.NoError(t, err)
	key := filepath.Join(dir, "db.py")
	require.Contains(t, classes, key)
	assert.True(t, classes[key].Bound&BoundarySink != 0)
}

func TestAnalyzeImports_Go_AuthBoundary(t *testing.T) {
	dir := t.TempDir()
	writeTempFile(t, dir, "auth.go", `package auth
import "github.com/golang-jwt/jwt"
`)
	classes, err := AnalyzeImports(context.Background(), dir)
	require.NoError(t, err)
	key := filepath.Join(dir, "auth.go")
	require.Contains(t, classes, key)
	assert.True(t, classes[key].Bound&BoundaryAuth != 0)
}

func TestAnalyzeImports_MultiBoundary(t *testing.T) {
	dir := t.TempDir()
	// A controller that also talks to the DB directly — both Source and Sink.
	writeTempFile(t, dir, "handler.py", "from flask import request\nimport sqlalchemy\n")
	classes, err := AnalyzeImports(context.Background(), dir)
	require.NoError(t, err)
	key := filepath.Join(dir, "handler.py")
	require.Contains(t, classes, key)
	assert.True(t, classes[key].Bound&BoundarySource != 0)
	assert.True(t, classes[key].Bound&BoundarySink != 0)
}

func TestAnalyzeImports_NoImports(t *testing.T) {
	dir := t.TempDir()
	writeTempFile(t, dir, "util.go", `package util
func helper() {}
`)
	classes, err := AnalyzeImports(context.Background(), dir)
	require.NoError(t, err)
	assert.Empty(t, classes, "file with no recognised imports should not appear")
}

func TestAnalyzeImports_SkipsVendor(t *testing.T) {
	dir := t.TempDir()
	writeTempFile(t, dir, "vendor/spring/Handler.java", "import org.springframework.web.bind.annotation.RestController;\n")
	classes, err := AnalyzeImports(context.Background(), dir)
	require.NoError(t, err)
	assert.Empty(t, classes, "vendor directory must be skipped")
}

// ── T1b: classifyFile long-header gap ───────────────────────────────────────

// TestClassifyFile_KnownGap_LongHeaderPushesImportPastLineCap used to
// document a real gap: classifyFile only scanned the first maxImportLines
// (250) lines of a file via bufio.Scanner. A file with an unusually long
// preamble before its real import block — a large license header, a big
// generated-code comment banner, excessive blank lines — pushed the actual
// import statement past line 250, and the file was silently classified
// BoundaryNone. This was invisible to the whole downstream pipeline:
// Enrichment, Contracts, and Analysis never saw anything in that file at
// all — no error, no log warning of a partial/incomplete scan.
//
// Fixed by replacing the fixed line-count cap with a heuristic that skips
// blank/comment/header lines for free before the first import is seen, then
// allows a small lookahead once real code starts, backstopped by a 2000-line
// hard ceiling (import_boundary.go). Kept as a regression guard — if this
// starts failing, the gap has reopened.
func TestClassifyFile_KnownGap_LongHeaderPushesImportPastLineCap(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	for i := 1; i <= 260; i++ {
		sb.WriteString("// license header line ")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("\n")
	}
	sb.WriteString("package handler\n")
	sb.WriteString(`import "net/http"` + "\n")
	sb.WriteString("func Serve() {}\n")

	path := writeTempFile(t, dir, "handler.go", sb.String())

	got := classifyFile(path)
	// net/http is now also in sinkPkgPrefixes (CWE-918 SSRF coverage, added
	// during the Gitea CVE-2026-22874 benchmark) alongside its pre-existing
	// sourcePkgPrefixes entry — a real net/http import correctly yields both
	// tags now, not just BoundarySource.
	assert.Equal(t, BoundarySource|BoundarySink, got,
		"real net/http import on line 262 (past a naive 250-line cap) must still be found")
}

// TestClassifyFile_XormImport_TaggedSinkAndStorage is a regression test for a
// real gap found live during the Gitea CVE-2026-22874 benchmark: Gitea's own
// DB abstraction (models/db, models/webhook, etc.) is built on xorm.io/xorm,
// which this codebase's sinkPkgPrefixes/storagePkgPrefixes lists had zero
// coverage for — so files implementing Gitea's actual persistence layer never
// classified as BoundarySink or BoundaryStorage at all, regardless of how
// good the rest of the pipeline is. Confirms both tags now fire together,
// matching every other ORM already duplicated across both lists (gorm,
// ent, bun).
func TestClassifyFile_XormImport_TaggedSinkAndStorage(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "models/db/webhook.go", `package db
import "xorm.io/xorm"
func GetWebhookByID(x *xorm.Engine, id int64) {}
`)

	got := classifyFile(path)
	assert.Equal(t, BoundarySink|BoundaryStorage, got,
		"a real xorm.io/xorm import must be tagged both BoundarySink and BoundaryStorage")
}

// TestClassifyFile_NetHTTPImport_TaggedSink is a regression test for a real,
// previously-total gap found live during the Gitea CVE-2026-22874 benchmark:
// sinkPkgPrefixes[".go"] had zero network/SSRF coverage (DB/exec/filesystem
// only), so a function whose only dangerous behavior is an outbound HTTP
// request (e.g. services/webhook/deliver.go's webhookHTTPClient.Do(...) call
// into hostmatcher's allow-list, the real CWE-2026-22874 chain) could never
// be tagged BoundarySink at all — and backwardReachable, which gates every
// surface Targeting produces (primary and second-order alike), is built
// entirely from BoundarySink-tagged files. Confirms a real net/http import
// now tags BoundarySink, mirroring Contracts' own Go CWE-918 SinkAnchors.
func TestClassifyFile_NetHTTPImport_TaggedSink(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "services/webhook/deliver.go", `package webhook
import "net/http"
func Deliver(c *http.Client, req *http.Request) { c.Do(req) }
`)

	got := classifyFile(path)
	// net/http already tagged BoundarySource (HTTP handlers are sources) —
	// a file importing it correctly gets BOTH tags now: it can receive
	// external input AND make outbound calls, which is exactly the
	// Deliver/webhookHTTPClient.Do(...) shape this test models.
	assert.Equal(t, BoundarySource|BoundarySink, got,
		"a real net/http import must be tagged both BoundarySource and BoundarySink")
}

// ── T2: bfsForward / buildReverseCG ─────────────────────────────────────────

func TestBfsForward_Basic(t *testing.T) {
	cg := cpg.CallGraph{
		"a": {"b", "c"},
		"b": {"d"},
	}
	reached := bfsForward(cg, []string{"a"})
	assert.True(t, reached["a"])
	assert.True(t, reached["b"])
	assert.True(t, reached["c"])
	assert.True(t, reached["d"])
	assert.False(t, reached["x"])
}

func TestBfsForward_Cycle(t *testing.T) {
	cg := cpg.CallGraph{
		"a": {"b"},
		"b": {"a"},
	}
	reached := bfsForward(cg, []string{"a"})
	assert.True(t, reached["a"])
	assert.True(t, reached["b"])
}

func TestBfsForward_EmptySeeds(t *testing.T) {
	cg := cpg.CallGraph{"a": {"b"}}
	reached := bfsForward(cg, nil)
	assert.Empty(t, reached)
}

func TestBuildReverseCG(t *testing.T) {
	cg := cpg.CallGraph{
		"a": {"b", "c"},
		"b": {"c"},
	}
	rev := buildReverseCG(cg)
	assert.ElementsMatch(t, []string{"a"}, rev["b"])
	assert.ElementsMatch(t, []string{"a", "b"}, rev["c"])
	assert.Nil(t, rev["a"])
}

// ── T3: identifyIDOR ─────────────────────────────────────────────────────────

func TestIdentifyIDOR_DetectsCandidate(t *testing.T) {
	surfaces := map[string]Surface{
		"h1": {ID: "h1", FunctionName: "getResource", Kind: SurfaceExternalInput},
	}
	canReachAuth := map[string]bool{} // h1 cannot reach auth
	out := identifyIDOR(surfaces, canReachAuth)
	require.Len(t, out, 1)
	assert.True(t, out[0].IsIDORCandidate)
	assert.Equal(t, SurfaceIDORCandidate, out[0].Kind)
}

func TestIdentifyIDOR_ExcludesWhenAuthReachable(t *testing.T) {
	surfaces := map[string]Surface{
		"h2": {ID: "h2", FunctionName: "getResource", Kind: SurfaceExternalInput},
	}
	canReachAuth := map[string]bool{"h2": true}
	out := identifyIDOR(surfaces, canReachAuth)
	assert.Empty(t, out)
}

func TestIdentifyIDOR_ExcludesAuthBoundarySurfaces(t *testing.T) {
	surfaces := map[string]Surface{
		"h3": {ID: "h3", Kind: SurfaceAuthBoundary},
	}
	out := identifyIDOR(surfaces, map[string]bool{})
	assert.Empty(t, out)
}

// ── T4: Targeter.Run integration ─────────────────────────────────────────────

// buildRunFixture sets up a temp dir with source/sink/auth files and a mock
// graph whose METHOD nodes reference those files (relative paths).
func buildRunFixture(t *testing.T) (root string, g *mockGraph) {
	t.Helper()
	dir := t.TempDir()

	// Source boundary: Spring controller
	writeTempFile(t, dir, "api/UserController.java",
		"import org.springframework.web.bind.annotation.RestController;\n")
	// Sink boundary: repository
	writeTempFile(t, dir, "repo/UserRepo.java",
		"import org.springframework.data.jpa.repository.JpaRepository;\n")
	// Auth boundary: JWT util
	writeTempFile(t, dir, "auth/JwtUtil.java",
		"import io.jsonwebtoken.Jwts;\n")

	g = &mockGraph{
		nodes: []cpg.Node{
			method("ctrl1", "getResource", "api/UserController.java"),
			method("repo1", "findById", "repo/UserRepo.java"),
			method("auth1", "validateToken", "auth/JwtUtil.java"),
			method("svc1", "fetchRecord", "service/UserService.java"), // no boundary
		},
		callees: map[string][]cpg.Node{
			"ctrl1": {{ID: "svc1"}},
			"svc1":  {{ID: "repo1"}},
		},
	}
	return dir, g
}

func TestRun_SelectsSurfaces(t *testing.T) {
	root, g := buildRunFixture(t)
	tk := New(g, root)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)
	// ctrl1 → svc1 → repo1: ctrl1 and svc1 should be surfaces (on source→sink path)
	ids := make(map[string]bool)
	for _, s := range surfaces {
		ids[s.ID] = true
	}
	assert.True(t, ids["ctrl1"], "controller should be a surface")
	assert.True(t, ids["svc1"], "service (intermediate) should be a surface")
}

func TestRun_IDORWhenNoAuth(t *testing.T) {
	root, g := buildRunFixture(t)
	// Remove auth node's callee — auth1 is never called by ctrl1/svc1.
	tk := New(g, root)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)

	// ctrl1 and svc1 cannot reach auth1 — both should be IDOR candidates.
	for _, s := range surfaces {
		if s.ID == "ctrl1" || s.ID == "svc1" {
			assert.Equal(t, SurfaceIDORCandidate, s.Kind,
				"%s should be IDOR candidate (no auth on path)", s.ID)
		}
	}
}

func TestRun_AuthBoundaryWhenAuthReachable(t *testing.T) {
	root, g := buildRunFixture(t)
	// Wire svc1 → auth1 so that ctrl1 transitively reaches auth.
	g.callees["svc1"] = append(g.callees["svc1"], cpg.Node{ID: "auth1"})
	tk := New(g, root)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)

	for _, s := range surfaces {
		if s.ID == "ctrl1" || s.ID == "svc1" {
			assert.NotEqual(t, SurfaceIDORCandidate, s.Kind,
				"%s calls auth — should not be IDOR", s.ID)
		}
	}
}

func TestRun_IDORRankedFirst(t *testing.T) {
	root, g := buildRunFixture(t)
	tk := New(g, root)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, surfaces)
	assert.Equal(t, SurfaceIDORCandidate, surfaces[0].Kind, "IDOR must be first")
}

func TestRun_EmptyCPG(t *testing.T) {
	dir := t.TempDir()
	g := &mockGraph{}
	tk := New(g, dir)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)
	assert.Empty(t, surfaces)
}

func TestRun_SurfaceLinePopulated(t *testing.T) {
	root, g := buildRunFixture(t)
	tk := New(g, root)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, surfaces)
	for _, s := range surfaces {
		if s.ID == "ctrl1" || s.ID == "svc1" {
			if s.Line == 0 {
				t.Errorf("%s: expected Line > 0, got 0", s.ID)
			}
		}
	}
}

// ── T4b: indirect handler registration ──────────────────────────────────────
//
// This section used to be a recall canary documenting a known, unfixed gap;
// findIndirectSourceSeeds (indirect.go) now closes it, so the test below
// asserts the fixed behavior. Kept as a regression guard — if this starts
// failing, the gap has reopened.

// buildIndirectRegistrationFixture models a common real-world pattern this
// codebase already has one confirmed instance of at the *enrichment* layer
// (Grafana's logWrapper.Write, wired in via log.New(&logWrapper{...}, "", 0)
// — a function passed by reference/interface, not statically invoked):
// a framework-glue file imports the recognized boundary package and is
// therefore tagged BoundarySource, but the actual application handler is
// registered with the framework by function VALUE (e.g.
// mux.HandleFunc(path, MyHandler)) rather than being directly, statically
// called from the glue code Joern indexed. No call edge connects the
// source-tagged seed to the real entrypoint, so forward BFS from that seed
// alone would never reach it — findIndirectSourceSeeds rescues this by also
// scanning source-boundary files for bare identifier references to method
// names, not just direct calls.
func buildIndirectRegistrationFixture(t *testing.T) (root string, g *mockGraph) {
	t.Helper()
	dir := t.TempDir()

	// Only this file imports a recognized source-boundary package.
	writeTempFile(t, dir, "web/wrapper.go", `package web
import "net/http"
func Serve() {
	http.HandleFunc("/profile", GetUserProfile)
}
`)
	// The real handler never imports net/http directly — it takes a custom
	// context type instead — so its own file classifies as BoundaryNone.
	writeTempFile(t, dir, "web/handler.go", `package web
func GetUserProfile() {}
`)
	writeTempFile(t, dir, "service/lookup.go", `package service
func LookupProfile() {}
`)
	// os/exec is sink-only, not storage-tagged (unlike database/sql/gorm/
	// mongo/redis) — deliberately avoids also tripping DetectSecondOrder's
	// independent storage-reachability path, which would rescue these
	// surfaces for an unrelated reason and mask the gap this test targets.
	writeTempFile(t, dir, "repo/store.go", `package repo
import "os/exec"
func FindByID() {}
`)

	g = &mockGraph{
		nodes: []cpg.Node{
			method("wrapperServe", "Serve", "web/wrapper.go"),
			method("getUserProfile", "GetUserProfile", "web/handler.go"),
			method("lookupProfile", "LookupProfile", "service/lookup.go"),
			method("findByID", "FindByID", "repo/store.go"),
		},
		callees: map[string][]cpg.Node{
			// wrapperServe has NO callee edge to getUserProfile — this is
			// the crux: the framework registers the handler by value
			// (http.HandleFunc("/profile", GetUserProfile) above), so no
			// static call edge exists in the CPG. getUserProfile is only
			// discoverable because its name is referenced as an identifier
			// inside a source-boundary file, which findIndirectSourceSeeds
			// picks up. getUserProfile's own call chain (which does reach
			// the sink) is otherwise intact.
			"getUserProfile": {{ID: "lookupProfile"}},
			"lookupProfile":  {{ID: "findByID"}},
		},
	}
	return dir, g
}

// TestRun_IndirectHandlerRegistrationDetected is a regression guard for a
// real gap that used to make a genuine source→sink surface disappear
// entirely — not down-ranked, not flagged inconclusive, just absent —
// whenever the only path from a source-tagged seed to it was a
// function-value registration (mux.HandleFunc(path, MyHandler)-style)
// rather than a direct, statically-visible call edge. Fixed by
// findIndirectSourceSeeds: a method referenced by name (not necessarily
// called) inside a source-boundary file is now also treated as a source
// seed. This was Targeting's single highest-leverage known gap — a miss
// here means Enrichment, Contracts, and Analysis never see the surface at
// all, regardless of how good those stages are.
func TestRun_IndirectHandlerRegistrationDetected(t *testing.T) {
	root, g := buildIndirectRegistrationFixture(t)
	tk := New(g, root)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)

	ids := make(map[string]bool)
	for _, s := range surfaces {
		ids[s.ID] = true
	}

	assert.True(t, ids["getUserProfile"],
		"real entrypoint reachable only via indirect (function-value) registration must be selected as a surface")
	assert.True(t, ids["lookupProfile"],
		"intermediate business logic on the same source→sink path must also be selected")
}

// TestRun_IndirectHandlerRegistration_IgnoresNonCallArgumentMentions proves
// the precision fix on top of findIndirectSourceSeeds: a source-boundary file
// can contain BOTH a genuine call-argument-shaped handler reference (still
// must seed) AND an incidental, non-call-argument mention of a different
// method sharing a short, common name (must NOT seed).
//
// Under the old "identifier appears anywhere in the file" behavior, the bare
// token "Get" in the dotted access "obj.Get" and inside a "// Run later"
// comment would both satisfy idents["Get"]/idents["Run"] and pull in
// unrelated methods named Get/Run as source seeds — pure false positives,
// since neither occurrence is a function-value handler registration. The
// fixed extractCallArgIdentifiers only counts an identifier that sits in a
// bare call-argument position (preceded by ',' or '(', followed by ')' or
// ','), so "obj.Get" (preceded by '.') and the comment mention (stripped
// entirely) no longer match.
func TestRun_IndirectHandlerRegistration_IgnoresNonCallArgumentMentions(t *testing.T) {
	dir := t.TempDir()

	// The genuine call-argument-shaped registration (must still seed
	// GetUserProfile), plus:
	//   - a dotted method/field access "obj.Get()" that incidentally
	//     contains the bare token "Get" right after a '.', not a ',' or '('
	//   - a comment mentioning "Run", which must be stripped before scanning
	// Both Get and Run are otherwise real, unrelated methods declared
	// elsewhere below, so if the old "appears anywhere" behavior were still
	// in effect, they would incorrectly show up as seeds too.
	writeTempFile(t, dir, "web/wrapper.go", `package web
import "net/http"
type obj struct{}
func (o obj) Get() string { return "" }
func Serve() {
	http.HandleFunc("/profile", GetUserProfile)
	o := obj{}
	_ = o.Get()
	// Run cleanup later, unrelated to routing.
}
`)
	writeTempFile(t, dir, "web/handler.go", `package web
func GetUserProfile() {}
`)
	// Unrelated methods that happen to share a name mentioned incidentally
	// (but never in call-argument position) inside the boundary file above.
	writeTempFile(t, dir, "other/get.go", `package other
func Get() {}
`)
	writeTempFile(t, dir, "other/run.go", `package other
func Run() {}
`)
	// Sink boundary so getUserProfile's chain has somewhere to reach — mirrors
	// buildIndirectRegistrationFixture's repo/store.go.
	writeTempFile(t, dir, "repo/store.go", `package repo
import "os/exec"
func FindByID() {}
`)

	g := &mockGraph{
		nodes: []cpg.Node{
			method("wrapperServe", "Serve", "web/wrapper.go"),
			method("getUserProfile", "GetUserProfile", "web/handler.go"),
			method("otherGet", "Get", "other/get.go"),
			method("otherRun", "Run", "other/run.go"),
			method("findByID", "FindByID", "repo/store.go"),
		},
		callees: map[string][]cpg.Node{
			"getUserProfile": {{ID: "findByID"}},
		},
	}

	tk := New(g, dir)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)

	ids := make(map[string]bool)
	for _, s := range surfaces {
		ids[s.ID] = true
	}

	assert.True(t, ids["getUserProfile"],
		"genuine call-argument-shaped handler reference must still be selected as a surface")
	assert.False(t, ids["otherGet"],
		"dotted access obj.Get() must NOT pull in the unrelated Get method as a seed")
	assert.False(t, ids["otherRun"],
		"a comment mentioning Run must NOT pull in the unrelated Run method as a seed")
}

// ── Dynamic-dispatch advisory ────────────────────────────────────────────────

// TestFindDynamicDispatchAdvisories_ReflectionNearRegistration proves the
// core positive case: a BoundarySource file whose registration code resolves
// the handler via reflect.ValueOf(...).MethodByName(...) — a fully dynamic
// dispatch findIndirectSourceSeeds cannot rescue because no method name is
// spelled out anywhere in the file — produces an advisory.
func TestFindDynamicDispatchAdvisories_ReflectionNearRegistration(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "web/dynamic.go", `package web
import (
	"net/http"
	"reflect"
)
func Serve(handlerName string) {
	http.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		m := reflect.ValueOf(handlers{}).MethodByName(handlerName)
		m.Call(nil)
	})
}
`)
	fileClasses := map[string]FileClass{
		path: {Path: path, Bound: BoundarySource},
	}
	advisories := findDynamicDispatchAdvisories(fileClasses)
	require.Len(t, advisories, 1)
	assert.Contains(t, advisories[0], "dynamic.go")
	assert.Contains(t, advisories[0], "manual review recommended")
}

// TestFindDynamicDispatchAdvisories_NoDynamicDispatch proves the negative
// case: an ordinary BoundarySource file with no reflection/dynamic-dispatch
// syntax at all produces no advisory.
func TestFindDynamicDispatchAdvisories_NoDynamicDispatch(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "web/plain.go", `package web
import "net/http"
func Serve() {
	http.HandleFunc("/profile", GetUserProfile)
}
func GetUserProfile(w http.ResponseWriter, r *http.Request) {}
`)
	fileClasses := map[string]FileClass{
		path: {Path: path, Bound: BoundarySource},
	}
	advisories := findDynamicDispatchAdvisories(fileClasses)
	assert.Empty(t, advisories)
}

// TestFindDynamicDispatchAdvisories_UnrelatedReflectionFarFromRegistration
// confirms the bounded-scope/proximity design actually reduces noise: a
// BoundarySource file uses reflection somewhere clearly unrelated to routing
// (a deep, unrelated utility function far from any registration-shaped
// code), so no advisory should fire even though the file does import net/http
// and does contain reflection syntax.
func TestFindDynamicDispatchAdvisories_UnrelatedReflectionFarFromRegistration(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	sb.WriteString("package web\n")
	sb.WriteString("import \"net/http\"\n")
	sb.WriteString("import \"reflect\"\n")
	sb.WriteString("func Serve() {\n\thttp.HandleFunc(\"/profile\", GetUserProfile)\n}\n")
	sb.WriteString("func GetUserProfile(w http.ResponseWriter, r *http.Request) {}\n")
	// Pad with filler lines to push the unrelated reflection usage well
	// outside dynamicDispatchProximityLines of the registration line above.
	for i := 0; i < 200; i++ {
		sb.WriteString("// filler\n")
	}
	sb.WriteString("func DeepCopy(v interface{}) interface{} {\n")
	sb.WriteString("\trv := reflect.ValueOf(v)\n")
	sb.WriteString("\treturn rv.Interface()\n")
	sb.WriteString("}\n")
	path := writeTempFile(t, dir, "util/deepcopy.go", sb.String())
	fileClasses := map[string]FileClass{
		path: {Path: path, Bound: BoundarySource},
	}
	advisories := findDynamicDispatchAdvisories(fileClasses)
	assert.Empty(t, advisories, "reflection far from any registration-shaped code must not be flagged")
}

// ── T5: AutoFlagCVESurfaces ──────────────────────────────────────────────────

func TestAutoFlagCVESurfaces_Block(t *testing.T) {
	s := Surface{HasCVEMatch: true, CVSSScore: 9.0}
	flagged, rem := AutoFlagCVESurfaces([]Surface{s}, config.Default())
	require.Len(t, flagged, 1)
	assert.Empty(t, rem)
	assert.InEpsilon(t, 0.95, flagged[0].ConfidenceScore, 1e-6)
}

func TestAutoFlagCVESurfaces_HighBoundary(t *testing.T) {
	s89 := Surface{HasCVEMatch: true, CVSSScore: 8.9}
	s90 := Surface{HasCVEMatch: true, CVSSScore: 9.0}
	f89, _ := AutoFlagCVESurfaces([]Surface{s89}, config.Default())
	f90, _ := AutoFlagCVESurfaces([]Surface{s90}, config.Default())
	assert.InEpsilon(t, 0.82, f89[0].ConfidenceScore, 1e-6)
	assert.InEpsilon(t, 0.95, f90[0].ConfidenceScore, 1e-6)
}

func TestAutoFlagCVESurfaces_MissingCVSSDefaultsToFive(t *testing.T) {
	s := Surface{HasCVEMatch: true, CVSSScore: 0}
	flagged, _ := AutoFlagCVESurfaces([]Surface{s}, config.Default())
	require.Len(t, flagged, 1)
	assert.InEpsilon(t, 0.68, flagged[0].ConfidenceScore, 1e-6)
}

func TestAutoFlagCVESurfaces_NoCVEMatch(t *testing.T) {
	s := Surface{HasCVEMatch: false, CVSSScore: 9.0}
	flagged, rem := AutoFlagCVESurfaces([]Surface{s}, config.Default())
	assert.Empty(t, flagged)
	require.Len(t, rem, 1)
}

func TestAutoFlagCVESurfaces_BelowThreshold(t *testing.T) {
	s := Surface{HasCVEMatch: true, CVSSScore: 3.9}
	flagged, rem := AutoFlagCVESurfaces([]Surface{s}, config.Default())
	assert.Empty(t, flagged)
	require.Len(t, rem, 1)
}

// ── T6: CallGraphDepth helper ────────────────────────────────────────────────

func TestCallGraphDepth_Reachable(t *testing.T) {
	cg := CallGraph{"root": {"child"}, "child": {}}
	assert.Equal(t, 0, cg.CallGraphDepth("child"))
}

func TestCallGraphDepth_Unreachable(t *testing.T) {
	cg := CallGraph{"root": {"child"}}
	assert.Equal(t, -1, cg.CallGraphDepth("orphan"))
}

// ── T6b: isTestFile filter ───────────────────────────────────────────────────

// TestIsTestFile_ExcludesConventionalTestPaths is a regression test for a
// real gap found live: pipeline's filterTestFiles only ever applied to the
// incremental (explicit changed-file-list) scan path. A whole-directory
// first scan builds its CPG via Joern's own importCode(inputPath=<dir>),
// which recursively includes every file regardless of any Go-side file
// list — so test files reached targeting and burned real triage/B5 LLM
// calls on non-production code, on every scan this session (all of which
// used this exact whole-directory pattern). Filtering at surface-seed
// selection over CPG method nodes — this function's call site in Run —
// applies no matter how the CPG was built.
func TestIsTestFile_ExcludesConventionalTestPaths(t *testing.T) {
	cases := []struct {
		file string
		want bool
	}{
		{"pkg/api/plugins.go", false},
		{"pkg/api/plugins_test.go", true},
		{"pkg/api/pluginproxy/pluginproxy_test.go", true},
		{"src/main/java/FooService.java", false},
		{"src/test/java/FooServiceTest.java", true},
		{"utils.py", false},
		{"test_utils.py", true},
		{"components/Button.tsx", false},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			if got := util.IsTestFile(tc.file); got != tc.want {
				t.Errorf("util.IsTestFile(%q) = %v, want %v", tc.file, got, tc.want)
			}
		})
	}
}

// ── T7: isAuthMethod filter ─────────────────────────────────────────────────

func TestIsAuthMethod_AuthNamePasses(t *testing.T) {
	// Methods with auth-related names must be classified as auth methods.
	root := t.TempDir()
	writeTempFile(t, root, "auth.go", `package auth
import "github.com/golang-jwt/jwt"
`)
	authNames := []string{"validateToken", "loginUser", "authenticateRequest", "checkAuth"}
	for _, name := range authNames {
		m := method("m1", name, filepath.Join(root, "auth.go"))
		if !isAuthMethod(m, root, map[string][]byte{}) {
			t.Errorf("isAuthMethod(%q) should be true", name)
		}
	}
}

func TestIsAuthMethod_NonAuthNameFiltered(t *testing.T) {
	// Methods with non-auth names must NOT pass isAuthMethod.
	root := t.TempDir()
	writeTempFile(t, root, "auth.go", `package auth
import "io.jsonwebtoken.Jwts"
`)
	nonAuthNames := []string{"trackProgress", "beforeBodyWrite", "follow", "toString", "getMetaData"}
	for _, name := range nonAuthNames {
		m := method("m1", name, filepath.Join(root, "auth.go"))
		if isAuthMethod(m, root, map[string][]byte{}) {
			t.Errorf("isAuthMethod(%q) should be false", name)
		}
	}
}

func TestIsAuthMethod_AnnotationDetected(t *testing.T) {
	// Methods with @PreAuthorize annotation within ±5 lines must pass.
	root := t.TempDir()
	content := `package com.example
import org.springframework.security.access.prepost.PreAuthorize;
// some comment
@PreAuthorize("hasRole('ADMIN')")
public String adminOnly() { return "ok"; }
`
	f := writeTempFile(t, root, "AdminController.java", content)
	m := cpg.Node{ID: "admin", Name: "adminOnly", File: f, Line: 5, Type: cpg.NodeMethod}
	if !isAuthMethod(m, root, map[string][]byte{}) {
		t.Error("adminOnly with @PreAuthorize annotation should be auth method")
	}
}

func TestIsAuthMethod_FallbackOnNoMatch(t *testing.T) {
	// When no method in an auth file matches by name or annotation, the
	// Run() function should fall back to file-level classification.
	// This test verifies the fallback path by creating a scenario where
	// a non-auth-named method in an auth file is still reachable.
	dir := t.TempDir()

	// Source boundary file
	writeTempFile(t, dir, "api/Controller.java",
		"import org.springframework.web.bind.annotation.RestController;\n")
	// Sink boundary file
	writeTempFile(t, dir, "repo/Repo.java",
		"import org.springframework.data.jpa.repository.JpaRepository;\n")
	// Auth boundary file with NO auth-named method
	writeTempFile(t, dir, "auth/SecurityConfig.java",
		"import io.jsonwebtoken.Jwts;\n")

	g := &mockGraph{
		nodes: []cpg.Node{
			method("ctrl1", "handleRequest", "api/Controller.java"),
			method("repo1", "findById", "repo/Repo.java"),
			// Non-auth-named method in auth file
			method("sec1", "beforeBodyWrite", "auth/SecurityConfig.java"),
		},
		callees: map[string][]cpg.Node{
			"ctrl1": {{ID: "sec1"}},
			"sec1":  {{ID: "repo1"}},
		},
	}
	tk := New(g, dir)
	surfaces, err := tk.Run(context.Background())
	require.NoError(t, err)

	// With no matching auth method, fallback kicks in → beforeBodyWrite
	// gets auth-boundary reachability → it becomes auth_boundary.
	found := false
	for _, s := range surfaces {
		if s.ID == "sec1" {
			found = true
			// With fallback, beforeBodyWrite should be auth_boundary
			assert.Equal(t, SurfaceAuthBoundary, s.Kind,
				"beforeBodyWrite should be auth_boundary via fallback")
		}
	}
	assert.True(t, found, "beforeBodyWrite must be a surface")
}

// ── T8: DetectSecondOrder ───────────────────────────────────────────────────

func TestDetectSecondOrder_StorageInjection(t *testing.T) {
	// Scenario: req1 writes user input to DB; req2 reads it and outputs to response.
	// Graph: source1 → storage1 → sink1
	cg := cpg.CallGraph{
		"source1":  {"storage1"},   // external input calls storage
		"storage1": {"sink1"},      // storage method calls sink
		"sink1":    {},             // sink has no further calls
	}

	// Use absolute paths so they match fileClass keys.
	absAPI := "/project/controllers/api.java"
	absDB := "/project/db/repository.java"
	absIO := "/project/io/output.java"

	methods := []cpg.Node{
		{ID: "source1", Type: cpg.NodeMethod, Name: "handleRequest", File: absAPI},
		{ID: "storage1", Type: cpg.NodeMethod, Name: "save", File: absDB},
		{ID: "sink1", Type: cpg.NodeMethod, Name: "writeResponse", File: absIO},
	}

	fileClass := map[string]FileClass{
		absAPI: {Path: absAPI, Bound: BoundarySource},
		absDB:  {Path: absDB, Bound: BoundaryStorage},
		absIO:  {Path: absIO, Bound: BoundarySink},
	}

	sourceReachable := map[string]bool{
		"source1":  true,
		"storage1": true,
		"sink1":    true,
	}

	backwardReachable := map[string]bool{
		"source1":  true,
		"storage1": true,
		"sink1":    true,
	}

	reverseCG := buildReverseCG(cg)
	surfaces := DetectSecondOrder(cg, reverseCG, methods, fileClass, sourceReachable, backwardReachable, "")

	// storage1 should be detected as second-order (reads from storage → sink).
	found := false
	for _, s := range surfaces {
		if s.ID == "storage1" && s.IsSecondOrder {
			found = true
			break
		}
	}
	assert.True(t, found, "storage method should be detected as second-order source")
}

func TestDetectSecondOrder_NoStorageBoundary(t *testing.T) {
	// No storage-boundary files: should return empty.
	cg := cpg.CallGraph{
		"a": {"b"},
		"b": {},
	}

	methods := []cpg.Node{
		method("a", "handleRequest", "api.java"),
		method("b", "sink", "output.java"),
	}

	fileClass := map[string]FileClass{
		"api.java":    {Path: "api.java", Bound: BoundarySource},
		"output.java": {Path: "output.java", Bound: BoundarySink},
	}

	sourceReachable := map[string]bool{"a": true, "b": true}
	backwardReachable := map[string]bool{"a": true, "b": true}

	reverseCG := buildReverseCG(cg)
	surfaces := DetectSecondOrder(cg, reverseCG, methods, fileClass, sourceReachable, backwardReachable, "")
	assert.Empty(t, surfaces, "no storage boundary should yield no second-order surfaces")
}
