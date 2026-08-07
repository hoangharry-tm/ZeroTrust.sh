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

// Package targeting implements Reasoning Tier 1 surface selection.
//
// Surface selection is based on import-boundary analysis + call graph
// reachability. The only patterns matched against source text are package
// import prefixes (~40 entries, stable across framework versions and custom
// wrapper libraries) and — since findIndirectSourceSeeds — bare identifier
// references to method names inside an already source-boundary-tagged file,
// used only to recover function-value handler registrations the call graph
// has no edge for (see indirect.go). Method names are never matched against
// the whole codebase, only within files the import-prefix scan already
// classified as a boundary.
//
// Algorithm:
//  1. Walk source files, classify each by imported package category
//     (Source / Sink / Auth boundary) — pure Go, no Joern.
//  2. Tag METHOD nodes by their containing file's boundary class.
//  3. Forward BFS from source-boundary seeds, plus any method referenced by
//     name (not necessarily called) inside a source-boundary file.
//     Backward BFS (reverse call graph) from sink-boundary seeds.
//     Intersection = functions on a path from external input to a privileged sink.
//  4. IDOR candidates: surfaces that cannot transitively reach any auth-boundary
//     function before reaching the sink.
//
// Design reference: BolaRay (CCS 2024) for zero-trust resource ID model.
package targeting

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hoangharry-tm/zerotrust/internal/shared/config"
	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
	"github.com/hoangharry-tm/zerotrust/pkg/util"
)

// SurfaceKind classifies why a surface was selected.
type SurfaceKind string

const (
	//nolint:revive
	SurfaceExternalInput SurfaceKind = "external_input"
	SurfaceAuthBoundary  SurfaceKind = "auth_boundary"
	SurfaceIDORCandidate SurfaceKind = "idor_candidate"
	SurfaceDangerousSink SurfaceKind = "dangerous_sink"
)

// Surface is a code location selected for deeper analysis.
type Surface struct {
	ID              string
	File            string
	FunctionName    string
	Line            int
	NodeType        cpg.NodeType
	Kind            SurfaceKind
	CallGraphDepth  int
	IsIDORCandidate bool
	IsSecondOrder   bool
	CVSSScore       float64
	HasCVEMatch     bool
	ConfidenceScore float64
}

// CallGraph maps each function node ID to the IDs of functions it directly calls.
type CallGraph map[string][]string

// CallGraphDepth returns 0 if id is in the call graph, -1 if not.
func (cg CallGraph) CallGraphDepth(id string) int {
	if _, ok := cg[id]; ok {
		return 0
	}
	return -1
}

// Targeter selects analysis surfaces from the CPG using import-boundary
// analysis and call graph reachability.
type Targeter struct {
	graph     cpg.Graph
	callGraph cpg.CallGraph
	root      string // absolute path to project root; used by AnalyzeImports

	mu        sync.Mutex
	fileClass map[string]FileClass // populated by PrewarmImportBoundaries or Run's Phase 1

	// advisories holds non-finding, human-review hints surfaced during the
	// most recent Run call (e.g. possible reflection-based dynamic dispatch
	// near a route-registration-shaped boundary file — see
	// findDynamicDispatchAdvisories in indirect.go). Mirrors how
	// Pipeline.alerts surfaces other degradation/advisory conditions:
	// logged and readable by the caller, never rendered as a finding.
	advisories []string
}

// Advisories returns the advisory messages produced by the most recent Run
// call. Not a finding and not part of the surface list — purely a hint for
// manual review of patterns this package's heuristics cannot resolve
// (e.g. reflection-based dynamic dispatch near boundary code).
func (t *Targeter) Advisories() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.advisories
}

// New returns a Targeter. root is the absolute path to the project root,
// used for the import boundary walk.
func New(graph cpg.Graph, root string) *Targeter {
	return &Targeter{graph: graph, root: root}
}

// PrewarmImportBoundaries computes Run's Phase 1 (import-boundary
// classification) ahead of time. It has no CPG dependency, unlike Run's later
// phases (call graph fetch, METHOD node query) — so callers can run it
// concurrently with CPG build / Deterministic-path work instead of waiting
// for CPG readiness before starting it. Safe to call at most once; if Run
// starts before this finishes, Run just computes the classification itself
// (redundant but harmless) rather than blocking on it.
func (t *Targeter) PrewarmImportBoundaries(ctx context.Context) error {
	fileClasses, err := AnalyzeImports(ctx, t.root)
	if err != nil {
		return fmt.Errorf("targeting: prewarm import analysis: %w", err)
	}
	t.mu.Lock()
	t.fileClass = fileClasses
	t.mu.Unlock()
	return nil
}

// importBoundaries returns the cached result from PrewarmImportBoundaries if
// already computed, or computes it inline otherwise.
func (t *Targeter) importBoundaries(ctx context.Context) (map[string]FileClass, error) {
	t.mu.Lock()
	cached := t.fileClass
	t.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	fileClasses, err := AnalyzeImports(ctx, t.root)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.fileClass = fileClasses
	t.mu.Unlock()
	return fileClasses, nil
}

// ── Graph traversal helpers ───────────────────────────────────────────────────

// bfsForward performs BFS from seeds following the forward direction of cg.
// Returns the set of all reachable node IDs (seeds included).
func bfsForward(cg cpg.CallGraph, seeds []string) map[string]bool {
	visited := make(map[string]bool, len(seeds)*4)
	queue := make([]string, 0, len(seeds))
	for _, s := range seeds {
		if !visited[s] {
			visited[s] = true
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, next := range cg[id] {
			if !visited[next] {
				visited[next] = true
				queue = append(queue, next)
			}
		}
	}
	return visited
}

// buildReverseCG inverts the call graph: callee → []caller.
func buildReverseCG(cg cpg.CallGraph) cpg.CallGraph {
	rev := make(cpg.CallGraph, len(cg))
	for caller, callees := range cg {
		for _, callee := range callees {
			rev[callee] = append(rev[callee], caller)
		}
	}
	return rev
}

// bfsForwardWithDepths performs a single BFS from seeds following the
// forward direction of cg, returning both the reachable-node set and the
// minimum hop distance from any seed for each reachable node. Unreachable
// nodes are absent from depths. This replaces what used to be two separate
// full traversals (bfsForward + bfsDepths) over the identical graph from the
// identical seeds.
func bfsForwardWithDepths(cg cpg.CallGraph, seeds []string) (visited map[string]bool, depths map[string]int) {
	visited = make(map[string]bool, len(seeds)*4)
	depths = make(map[string]int, len(seeds)*4)
	queue := make([]string, 0, len(seeds))
	for _, s := range seeds {
		if !visited[s] {
			visited[s] = true
			depths[s] = 0
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		d := depths[id]
		for _, next := range cg[id] {
			if !visited[next] {
				visited[next] = true
				depths[next] = d + 1
				queue = append(queue, next)
			}
		}
	}
	return visited, depths
}

// ── Core selection ────────────────────────────────────────────────────────────

// Run queries the CPG and returns the ranked surface list.
//
// Selection: functions that lie on a call-graph path from a source-boundary
// file (imports an HTTP/IO package) to a sink-boundary file (imports a
// DB/exec/fs package). Auth-boundary and IDOR classification are derived
// structurally from the same call graph without any method-name matching.
//
// Sort order: IDOR > auth_boundary > external_input, then ascending
// CallGraphDepth (entry points first), then stable by ID.
func (t *Targeter) Run(ctx context.Context) ([]Surface, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	// Phase 1: classify files by import boundaries. This has no CPG
	// dependency, so PrewarmImportBoundaries may already have computed it
	// concurrently with CPG build/Deterministic-path work — reuse that
	// result if present rather than redoing the file walk.
	fileClasses, err := t.importBoundaries(ctx)
	if err != nil {
		return nil, fmt.Errorf("targeting: import analysis: %w", err)
	}

	// Phase 2: bulk-fetch call graph from Joern (one HTTP round-trip).
	joernCG, err := t.graph.GetCallGraph()
	if err != nil {
		return nil, fmt.Errorf("targeting: GetCallGraph: %w", err)
	}
	t.callGraph = joernCG

	// Phase 3: fetch all METHOD nodes and seed them by file boundary.
	methods, err := t.graph.QueryNodes(cpg.NodeMethod)
	if err != nil {
		return nil, fmt.Errorf("targeting: QueryNodes: %w", err)
	}

	byID := make(map[string]cpg.Node, len(methods))
	var sourceSeeds, sinkSeeds, authSeeds, fallbackAuthSeeds []string
	var anyAuthMethod bool

	// fileCache caches raw file contents read by isAuthMethod across this
	// single Run() call, so a file with several auth-relevant methods isn't
	// re-read from disk once per method. Scoped to this call (not stored on
	// Targeter) since files can change between scans. Phase 3's loop is
	// single-threaded, so a plain map is sufficient — no sync.Map needed.
	fileCache := make(map[string][]byte)

	for _, m := range methods {
		byID[m.ID] = m
		if util.IsTestFile(m.File) {
			continue
		}
		absFile := m.File
		if !filepath.IsAbs(absFile) {
			absFile = filepath.Join(t.root, m.File)
		}
		fc, ok := fileClasses[absFile]
		if !ok {
			continue
		}
		if fc.Bound&BoundarySource != 0 {
			sourceSeeds = append(sourceSeeds, m.ID)
		}
		if fc.Bound&BoundarySink != 0 {
			sinkSeeds = append(sinkSeeds, m.ID)
		}
		if fc.Bound&BoundaryAuth != 0 {
			fallbackAuthSeeds = append(fallbackAuthSeeds, m.ID)
			if isAuthMethod(m, t.root, fileCache) {
				authSeeds = append(authSeeds, m.ID)
				anyAuthMethod = true
			}
		}
	}

	// Fallback: if no method matched by name/annotation, use file-level classification.
	if !anyAuthMethod {
		authSeeds = fallbackAuthSeeds
	}

	// Phase 3b: indirect registration — a method referenced by name (not
	// necessarily called) inside a source-boundary file is also a valid
	// entry point (function-value handoff to a framework registration
	// call). See findIndirectSourceSeeds's doc comment.
	sourceSeeds = append(sourceSeeds, findIndirectSourceSeeds(fileClasses, methods, t.root)...)

	// Phase 3c: dynamic-dispatch advisory — flag-only, no seeds/surfaces
	// change as a result. See findDynamicDispatchAdvisories's doc comment.
	if advisories := findDynamicDispatchAdvisories(fileClasses); len(advisories) > 0 {
		for _, a := range advisories {
			slog.Warn("targeting: " + a)
		}
		t.mu.Lock()
		t.advisories = advisories
		t.mu.Unlock()
	}

	slog.Info("targeting: seeds identified",
		slog.Int("source", len(sourceSeeds)),
		slog.Int("sink", len(sinkSeeds)),
		slog.Int("auth", len(authSeeds)),
		slog.Int("total_methods", len(methods)))

	if len(sourceSeeds) == 0 || len(sinkSeeds) == 0 {
		slog.Warn("targeting: no source or sink seeds found — check import boundary tables",
			slog.Int("source_seeds", len(sourceSeeds)),
			slog.Int("sink_seeds", len(sinkSeeds)))
		return nil, nil
	}

	// Phase 4: bidirectional BFS.
	// Forward from source seeds: all functions reachable from external input,
	// plus hop depths from those entry points (for prioritisation) — one BFS
	// pass instead of two separate traversals of the identical graph.
	forwardReachable, depths := bfsForwardWithDepths(joernCG, sourceSeeds)

	// Backward from sink seeds: all functions that can reach a privileged sink.
	reverseCG := buildReverseCG(joernCG)
	backwardReachable := bfsForward(reverseCG, sinkSeeds)

	// Reverse from auth seeds: all functions that can reach an auth check.
	canReachAuth := bfsForward(reverseCG, authSeeds)

	// Phase 5: intersection → surfaces.
	// A surface lies on a path: source_boundary → ... → surface → ... → sink_boundary.
	authSeedSet := make(map[string]bool, len(authSeeds))
	for _, id := range authSeeds {
		authSeedSet[id] = true
	}

	merged := make(map[string]Surface, len(forwardReachable))
	for id := range forwardReachable {
		if !backwardReachable[id] {
			continue
		}
		m, ok := byID[id]
		if !ok {
			continue
		}
		kind := SurfaceExternalInput
		if authSeedSet[id] || canReachAuth[id] {
			kind = SurfaceAuthBoundary
		}
		merged[id] = Surface{
			ID:             m.ID,
			File:           m.File,
			FunctionName:   m.Name,
			Line:           m.Line,
			NodeType:       cpg.NodeMethod,
			Kind:           kind,
			CallGraphDepth: depths[id],
		}
	}

	// Phase 6: IDOR detection.
	idorSurfaces := identifyIDOR(merged, canReachAuth)
	for _, s := range idorSurfaces {
		merged[s.ID] = s
	}

	// Phase 7: second-order source detection.
	secondOrderSurfaces := DetectSecondOrder(joernCG, reverseCG, methods, fileClasses, forwardReachable, backwardReachable, t.root)
	for _, s := range secondOrderSurfaces {
		if _, exists := merged[s.ID]; !exists {
			merged[s.ID] = s
		}
	}

	out := make([]Surface, 0, len(merged))
	for _, s := range merged {
		out = append(out, s)
	}

	slog.Info("targeting complete",
		slog.Int("methods_queried", len(methods)),
		slog.Int("surfaces_selected", len(out)),
		slog.Int("idor_candidates", len(idorSurfaces)))

	kindPriority := map[SurfaceKind]int{
		SurfaceIDORCandidate: 3,
		SurfaceAuthBoundary:  2,
		SurfaceExternalInput: 1,
	}
	sort.SliceStable(out, func(i, j int) bool {
		pi := kindPriority[out[i].Kind]
		pj := kindPriority[out[j].Kind]
		if pi != pj {
			return pi > pj
		}
		if out[i].CallGraphDepth != out[j].CallGraphDepth {
			return out[i].CallGraphDepth < out[j].CallGraphDepth
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// SelectSurfaces is an alias for Run kept for API compatibility.
func (t *Targeter) SelectSurfaces(ctx context.Context) ([]Surface, error) {
	return t.Run(ctx)
}

// ── CVE auto-flagging (unchanged) ────────────────────────────────────────────

// AutoFlagCVESurfaces splits surfaces into auto-flagged (CVE match, CVSS ≥ 4.0)
// and remainder. Auto-flagged surfaces bypass the CodeT5+ classifier.
func AutoFlagCVESurfaces(surfaces []Surface, cal config.Config) (flagged []Surface, remaining []Surface) {
	slog.Debug("targeting: auto-flagging CVE surfaces", slog.Int("surfaces", len(surfaces)))
	for _, s := range surfaces {
		if !s.HasCVEMatch {
			remaining = append(remaining, s)
			continue
		}
		cvss := s.CVSSScore
		if cvss == 0 {
			cvss = config.C.CVSSMissingDefault
		}
		conf := cvssConfidence(cvss, cal)
		if conf == 0 {
			remaining = append(remaining, s)
			continue
		}
		s.ConfidenceScore = conf
		flagged = append(flagged, s)
	}
	return flagged, remaining
}

// isAuthMethod reports whether m's name matches a common pattern indicating
// authentication-related behaviour. Used to filter file-level auth boundary
// seeds to only methods that are themselves auth-relevant. fileCache caches
// raw file contents across calls within a single Run() invocation so a file
// with several auth-relevant methods isn't re-read from disk once per
// method; callers should pass a fresh map per Run() call (correctness over
// cross-scan memoization — files can change between scans).
func isAuthMethod(m cpg.Node, root string, fileCache map[string][]byte) bool {
	name := strings.ToLower(m.Name)
	patterns := []string{
		"auth", "login", "logout", "token", "verify", "validate",
		"permission", "authorize", "authenticate", "access",
		"security", "credential", "principal", "session", "jwt", "oauth",
	}
	for _, p := range patterns {
		if strings.Contains(name, p) {
			return true
		}
	}

	// Check Spring Security annotations (±5 lines around method declaration).
	if m.File != "" && m.Line > 0 {
		absPath := m.File
		if !filepath.IsAbs(absPath) {
			absPath = filepath.Join(root, absPath)
		}
		data, ok := fileCache[absPath]
		if !ok {
			var err error
			data, err = os.ReadFile(absPath)
			if err == nil {
				fileCache[absPath] = data
			}
		}
		if data != nil {
			lines := strings.Split(string(data), "\n")
			start := m.Line - 6
			if start < 0 {
				start = 0
			}
			end := m.Line + 4
			if end > len(lines) {
				end = len(lines)
			}
			for i := start; i < end; i++ {
				line := lines[i]
				if strings.Contains(line, "@PreAuthorize") ||
					strings.Contains(line, "@Secured") ||
					strings.Contains(line, "@RolesAllowed") ||
					strings.Contains(line, "@WithMockUser") {
					return true
				}
			}
		}
	}
	return false
}

func cvssConfidence(cvss float64, cal config.Config) float64 {
	if cal.CVSSPlattSlope != 0 {
		// ponytail: Platt sigmoid from calibration; replaces band bucketing once labeled data is available
		p := 1.0 / (1.0 + math.Exp(-(cal.CVSSPlattSlope*cvss + cal.CVSSPlattIntercept)))
		if cvss < config.C.CVSSMedium {
			return 0
		}
		return p
	}
	switch {
	case cvss >= config.C.CVSSCritical:
		return config.C.ConfCVSSCritical
	case cvss >= config.C.CVSSHigh:
		return config.C.ConfCVSSHigh
	case cvss >= config.C.CVSSMedium:
		return config.C.ConfCVSSMedium
	default:
		return 0
	}
}
