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

// Package enrichment implements the Call Graph + CVE Enrichment + Resource ID
// Dataflow node (Reasoning Tier 1).
//
// The Enricher augments each Heuristic Targeting surface with three data sources:
//
//  1. CVE enrichment via Trivy (Apache 2.0): runs against the project's dependency
//     manifest (go.sum, requirements.txt, pom.xml, etc.) and matches known CVEs to
//     the function's package. Trivy runs locally — source code never leaves the machine.
//     Offline mode (--offline flag) disables network lookups; Trivy uses its local DB.
//
//  2. Call graph edges: caller and callee IDs are extracted from the Joern CPG and
//     attached to each surface so downstream stages can resolve the call chain without
//     re-querying the CPG.
//
//  3. Zero-trust resource ID tracking (BolaRay CCS 2024 / BOLAZ formal model):
//     all external IDs (URL path params, query params, JSON body fields) are treated
//     as untrusted until an ownership check is confirmed on the taint path. Surfaces
//     that read an external ID and route it to a storage call are flagged as IDOR
//     candidates and marked for mandatory LLM escalation.
//
// Auto-flagging: surfaces with an exact CVE match (CVSS ≥ 7.0) are promoted to
// HIGH severity without going through the CodeT5+ classifier.
package enrichment

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/hoangharry-tm/zerotrust/internal/semantic/targeting"
	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
	"github.com/hoangharry-tm/zerotrust/internal/shared/finding"
)

// CVEMatch holds a single CVE finding from Trivy for a dependency used by a surface.
type CVEMatch struct {
	// CVE is the CVE identifier (e.g. "CVE-2021-44228").
	CVE string
	// CVSS is the CVSS v3 base score (0.0–10.0).
	CVSS float64
	// Package is the vulnerable package name (e.g. "log4j-core").
	Package string
	// Version is the installed version of the vulnerable package.
	Version string
	// FixedIn is the version that resolves the CVE (empty if no fix exists).
	FixedIn string
}

// ResourceIDFlow describes an untrusted external resource ID observed flowing
// through a surface toward a storage sink (the IDOR signal).
type ResourceIDFlow struct {
	// SourceParam is the function parameter name carrying the external ID.
	SourceParam string
	// StorageSink is the storage call the ID flows into (e.g. "db.QueryRow").
	StorageSink string
	// HasOwnershipCheck is true when an ownership or permission check was detected
	// between the source parameter and the storage sink on the taint path.
	HasOwnershipCheck bool
}

// EnrichedSurface adds CVE, call graph, source code, and IDOR metadata to a
// targeting.Surface.
type EnrichedSurface struct {
	// Surface is the base surface from Heuristic Targeting.
	targeting.Surface
	// Code is the full source text of the function at this surface, fetched from
	// the Joern CPG. The CodeT5+ classifier uses this as its primary input.
	Code string
	// Language is the programming language of the surface's source file, derived
	// from the file extension (e.g. "go", "python", "java"). Used by the classifier
	// to route unsupported languages directly to the LLM tier.
	Language string
	// CVEMatches holds all CVEs affecting dependencies used by this surface.
	// Sorted by descending CVSS score.
	CVEMatches []CVEMatch
	// AutoFlagged is true when at least one CVEMatch has CVSS ≥ 7.0.
	// Auto-flagged surfaces bypass the CodeT5+ classifier and go directly to dedup.
	AutoFlagged bool
	// CallerIDs are the CPG function IDs that directly call this surface's function.
	CallerIDs []string
	// CalleeIDs are the CPG function IDs directly called by this surface's function.
	CalleeIDs []string
	// ResourceIDFlows lists untrusted ID taint flows observed in this surface.
	// Non-empty means IsIDORCandidate is true in the embedded Surface.
	ResourceIDFlows []ResourceIDFlow
	// SinkNodes lists CPG node IDs or method signatures that match dangerous
	// sink patterns at this surface. Populated by the enrichment layer from
	// the CPG's sink pre-flagging pass.
	SinkNodes []string
	// CallPath lists the call/identifier names (cpg.Node.Name values) along
	// the taint propagation path from source to sink. Empty when the CPG
	// taint tracker produced no path.
	CallPath []string
	// Sanitized is true when every taint path found from source to this
	// surface's sink(s) had a sanitizer node on it, per the CPG's own
	// language-normalized taint taxonomy (cpg_engine.TaintPath.Sanitized) —
	// not a keyword match against source text. False when no taint path was
	// found at all (there's nothing to have sanitized).
	Sanitized bool
	// ContractCWE is the CWE matched by the DCC stage, if any. Empty when no contract matched.
	ContractCWE string
	// TaintConfidence indicates the strength of taint evidence:
	// "" = no taint evidence, "weak" = contract-flagged but no taint path,
	// "confirmed" = inter-procedural taint path confirmed by CPG.
	TaintConfidence string
	// SinkFile is the source file containing the taint sink (from Joern CPG).
	// Populated when a confirmed taint path exists to a sink in a different file.
	SinkFile string
	// SinkLine is the line number of the taint sink call in SinkFile.
	SinkLine int
}

// Enricher adds CVE, call graph, and IDOR data to a surface list.
type Enricher struct {
	// graph is the shared Joern CPG used for call graph edge queries.
	graph cpg.Graph
	// trivyPath is the absolute or PATH-resolved path to the trivy binary.
	trivyPath string
	// offlineMode disables Trivy's network lookups; uses local DB only.
	offlineMode bool
}

// New returns an Enricher. Set offlineMode=true for air-gapped environments.
//
// Parameters:
//   - graph: the shared Joern CPG (must be built before Enrich is called).
//   - trivyPath: path to the trivy binary (e.g. "trivy" for PATH lookup).
//   - offlineMode: true disables all outbound network requests during CVE lookup.
func New(graph cpg.Graph, trivyPath string, offlineMode bool) *Enricher {
	return &Enricher{graph: graph, trivyPath: trivyPath, offlineMode: offlineMode}
}

// Enrich augments surfaces with CVE matches, call graph edges, and IDOR signals.
//
// For each surface:
//  1. Run Trivy against the project's dependency manifests in projectRoot.
//  2. Query the CPG for CallerIDs and CalleeIDs.
//  3. Apply the zero-trust resource ID heuristic to detect IDOR flows.
//  4. Set AutoFlagged=true for surfaces with any CVSS ≥ 7.0 CVE match.
//
// Auto-flagged surfaces are returned in the output slice with AutoFlagged=true;
// the caller (pipeline orchestrator) must route them directly to dedup.
//
// Parameters:
//   - ctx: cancellation context.
//   - surfaces: the surface list from Heuristic Targeting.
//   - projectRoot: absolute path to the project root (for Trivy manifest discovery).
//
// Returns:
//   - []EnrichedSurface: one enriched surface per input surface.
//   - error: non-nil if Trivy fails to start or CPG queries fail.
func (e *Enricher) Enrich(ctx context.Context, surfaces []targeting.Surface, projectRoot string) ([]EnrichedSurface, error) {
	// Phase-level deadline: abort if enrichment exceeds budget.
	total := len(surfaces)
	timeout := 5 * time.Minute
	if d := time.Duration(total) * 10 * time.Millisecond; d > timeout {
		timeout = d
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	slog.Debug("enriching surfaces", slog.Int("surfaces", total), slog.String("project_root", projectRoot))
	cvesByPkg, err := e.RunTrivy(ctx, projectRoot)
	if err != nil {
		// ponytail: non-fatal — CVE enrichment is best-effort; continue without CVEs.
		slog.Warn("trivy CVE enrichment failed; continuing without CVEs", "err", err)
		cvesByPkg = make(map[string][]CVEMatch)
	}

	// ── Project-wide taint analysis ─────────────────────────────────────────
	// Run a single Joern query across all surface methods instead of one query
	// per method. This discovers inter-procedural flows that cross multiple
	// method frames (e.g. controller → service → DAO → executeQuery).
	surfaceIDs := make([]string, len(surfaces))
	for i, s := range surfaces {
		surfaceIDs[i] = s.ID
	}
	lang := detectLangFromFile(surfaces)
	pathsByMethodID := make(map[string][]cpg.TaintPath)
	surfaceCallerChain := make(map[string][]string)
	if e.graph != nil && len(surfaceIDs) > 0 {
		allPaths, err := e.graph.ProjectWideTaintPaths(surfaceIDs, lang)
		if err != nil {
			slog.Warn("enrichment: ProjectWideTaintPaths failed; surfaces will have empty sink nodes",
				"err", err, "surfaces", len(surfaceIDs))
		} else {
			for _, p := range allPaths {
				key := p.Source.NodeID
				pathsByMethodID[key] = append(pathsByMethodID[key], p)
			}
			slog.Info("enrichment: ProjectWideTaintPaths result", "total_paths", len(allPaths))
		}

		// Walk-up: attribute paths to their surface ancestor when the direct
		// source method is not itself a surface (inter-procedural case).
		if e.graph != nil && len(allPaths) > 0 {
			surfaceIDSet := make(map[string]struct{}, len(surfaces))
			for _, s := range surfaces {
				surfaceIDSet[s.ID] = struct{}{}
			}

			// walkupCandidate holds a single-match attribution pending the
			// fan-in check below — not committed to pathsByMethodID yet.
			type walkupCandidate struct {
				callerID   string
				callerName string
				path       cpg.TaintPath
			}
			var candidates []walkupCandidate
			// sinkFanIn counts, for each taint path's sink node, how many
			// DISTINCT surfaces a walk-up attribution wants to attach it to.
			sinkFanIn := make(map[string]map[string]struct{}) // sinkNodeID -> set of callerIDs

			for _, p := range allPaths {
				sourceID := p.Source.NodeID
				if sourceID == "" {
					continue
				}
				if _, direct := surfaceIDSet[sourceID]; direct {
					continue // already attributed directly
				}
				// BFS upward through callers to find the closest surface ancestor(s).
				// Uses surface-adjacency early-stop: if no caller at a given depth
				// is a surface candidate, further expansion is unlikely to find one.
				// depth=8 blanket cap caused over-attribution (SQL taint attributed to
				// crypto utilities); depth=3 was too tight for deep call chains.
				//
				// Caller-edge proximity alone is not reachability: Joern's Java call
				// graph over-approximates virtual dispatch (CHA-style resolution), so
				// two unrelated classes that both call a same-named interface method
				// can appear as "callers" of each other's call chains. When the BFS
				// finds more than one distinct surface at the same proximity for a
				// single taint path, that fan-out is itself evidence the heuristic
				// can't disambiguate for this path — attribute to none rather than
				// guess (a single unlucky guess previously attached an unrelated
				// DB-backup Runtime.exec() sink to an unrelated goods-CRUD surface).
				visited := map[string]bool{sourceID: true}
				queue := []string{sourceID}
				var matched []cpg.Node
				pathKey := sourceID + ":" + p.Sink.NodeID

				for depth := 0; depth < 6 && len(queue) > 0 && len(matched) == 0; depth++ {
					var next []string
					hasAnySurfaceNeighbour := false

					for _, id := range queue {
						callers, cerr := e.graph.GetCallers(id)
						if cerr != nil {
							continue
						}
						for _, caller := range callers {
							if visited[caller.ID] {
								continue
							}
							visited[caller.ID] = true
							if _, isSurface := surfaceIDSet[caller.ID]; isSurface {
								matched = append(matched, caller)
								hasAnySurfaceNeighbour = true
							}
							next = append(next, caller.ID)
						}
					}

					slog.Debug(
						"enrichment: bfs_depth",
						"depth", depth,
						"queue_size", len(queue),
						"matched", len(matched),
						"has_surface_neighbour", hasAnySurfaceNeighbour,
						"path_key", pathKey,
					)

					// Stop early: if this frontier has no surface-adjacent callers at all
					// and we are past depth 2, further expansion is unlikely to help and
					// risks over-attribution.
					if !hasAnySurfaceNeighbour && depth >= 2 {
						break
					}
					queue = next
				}

				// Sink-reachability filter (root-cause fix for the wikiPath /
				// CreateRepo misattribution): caller-adjacency to the taint
				// SOURCE method alone is NOT proof of ownership. When the taint
				// source method is a widely-shared leaf helper (e.g. Go's
				// filepath.Join, called by gitPath(), wikiPath(), setURLToken()
				// AND CreateRepo()), every one of that helper's callers looks
				// like an ancestor of the path's source — but only the caller
				// whose own body actually reaches the taint SINK (os.Create in
				// CreateRepo) legitimately OWNS the path. A sibling helper like
				// wikiPath() (whose only callee is filepath.Join and which never
				// reaches os.Create) shares the source helper yet has nothing to
				// do with the sink. The per-path ambiguity guard below could not
				// catch this because wikiPath was frequently the ONLY tracked
				// surface among the helper's callers (unique match, not
				// ambiguous — just wrong). Require every matched candidate to
				// prove it forward-reaches the sink; drop those that provably do
				// not. Candidates with no callee data available (known==false)
				// are left in place so this filter can only ever REMOVE a
				// demonstrably-wrong owner, never invent a new one.
				if len(matched) > 0 {
					kept := matched[:0]
					for _, m := range matched {
						reaches, known := e.reachesSink(m.ID, p.Sink)
						if reaches || !known {
							kept = append(kept, m)
						} else {
							slog.Debug(
								"enrichment: dropped walk-up candidate that cannot reach sink — sibling of a shared source helper, not the taint owner",
								"path_key", pathKey,
								"candidate", m.Name,
								"sink", p.Sink.Name,
							)
						}
					}
					matched = kept
				}

				switch len(matched) {
				case 0:
					// no ancestor found — leave unattributed.
				case 1:
					caller := matched[0]
					candidates = append(candidates, walkupCandidate{callerID: caller.ID, callerName: caller.Name, path: p})
					if sinkFanIn[p.Sink.NodeID] == nil {
						sinkFanIn[p.Sink.NodeID] = make(map[string]struct{})
					}
					sinkFanIn[p.Sink.NodeID][caller.ID] = struct{}{}
				default:
					names := make([]string, len(matched))
					for i, m := range matched {
						names[i] = m.Name
					}
					slog.Debug(
						"enrichment: ambiguous taint attribution — multiple surfaces equidistant from taint source, dropping rather than guessing",
						"path_key", pathKey,
						"candidates", names,
					)
				}
			}

			// Fan-in guard: commit a walk-up candidate only if its sink isn't
			// also claimed by several OTHER structurally-unrelated surfaces.
			// Found live on a real Grafana scan: a single sink location
			// (login_oauth.go's OAuth error handler) got walk-up-attributed
			// to 5 completely unrelated surfaces spanning 3 different
			// top-level packages (avatar, pluginproxy, static) — including a
			// bare logger wrapper (logWrapper.Write) that has nothing to do
			// with OAuth. A real inter-procedural flow is roughly one
			// surface per sink; many structurally-unrelated surfaces
			// converging on the exact same sink node is the signature of
			// Joern's call-graph over-approximating interface/method-name
			// dispatch (Go's io.Writer, or any other common-signature
			// interface method), not real reachability — the BFS walk-up's
			// per-path "multiple surfaces at once" ambiguity check (above)
			// can't catch this because each individual path's own BFS finds
			// exactly ONE ancestor; the ambiguity only becomes visible when
			// looking across many DIFFERENT paths that all converge on the
			// same sink. This mirrors the existing "many surfaces match one
			// path — drop rather than guess" rule for the inverse direction.
			const maxSinkFanIn = 3
			droppedForFanIn := 0
			for _, c := range candidates {
				if len(sinkFanIn[c.path.Sink.NodeID]) > maxSinkFanIn {
					droppedForFanIn++
					continue
				}
				pathsByMethodID[c.callerID] = append(pathsByMethodID[c.callerID], c.path)
				surfaceCallerChain[c.callerID] = append(surfaceCallerChain[c.callerID], c.callerName)
			}
			if droppedForFanIn > 0 {
				slog.Warn(
					"enrichment: sink fan-in guard — dropped walk-up attributions whose sink was claimed by too many unrelated surfaces",
					"dropped", droppedForFanIn, "max_sink_fan_in", maxSinkFanIn,
				)
			}

			attributed := 0
			for _, s := range surfaces {
				if _, ok := pathsByMethodID[s.ID]; ok {
					attributed++
				}
			}
			slog.Info(
				"enrichment: attribution summary",
				"total_surfaces", len(surfaces),
				"attributed", attributed,
				"gap_pct", fmt.Sprintf("%.1f%%", 100*float64(len(surfaces)-attributed)/float64(len(surfaces))),
			)
			slog.Info("enrichment: walk-up complete", "mapped_surfaces", len(pathsByMethodID))
		}
	}

	limit := runtime.GOMAXPROCS(0) * 2
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(limit)

	var (
		autoFlagged atomic.Int64
		done        atomic.Int64
		enriched    = make([]EnrichedSurface, total)
	)
	loopStart := time.Now()

	for i, s := range surfaces {
		g.Go(func() error {
			slog.Debug(
				"enrichment: input",
				"function", s.FunctionName,
				"file", s.File,
				"kind", s.Kind,
				"surface_id", s.ID,
			)

			es := EnrichedSurface{
				Surface:  s,
				Language: finding.LangFromPath(s.File),
			}

			if e.graph != nil {
				if callers, cerr := e.graph.GetCallers(s.ID); cerr == nil {
					es.CallerIDs = nodeIDs(callers)
				} else {
					slog.Warn("enrichment: GetCallers failed", slog.String("surface_id", s.ID), "err", cerr)
				}
				if callees, cerr := e.graph.GetCallees(s.ID); cerr == nil {
					es.CalleeIDs = nodeIDs(callees)
				} else {
					slog.Warn("enrichment: GetCallees failed", slog.String("surface_id", s.ID), "err", cerr)
				}
			}

			// Fetch function source code for the analysis prompt.
			if e.graph != nil && s.File != "" {
				relPath := s.File
				if filepath.IsAbs(s.File) {
					relPath, _ = filepath.Rel(projectRoot, s.File)
				}
				nodes, nerr := e.graph.QueryNodesByFile(relPath, cpg.NodeMethod)
				if nerr == nil {
					for _, n := range nodes {
						if n.Name == s.FunctionName && n.Code != "" {
							codePreview := n.Code
							if len(codePreview) > 100 {
								codePreview = codePreview[:100]
							}
							slog.Debug(
								"enrichment: cpg_node_match",
								"surface_id", s.ID,
								"node_name", n.Name,
								"node_code_preview", codePreview,
							)
							// n.Code is the Joern method signature only — try to read
							// the actual function body from the source file instead.
							absPath := s.File
							if !filepath.IsAbs(absPath) {
								absPath = filepath.Join(projectRoot, absPath)
							}
							if body := extractFunctionBody(absPath, n); body != "" {
								slog.Debug(
									"enrichment: read_function_body",
									"surface_id", s.ID,
									"success", true,
									"chars", len(body),
								)
								es.Code = body
							} else {
								slog.Debug(
									"enrichment: read_function_body",
									"surface_id", s.ID,
									"success", false,
									"chars", 0,
								)
								es.Code = n.Code
							}
							break
						}
					}
				}
			}

			local := []EnrichedSurface{es}
			ApplyCVEMatches(local, cvesByPkg)
			es = local[0]

			if paths, ok := pathsByMethodID[s.ID]; ok {
				es.SinkNodes = append(es.SinkNodes, dedupSinks(paths)...)
				allSanitized := true
				// sinkFromConfirmed records whether the SinkFile/SinkLine we have
				// so far came from a CONFIRMED path (Source.NodeID == s.ID, i.e.
				// the surface's OWN taint path) as opposed to a walk-up-attributed
				// one. See the sink-capture comment below for why this matters.
				sinkFromConfirmed := false
				for _, p := range paths {
					sinkLabel := p.Sink.Name
					if sinkLabel == "" {
						sinkLabel = string(p.Sink.Kind)
					}
					for _, n := range p.IntermediateNodes {
						es.CallPath = append(es.CallPath, n.Name)
					}
					// For directly-attributed paths (source == surface), the sink is confirmed.
					// Seed it into CallPath so filterSinksByCallPath always retains it.
					confirmed := p.Source.NodeID == s.ID
					if confirmed {
						es.CallPath = append(es.CallPath, sinkLabel)
					}
					// Capture sink file/line, preferring a CONFIRMED path (source ==
					// surface — the surface's OWN taint path) over a walk-up-attributed
					// one. The prior "first path with a file pointer wins" policy let a
					// FOREIGN path hijack a surface's whole SinkFile/SinkLine metadata:
					// found live on a scoped Gitea scan, setURLToken (in
					// services/migrations/dump.go) reported sink_file=services/webhook/
					// deliver.go:70 — a sink in a completely different top-level package
					// it has no real relationship to — because a walk-up path with that
					// foreign sink happened to sit first in its bucket, ahead of the
					// surface's own confirmed path. `paths` for one surface can hold
					// several TaintPath entries (its own confirmed path plus walk-up
					// attributions); a confirmed path is by definition the surface's own
					// correctly-attributed sink, so it must win. This mirrors the same
					// "confirmed vs not" distinction the CallPath seeding above uses.
					// Ordering within the confirmed/unconfirmed tiers stays first-wins.
					if p.Sink.File != "" && (es.SinkFile == "" || (confirmed && !sinkFromConfirmed)) {
						es.SinkFile = p.Sink.File
						es.SinkLine = p.Sink.Line
						sinkFromConfirmed = confirmed
					}
					if !p.Sanitized {
						allSanitized = false
					}
				}
				// Sanitized only means something when a path was actually found —
				// a surface with zero taint paths hasn't been "sanitized", it's
				// just unconfirmed (Contracts treats that as inconclusive, not safe).
				es.Sanitized = len(paths) > 0 && allSanitized
			}

			// Augment CallPath with BFS caller-chain names for better sink confirmation.
			if chain, ok := surfaceCallerChain[s.ID]; ok {
				es.CallPath = append(es.CallPath, chain...)
			}

			// Augment CallPath with callee method names when CallPath is short.
			// This seeds the call path with real method names the surface directly
			// invokes — precisely what filterSinksByCallPath needs to confirm sink relevance.
			if e.graph != nil && len(es.CallPath) < 3 {
				if callees, cerr := e.graph.GetCallees(s.ID); cerr == nil {
					for _, c := range callees {
						if c.Name != "" && !strings.HasPrefix(c.Name, "<operator>") {
							es.CallPath = append(es.CallPath, c.Name)
						}
					}
				}
			}

			// Call-path sink filter: retain only sink labels that also appear
			// in the surface's call path. Falls back to original list if filtering
			// would leave SinkNodes empty.
			if len(es.SinkNodes) > 0 && len(es.CallPath) > 0 {
				beforeFilter := len(es.SinkNodes)
				es.SinkNodes = filterSinksByCallPath(es.SinkNodes, es.CallPath)
				slog.Debug(
					"enrichment: sink_nodes_filtered",
					"surface_id", s.ID,
					"before", beforeFilter,
					"after", len(es.SinkNodes),
				)
			}

			if flows, ferr := e.DetectIDORFlows(gctx, es, pathsByMethodID[s.ID]); ferr == nil {
				es.ResourceIDFlows = flows
				// Suppressing signal: a genuine ownership check found on the
				// taint path is real evidence of safety that targeting's
				// name-only heuristic (hasIDORSignal) cannot see. Demote the
				// surface rather than let a name match alone promote it —
				// this is the only correct place to apply the demotion:
				// targeting.Run's identifyIDOR (which sets IsIDORCandidate)
				// runs BEFORE enrichment ever computes taint paths, so the
				// suppression can only happen here, once real evidence
				// exists, on the EnrichedSurface that downstream stages
				// (contracts, crypto, analysis prompts) actually consume.
				for _, f := range flows {
					if f.HasOwnershipCheck {
						es.IsIDORCandidate = false
						if es.Kind == targeting.SurfaceIDORCandidate {
							es.Kind = targeting.SurfaceExternalInput
						}
						break
					}
				}
			}

			slog.Debug(
				"enrichment: sink_nodes",
				"surface_id", s.ID,
				"sink_nodes", es.SinkNodes,
			)
			slog.Debug(
				"enrichment: output",
				"surface_id", s.ID,
				"function", s.FunctionName,
				"file", s.File,
				"code_len", len(es.Code),
				"sink_node_count", len(es.SinkNodes),
				"call_path_len", len(es.CallPath),
				"sink_file", es.SinkFile,
				"sink_line", es.SinkLine,
			)

			doneN := done.Add(1)
			if doneN%10 == 0 {
				elapsed := time.Since(loopStart)
				elapsedSec := elapsed.Seconds()
				rate := float64(doneN) / elapsedSec
				remaining := int64(total) - doneN
				eta := time.Duration(float64(remaining)/elapsedSec*float64(time.Second)) * time.Second
				slog.Info(
					"enrichment: progress",
					slog.Int64("done", doneN),
					slog.Int("total", total),
					slog.Float64("pct", float64(doneN)/float64(total)*100),
					slog.Float64("elapsed_seconds", elapsedSec),
					slog.Float64("throughput_ops_per_sec", rate),
					slog.String("eta", eta.Round(time.Second).String()),
				)
			}
			if es.AutoFlagged {
				autoFlagged.Add(1)
			}
			enriched[i] = es
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	var withCode, withSinkNodes, withCallPath int
	for _, es := range enriched {
		if es.Code != "" {
			withCode++
		}
		if len(es.SinkNodes) > 0 {
			withSinkNodes++
		}
		if len(es.CallPath) > 0 {
			withCallPath++
		}
	}
	slog.Info(
		"enrichment: surface coverage",
		"total", len(enriched),
		"with_code", withCode,
		"with_sink_nodes", withSinkNodes,
		"with_call_path", withCallPath,
	)

	slog.Info("enrichment complete", slog.Int("enriched", len(enriched)), slog.Int64("auto_flagged", autoFlagged.Load()))
	return enriched, nil
}

// reachesSink reports whether the taint sink is reachable from surfaceID by
// walking the forward (callee) call graph, bounded to the same depth as the
// walk-up BFS. It is the ownership test for walk-up attribution: a surface only
// legitimately owns a taint path if its own body actually reaches that path's
// sink.
//
// Returns:
//   - reaches=true            when a callee whose ID or Name matches the sink is
//     found in surfaceID's bounded callee-closure (the surface reaches the sink).
//   - reaches=false, known=true  when the closure was explored and contained
//     callee data but no matching sink — positive proof the surface does NOT
//     reach the sink.
//   - reaches=false, known=false when no callee data was available at all, so no
//     conclusion can be drawn. Callers must NOT reject on this — the filter is
//     only allowed to remove demonstrably-wrong owners, never guess.
func (e *Enricher) reachesSink(surfaceID string, sink cpg.TaintSink) (reaches, known bool) {
	if e.graph == nil {
		return false, false
	}
	visited := map[string]bool{surfaceID: true}
	queue := []string{surfaceID}
	collected := 0
	for depth := 0; depth < 6 && len(queue) > 0; depth++ {
		var next []string
		for _, id := range queue {
			callees, err := e.graph.GetCallees(id)
			if err != nil {
				continue
			}
			for _, c := range callees {
				collected++
				if (sink.NodeID != "" && c.ID == sink.NodeID) ||
					(sink.Name != "" && c.Name == sink.Name) {
					return true, true
				}
				if !visited[c.ID] {
					visited[c.ID] = true
					next = append(next, c.ID)
				}
			}
		}
		queue = next
	}
	return false, collected > 0
}

// DetectIDORFlows applies the zero-trust resource ID heuristic to a single
// surface. es is the surface's in-progress EnrichedSurface (Code and
// Language must already be populated by the caller; SinkNodes/SinkFile/
// SinkLine may or may not be populated yet — both are used best-effort).
// paths is the set of taint paths already computed for this surface by
// ProjectWideTaintPaths (may be nil/empty when no taint path was found).
//
// Returns the list of resource ID flows detected (empty slice means no IDOR
// signal). Real detection, no placeholders:
//   - SourceParam is populated by Part B (detectExternalParam): a real CPG
//     parameter name when one matches a request-binding pattern, the raw
//     extracted request-binding key otherwise, or "" when provenance could
//     not be determined (never the function name).
//   - StorageSink is populated from the surface's own already-detected sink
//     data (SinkNodes / SinkFile / SinkLine), never a hardcoded string.
//   - HasOwnershipCheck is set by Part A (hasOwnershipCheckOnPath): true only
//     when a real ownership-check pattern was found on an actual taint path.
func (e *Enricher) DetectIDORFlows(_ context.Context, es EnrichedSurface, paths []cpg.TaintPath) ([]ResourceIDFlow, error) {
	surface := es.Surface
	slog.Debug("enrichment: DetectIDORFlows", slog.String("surface_id", surface.ID))
	if e.graph == nil {
		return nil, nil
	}
	// Surface classification is structural (import-boundary + call graph reachability).
	// If targeting already flagged this surface as an IDOR candidate, report it directly
	// rather than re-running pattern detection over PDG edge labels.
	if !surface.IsIDORCandidate {
		return nil, nil
	}

	// Part B: parameter provenance — which parameter (if any) actually
	// carries an externally-suppliable value.
	var params []cpg.Node
	if p, perr := e.graph.GetParameters(surface.ID); perr == nil {
		params = p
	} else {
		slog.Debug("enrichment: GetParameters failed", slog.String("surface_id", surface.ID), "err", perr)
	}
	sourceParam := detectExternalParam(params, es.Code, es.Language)

	// StorageSink: use the surface's own already-detected sink data instead
	// of a hardcoded placeholder.
	storageSink := ""
	if len(es.SinkNodes) > 0 {
		storageSink = es.SinkNodes[0]
	}
	if es.SinkFile != "" {
		if storageSink != "" {
			storageSink += " @ "
		}
		storageSink += fmt.Sprintf("%s:%d", es.SinkFile, es.SinkLine)
	}

	// Part A: ownership-check pattern detection over the surface's own
	// taint paths.
	hasOwnership := slices.ContainsFunc(paths, hasOwnershipCheckOnPath)

	flows := []ResourceIDFlow{{
		SourceParam:       sourceParam,
		StorageSink:       storageSink,
		HasOwnershipCheck: hasOwnership,
	}}
	slog.Debug(
		"enrichment: IDOR flows detected",
		slog.String("surface_id", surface.ID),
		slog.Int("flows", len(flows)),
		slog.String("source_param", sourceParam),
		slog.Bool("has_ownership_check", hasOwnership),
	)
	return flows, nil
}

// detectLangFromFile detects the source language by majority vote across all
// surface file extensions. Returns "java", "python", "go", "javascript", or empty string.
func detectLangFromFile(surfaces []targeting.Surface) string {
	if len(surfaces) == 0 {
		return ""
	}
	counts := make(map[string]int)
	for _, s := range surfaces {
		ext := filepath.Ext(s.File)
		var lang string
		switch ext {
		case ".java":
			lang = "java"
		case ".py":
			lang = "python"
		case ".go":
			lang = "go"
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			lang = "javascript"
		}
		if lang != "" {
			counts[lang]++
		}
	}
	if len(counts) == 0 {
		return ""
	}
	best := ""
	maxN := 0
	for lang, n := range counts {
		if n > maxN {
			best = lang
			maxN = n
		}
	}
	return best
}

func nodeIDs(nodes []cpg.Node) []string {
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	return ids
}

// dedupSinks extracts unique sink labels from a slice of taint paths.
// The first occurrence of each sink label is kept; subsequent duplicates are dropped.
func dedupSinks(paths []cpg.TaintPath) []string {
	seen := make(map[string]bool)
	var sinks []string
	for _, p := range paths {
		label := p.Sink.Name
		if label == "" {
			label = string(p.Sink.Kind)
		}
		if !seen[label] {
			seen[label] = true
			sinks = append(sinks, label)
		}
	}
	return sinks
}

// filterSinksByCallPath retains only sink labels that also appear in the
// surface's call path. If filtering would produce an empty result, the
// original sinks are returned unchanged (safety fallback).
func filterSinksByCallPath(sinks, callPath []string) []string {
	if len(sinks) == 0 || len(callPath) == 0 {
		return sinks
	}
	callPathSet := make(map[string]bool, len(callPath))
	for _, node := range callPath {
		callPathSet[node] = true
	}
	filtered := sinks[:0]
	for _, sink := range sinks {
		if callPathSet[sink] {
			filtered = append(filtered, sink)
		}
	}
	if len(filtered) > 0 {
		return filtered
	}
	return sinks
}

// stripStringsAndComments removes line comments and double-quoted string contents
// from a line so that brace counting is not fooled by braces inside literals.
func stripStringsAndComments(line string) string {
	// Remove // line comments
	if idx := strings.Index(line, "//"); idx >= 0 {
		line = line[:idx]
	}
	// Remove contents of double-quoted strings (simple, non-nested)
	result := strings.Builder{}
	inStr := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\\' && inStr {
			i++
			continue
		}
		if ch == '"' {
			inStr = !inStr
			result.WriteByte(ch)
			continue
		}
		if !inStr {
			result.WriteByte(ch)
		}
	}
	return result.String()
}

// extractFunctionBody returns the source text of the function/method
// described by n, read from the file at absPath.
//
// Preferred path: when n.EndLine > 0, Joern's own AST already knows the
// method's true start/end lines (lineNumber/lineNumberEnd) — read exactly
// those lines from the source file. This is correct by construction: no
// brace counting, no comment/string stripping, so it can't be confused by
// block comments, raw string literals, or any other braces-in-literals case
// that could desynchronize a line-scanning heuristic.
//
// Fallback: when n.EndLine <= 0 (Joern did not report an end line — e.g. a
// node type other than METHOD, or a query path that doesn't request it),
// falls back to the legacy heuristic line-scanning implementation in
// readFunctionBody. The DB-backed fast path carries EndLine too (see
// pkg/postgres/cpg.go's cpg_nodes.end_line column and
// TestEndLineRoundTripProof), so this fallback is no longer the common case
// on repeat/incremental scans the way it was when this comment was first
// written.
func extractFunctionBody(absPath string, n cpg.Node) string {
	if n.EndLine > 0 && n.Line > 0 && n.EndLine >= n.Line {
		if body := readLinesRange(absPath, n.Line, n.EndLine); body != "" {
			return body
		}
	}
	return readFunctionBody(absPath, n.Line, n.Name)
}

// readLinesRange reads lines [startLine, endLine] (1-indexed, inclusive)
// from the file at absPath and returns them joined with newlines, capped at
// 6000 chars to match readFunctionBody's existing size budget. Returns ""
// when the file can't be read or the range is out of bounds.
func readLinesRange(absPath string, startLine, endLine int) string {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	if startLine <= 0 || startLine > len(lines) {
		return ""
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	var out strings.Builder
	for i := startLine - 1; i < endLine && out.Len() < 6000; i++ {
		out.WriteString(lines[i])
		out.WriteByte('\n')
	}
	return strings.TrimSpace(out.String())
}

// readFunctionBody reads the source file at absPath and extracts the function
// body starting at startLine (1-indexed). It tracks brace depth to find the
// closing brace and returns up to 6000 chars. When brace-counting returns empty
// (e.g. method signature spans a single line with no body), falls back to
// returning the first 300 chars of the line at startLine so the caller at least
// sees the function signature rather than dropping it as a stub.
//
// When methodName is non-empty and startLine exceeds the file length, a
// name-based fallback search is attempted for bytecode-inflated lines
// (Lombok-generated methods, etc.).
func readFunctionBody(absPath string, startLine int, methodName string) string {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	if startLine <= 0 || startLine > len(lines) {
		// Bytecode-inflated line number (Lombok-generated method).
		// Search source by method name to find the real body.
		if startLine > len(lines) && methodName != "" {
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				if strings.Contains(trimmed, methodName+"(") && isMethodLikeDeclaration(trimmed) {
					startLine = i + 1
					break
				}
			}
		}
		if startLine <= 0 || startLine > len(lines) {
			return ""
		}
	}
	// Joern's lineNumber sometimes points to the closing brace of the previous
	// method. Scan forward (up to 10 lines) to find the line that opens this one.
	actualStart := startLine - 1 // 0-indexed
	foundBrace := false
	for i := actualStart; i < len(lines) && i < actualStart+10; i++ {
		stripped := strings.TrimRight(stripStringsAndComments(lines[i]), " \t")
		trimmedRaw := strings.TrimSpace(lines[i])
		if strings.HasSuffix(stripped, "{") &&
			(strings.Contains(stripped, ")") || trimmedRaw == "{" || isClassLikeDeclaration(trimmedRaw)) {
			actualStart = i
			foundBrace = true
			break
		}
	}

	// Where to start output in the brace-counting path. May be before
	// actualStart when the method signature spans multiple lines (Class C).
	signatureStart := actualStart
	// If the forward scan moved to a line that looks like a new method/class
	// declaration (e.g. private void nextMethod() {), it latched onto the wrong
	// method's opening brace — treat as braceless UNLESS the original line was a
	// closing } (that's the legitimate N2 off-by-one case — the target method is
	// the next one and we should keep its brace).
	if foundBrace && actualStart != startLine-1 &&
		isMethodLikeDeclaration(strings.TrimSpace(lines[actualStart])) {
		orig := strings.TrimSpace(lines[startLine-1])
		if !strings.HasSuffix(orig, "}") {
			foundBrace = false
		}
	}

	// Class B: class-level { capture — the forward scan latched onto the class
	// declaration's opening brace (e.g. "public class Salaries {"). Skip past
	// it to find the first method-level { within 30 lines.
	if foundBrace && isClassLikeDeclaration(strings.TrimSpace(lines[actualStart])) {
		foundMethodBrace := false
		for i := actualStart + 1; i < len(lines) && i < actualStart+30; i++ {
			trimmed := strings.TrimSpace(lines[i])
			if isMethodLikeDeclaration(trimmed) &&
				strings.Contains(stripStringsAndComments(lines[i]), "{") {
				actualStart = i
				signatureStart = i
				foundMethodBrace = true
				break
			}
		}
		if !foundMethodBrace {
			foundBrace = false
		}
	}

	// Class C: multi-line method signature — scan backward from actualStart
	// to find the true start of the method signature (access modifier or @).
	// Guards prevent walking past class/interface/enum boundaries or latching
	// onto class-level { that are not method bodies.
	if foundBrace {
		for i := actualStart - 1; i >= 0 && i >= actualStart-8; i-- {
			trimmed := strings.TrimSpace(lines[i])
			if (isMethodLikeDeclaration(trimmed) && !isClassLikeDeclaration(trimmed)) ||
				(strings.HasPrefix(trimmed, "@") && !isClassLikeDeclaration(trimmed)) {
				signatureStart = i
				break
			}
			strippedLine := strings.TrimRight(stripStringsAndComments(lines[i]), " \t")
			trimmedStripped := strings.TrimSpace(strippedLine)
			if trimmedStripped == "}" || trimmedStripped == "};" ||
				strings.HasSuffix(strippedLine, "{") {
				break
			}
		}
	}

	if !foundBrace {
		// Name-based fallback: when methodName is known and the forward scan
		// failed (e.g. Joern's line is in the import block), scan the entire
		// file for the method declaration and re-run the forward scan.
		if methodName != "" {
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				if strings.Contains(trimmed, methodName+"(") && isMethodLikeDeclaration(trimmed) {
					actualStart = i
					for j := actualStart; j < len(lines) && j < actualStart+10; j++ {
						stripped := strings.TrimRight(stripStringsAndComments(lines[j]), " \t")
						trimmedRaw := strings.TrimSpace(lines[j])
						if strings.HasSuffix(stripped, "{") &&
							(strings.Contains(stripped, ")") || trimmedRaw == "{") {
							actualStart = j
							foundBrace = true
							break
						}
					}
					if foundBrace {
						signatureStart = actualStart
						// Backward scan for multi-line sig.
						for k := actualStart - 1; k >= 0 && k >= actualStart-8; k-- {
							t := strings.TrimSpace(lines[k])
							if (isMethodLikeDeclaration(t) && !isClassLikeDeclaration(t)) ||
								(strings.HasPrefix(t, "@") && !isClassLikeDeclaration(t)) {
								signatureStart = k
								break
							}
							sl := strings.TrimRight(stripStringsAndComments(lines[k]), " \t")
							ts := strings.TrimSpace(sl)
							if ts == "}" || ts == "};" || strings.HasSuffix(sl, "{") {
								break
							}
						}
						break
					}
				}
			}
		}
	}

	if !foundBrace {
		// Braceless body (e.g. expression-form lambda). Capture from the
		// reported line with a fixed window, stopping early at the next
		// method declaration to avoid bleeding into an unrelated method.
		var out strings.Builder
		limit := min(startLine-1+20, len(lines))
		for i := startLine - 1; i < limit && out.Len() < 6000; i++ {
			line := lines[i]
			trimmed := strings.TrimSpace(line)
			if i > startLine-1 && isMethodLikeDeclaration(trimmed) {
				break
			}
			out.WriteString(line)
			out.WriteByte('\n')
		}
		if body := strings.TrimSpace(out.String()); body != "" {
			return body
		}
		// Final fallback: return the line we started from.
		line := lines[startLine-1]
		if len(line) > 300 {
			line = line[:300]
		}
		return line
	}

	depth := 0
	started := false
	var out strings.Builder
	for i := signatureStart; i < len(lines) && out.Len() < 6000; i++ {
		line := lines[i]
		out.WriteString(line)
		out.WriteByte('\n')
		if i >= actualStart {
			stripped := stripStringsAndComments(line)
			for _, ch := range stripped {
				switch ch {
				case '{':
					depth++
					started = true
				case '}':
					depth--
				}
			}
			if started && depth <= 0 {
				break
			}
		}
	}
	if body := strings.TrimSpace(out.String()); body != "" {
		return body
	}
	// Fallback: return the line we actually started from.
	line := lines[signatureStart]
	if len(line) > 300 {
		line = line[:300]
	}
	return line
}

// isMethodLikeDeclaration reports whether a trimmed source line looks like
// the start of a new method/class/interface declaration, used to prevent the
// braceless-lambda fallback in readFunctionBody from bleeding into an
// unrelated method body.
func isMethodLikeDeclaration(line string) bool {
	switch {
	case strings.HasPrefix(line, "private "),
		strings.HasPrefix(line, "public "),
		strings.HasPrefix(line, "protected "),
		strings.HasPrefix(line, "static "),
		strings.HasPrefix(line, "@"):
		return true
	}
	return false
}

// isClassLikeDeclaration reports whether a trimmed source line is a class,
// interface, enum, or annotation declaration (rather than a method body).
// Used in readFunctionBody to skip past class-level { and find the real
// method body inside.
func isClassLikeDeclaration(line string) bool {
	return strings.Contains(line, " class ") ||
		strings.Contains(line, " interface ") ||
		strings.Contains(line, " enum ") ||
		strings.Contains(line, " @interface ")
}
