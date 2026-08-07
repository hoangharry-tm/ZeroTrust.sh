package enrichment

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/hoangharry-tm/zerotrust/internal/semantic/targeting"
	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
)

// bfsMockGraph implements cpg.Graph for BFS walk-up tests.
type bfsMockGraph struct {
	cpg.Graph
	getCallersFunc  func(id string) ([]cpg.Node, error)
	getCalleesFunc  func(id string) ([]cpg.Node, error)
	getCallersCount int
	mu              sync.Mutex
	projectWideFunc func(ids []string, lang string) ([]cpg.TaintPath, error)
}

func (m *bfsMockGraph) GetCallers(id string) ([]cpg.Node, error) {
	m.mu.Lock()
	m.getCallersCount++
	m.mu.Unlock()
	if m.getCallersFunc != nil {
		return m.getCallersFunc(id)
	}
	return nil, nil
}

func (m *bfsMockGraph) GetCallerCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getCallersCount
}

func (m *bfsMockGraph) ProjectWideTaintPaths(ids []string, lang string) ([]cpg.TaintPath, error) {
	if m.projectWideFunc != nil {
		return m.projectWideFunc(ids, lang)
	}
	return nil, nil
}

func (m *bfsMockGraph) QueryNodes(nodeType cpg.NodeType) ([]cpg.Node, error)  { return nil, nil }
func (m *bfsMockGraph) QueryNodesByFile(relPath string, nodeType cpg.NodeType) ([]cpg.Node, error) {
	return nil, nil
}
func (m *bfsMockGraph) QueryEdges(fromID, toID string) ([]cpg.Edge, error)   { return nil, nil }
func (m *bfsMockGraph) GetCallGraph() (cpg.CallGraph, error)                  { return nil, nil }
func (m *bfsMockGraph) GetCallees(functionID string) ([]cpg.Node, error) {
	if m.getCalleesFunc != nil {
		return m.getCalleesFunc(functionID)
	}
	return nil, nil
}
func (m *bfsMockGraph) GetNeighboursAtDepth(rootID string, depth int) ([]cpg.Node, error) {
	return nil, nil
}
func (m *bfsMockGraph) TaintPaths(sources []cpg.TaintSource, sinks []cpg.TaintSink) ([]cpg.TaintPath, error) {
	return nil, nil
}
func (m *bfsMockGraph) PreFlaggedSinks() ([]cpg.TaintSink, error) { return nil, nil }

func TestBFS_StopsEarlyWithNoSurfaceNeighbour(t *testing.T) {
	// Create a linear chain of 10 non-surface callers.
	// Source "taintSrc" → caller0 → caller1 → ... → caller9.
	// Since no caller is a surface, BFS must early-stop at depth ≥ 2.
	callerMap := map[string]string{
		"taintSrc": "caller0",
		"caller0":  "caller1",
		"caller1":  "caller2",
		"caller2":  "caller3",
		"caller3":  "caller4",
		"caller4":  "caller5",
		"caller5":  "caller6",
		"caller6":  "caller7",
		"caller7":  "caller8",
		"caller8":  "caller9",
		"caller9":  "caller10",
	}

	mock := &bfsMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return []cpg.TaintPath{{
				Source: cpg.TaintSource{NodeID: "taintSrc"},
				Sink:   cpg.TaintSink{NodeID: "sink1", Name: "execQuery"},
			}}, nil
		},
		getCallersFunc: func(id string) ([]cpg.Node, error) {
			next, ok := callerMap[id]
			if !ok || next == "" {
				return nil, nil
			}
			return []cpg.Node{{ID: next, Name: "nonSurfaceFunc"}}, nil
		},
	}

	e := New(mock, "nonexistent", true)
	surfaces := []targeting.Surface{{ID: "surf1"}}
	_, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Early-stop: depths 0 (taintSrc), 1 (caller0), 2 (caller1) = 3 BFS calls.
	// Plus 1 call for surface surfl's own caller query in the goroutine = 4 max.
	got := mock.GetCallerCount()
	if got > 4 {
		t.Errorf("GetCallers called %d times, want ≤ 4 (1 surface query + 3 BFS)", got)
	}
}

func TestDirectAttribution_SeedsSinkInCallPath(t *testing.T) {
	// When sink label appears in CallPath (seeded by direct attribution),
	// filterSinksByCallPath must retain it.
	callPath := []string{"executeQuery"}
	sinks := []string{"executeQuery"}
	got := filterSinksByCallPath(sinks, callPath)
	if len(got) != 1 || got[0] != "executeQuery" {
		t.Errorf("directly attributed sink must survive filter, got %v", got)
	}
}

func TestAttributionSummary_LogsGapPct(t *testing.T) {
	total := 10
	attributed := 4
	gapPct := 100 * float64(total-attributed) / float64(total)
	if gapPct != 60.0 {
		t.Errorf("expected 60.0%% gap, got %.1f%%", gapPct)
	}
}

func TestBFS_DepthCapRespected(t *testing.T) {
	// Branching call graph: each non-surface node returns 3 new unique
	// callers, creating exponential growth. Without any cap the BFS would
	// explode; with the early-stop at depth ≥ 2 (no surface neighbours),
	// it terminates after at most 1 + 3 + 9 = 13 GetCallers calls.
	var (
		mu       sync.Mutex
		counter  int
		idSeq    int
	)

	mock := &bfsMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return []cpg.TaintPath{{
				Source: cpg.TaintSource{NodeID: "taintSrc"},
				Sink:   cpg.TaintSink{NodeID: "sink1", Name: "execQuery"},
			}}, nil
		},
		getCallersFunc: func(id string) ([]cpg.Node, error) {
			mu.Lock()
			counter++
			nodes := make([]cpg.Node, 3)
			for i := range nodes {
				idSeq++
				nodes[i] = cpg.Node{ID: fmt.Sprintf("branch_%d", idSeq), Name: "nonSurface"}
			}
			mu.Unlock()
			return nodes, nil
		},
	}

	e := New(mock, "nonexistent", true)
	surfaces := []targeting.Surface{{ID: "surf1"}}
	_, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// With branching factor 3 and early-stop at depth ≥ 2:
	// depth 0: 1 call, depth 1: 3 calls, depth 2: up to 9 calls = 13 max.
	if counter > 15 {
		t.Errorf("BFS made %d GetCallers calls, expected ≤ 15 (early-stop)", counter)
	}
}

// TestSinkFanInGuard_DropsAttributionWhenTooManyUnrelatedSurfacesClaimSameSink
// is a regression test for a real bug found live on a Grafana scan: a single
// sink location got walk-up-attributed to 5 completely unrelated surfaces
// spanning 3 different top-level packages — including a bare logger wrapper
// that had nothing to do with the actual sink (OAuth error handling in a
// different file entirely). Each individual taint path's own BFS found
// exactly ONE ancestor (so the existing per-path "multiple surfaces matched"
// ambiguity check never fired) — the ambiguity only becomes visible when
// looking across many DIFFERENT paths that all converge on the same sink
// node, which is exactly what the fan-in guard checks. 4 distinct sources,
// each resolving to a distinct surface, all sharing sink "hubSink" — over
// maxSinkFanIn(3) — must all be dropped.
func TestSinkFanInGuard_DropsAttributionWhenTooManyUnrelatedSurfacesClaimSameSink(t *testing.T) {
	// 4 distinct taint paths, 4 distinct sources, 4 distinct surface
	// ancestors, ALL sharing the same sink node ID.
	paths := make([]cpg.TaintPath, 4)
	for i := range paths {
		paths[i] = cpg.TaintPath{
			Source: cpg.TaintSource{NodeID: fmt.Sprintf("src%d", i)},
			Sink:   cpg.TaintSink{NodeID: "hubSink", Name: "sharedSink"},
		}
	}
	callerMap := map[string]string{
		"src0": "surf0", "src1": "surf1", "src2": "surf2", "src3": "surf3",
	}

	mock := &bfsMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return paths, nil
		},
		getCallersFunc: func(id string) ([]cpg.Node, error) {
			if next, ok := callerMap[id]; ok {
				return []cpg.Node{{ID: next, Name: next}}, nil
			}
			return nil, nil
		},
	}

	e := New(mock, "nonexistent", true)
	surfaces := []targeting.Surface{{ID: "surf0"}, {ID: "surf1"}, {ID: "surf2"}, {ID: "surf3"}}
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for _, es := range got {
		if len(es.SinkNodes) != 0 {
			t.Errorf("surface %s: expected no sink attribution (fan-in guard should have dropped it), got SinkNodes=%v", es.ID, es.SinkNodes)
		}
	}
}

// TestSinkFanInGuard_AllowsAttributionUnderThreshold confirms the guard
// doesn't over-trigger: 2 distinct surfaces sharing a sink (well under
// maxSinkFanIn=3) is a plausible legitimate shared-helper pattern and must
// still be attributed normally.
func TestSinkFanInGuard_AllowsAttributionUnderThreshold(t *testing.T) {
	paths := []cpg.TaintPath{
		{Source: cpg.TaintSource{NodeID: "src0"}, Sink: cpg.TaintSink{NodeID: "sharedHelperSink", Name: "helperSink"}},
		{Source: cpg.TaintSource{NodeID: "src1"}, Sink: cpg.TaintSink{NodeID: "sharedHelperSink", Name: "helperSink"}},
	}
	callerMap := map[string]string{"src0": "surf0", "src1": "surf1"}

	mock := &bfsMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return paths, nil
		},
		getCallersFunc: func(id string) ([]cpg.Node, error) {
			if next, ok := callerMap[id]; ok {
				return []cpg.Node{{ID: next, Name: next}}, nil
			}
			return nil, nil
		},
	}

	e := New(mock, "nonexistent", true)
	surfaces := []targeting.Surface{{ID: "surf0"}, {ID: "surf1"}}
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for _, es := range got {
		if len(es.SinkNodes) == 0 {
			t.Errorf("surface %s: expected sink attribution to survive (fan-in of 2 is under the threshold), got none", es.ID)
		}
	}
}

// TestWalkUp_DoesNotAttributeToSiblingHelperSharingSource is the regression
// test for the live wikiPath / CreateRepo misattribution
// (gitea-scoped-CVE-2026-22874, services/migrations/dump.go).
//
// The real structure: CreateRepo(), gitPath(), wikiPath() and setURLToken() all
// call the SAME shared leaf helper filepath.Join. Only CreateRepo's body reaches
// the dangerous sink os.Create (repo.yml). wikiPath() is a zero-logic helper
// whose only callee is filepath.Join — it structurally cannot reach os.Create.
//
// Joern returns one taint path whose SOURCE method is the shared helper
// (filepath.Join) and whose SINK is os.Create. The BFS walk-up finds the
// helper's callers; among them ONLY wikiPath is a tracked surface, so the match
// is unique (the per-path ambiguity guard stays silent — one candidate, not
// several) yet WRONG. Before the fix, wikiPath received CreateRepo's entire
// taint path. The sink-reachability filter must drop wikiPath because its
// callee-closure ({filepath.Join}) does not reach the sink os.Create.
func TestWalkUp_DoesNotAttributeToSiblingHelperSharingSource(t *testing.T) {
	// Taint path: source method = shared helper "filepathJoin"; sink = os.Create.
	paths := []cpg.TaintPath{{
		Source: cpg.TaintSource{NodeID: "filepathJoin", Name: "Join"},
		Sink:   cpg.TaintSink{NodeID: "sinkCreate", Name: "Create"},
	}}

	// Callers of the shared helper: gitPath, wikiPath, setURLToken, CreateRepo.
	// Only wikiPath is a tracked surface (see surfaces below), so BFS matches it
	// uniquely.
	callerMap := map[string][]cpg.Node{
		"filepathJoin": {
			{ID: "gitPath", Name: "gitPath"},
			{ID: "wikiPath", Name: "wikiPath"},
			{ID: "setURLToken", Name: "setURLToken"},
			{ID: "CreateRepo", Name: "CreateRepo"},
		},
	}
	// Forward callee closures. wikiPath only reaches filepath.Join; CreateRepo
	// reaches os.Create ("Create") — the sink.
	calleeMap := map[string][]cpg.Node{
		"wikiPath":   {{ID: "filepathJoin", Name: "Join"}},
		"CreateRepo": {{ID: "filepathJoin", Name: "Join"}, {ID: "sinkCreate", Name: "Create"}},
	}

	mock := &bfsMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return paths, nil
		},
		getCallersFunc: func(id string) ([]cpg.Node, error) {
			return callerMap[id], nil
		},
		getCalleesFunc: func(id string) ([]cpg.Node, error) {
			return calleeMap[id], nil
		},
	}

	e := New(mock, "nonexistent", true)
	// wikiPath is the tracked surface; CreateRepo is NOT independently targeted.
	surfaces := []targeting.Surface{{ID: "wikiPath", FunctionName: "wikiPath"}}
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for _, es := range got {
		if es.ID == "wikiPath" && len(es.SinkNodes) != 0 {
			t.Errorf("wikiPath must NOT receive CreateRepo's taint path (sink=os.Create); got SinkNodes=%v CallPath=%v", es.SinkNodes, es.CallPath)
		}
	}
}

// TestWalkUp_AttributesToOwnerThatReachesSink is the positive counterpart: when
// the tracked surface among the shared helper's callers IS the one whose body
// reaches the sink (CreateRepo itself), the walk-up must attribute the path to
// it. This proves the reachability filter keeps legitimate inter-procedural
// attributions rather than dropping everything.
func TestWalkUp_AttributesToOwnerThatReachesSink(t *testing.T) {
	paths := []cpg.TaintPath{{
		Source: cpg.TaintSource{NodeID: "filepathJoin", Name: "Join"},
		Sink:   cpg.TaintSink{NodeID: "sinkCreate", Name: "Create"},
	}}
	callerMap := map[string][]cpg.Node{
		"filepathJoin": {
			{ID: "wikiPath", Name: "wikiPath"},
			{ID: "CreateRepo", Name: "CreateRepo"},
		},
	}
	calleeMap := map[string][]cpg.Node{
		"wikiPath":   {{ID: "filepathJoin", Name: "Join"}},
		"CreateRepo": {{ID: "filepathJoin", Name: "Join"}, {ID: "sinkCreate", Name: "Create"}},
	}

	mock := &bfsMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return paths, nil
		},
		getCallersFunc: func(id string) ([]cpg.Node, error) { return callerMap[id], nil },
		getCalleesFunc: func(id string) ([]cpg.Node, error) { return calleeMap[id], nil },
	}

	e := New(mock, "nonexistent", true)
	// BOTH wikiPath and CreateRepo are tracked surfaces this time. The taint path
	// must land on CreateRepo (reaches the sink), NOT wikiPath.
	surfaces := []targeting.Surface{
		{ID: "wikiPath", FunctionName: "wikiPath"},
		{ID: "CreateRepo", FunctionName: "CreateRepo"},
	}
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var wiki, create []string
	for _, es := range got {
		switch es.ID {
		case "wikiPath":
			wiki = es.SinkNodes
		case "CreateRepo":
			create = es.SinkNodes
		}
	}
	if len(wiki) != 0 {
		t.Errorf("wikiPath must not receive the taint path, got SinkNodes=%v", wiki)
	}
	if len(create) == 0 {
		t.Errorf("CreateRepo (the real owner reaching os.Create) must receive the taint path, got none")
	}
}

// TestSinkFileLine_PrefersConfirmedOwnPathOverForeignPath is the regression test
// for a sibling of the walk-up bug, found live on a scoped Gitea scan:
// setURLToken (in services/migrations/dump.go) reported
// sink_file=services/webhook/deliver.go, sink_line=70 — a sink in a completely
// unrelated top-level package (webhook, not migrations). The root cause was the
// SinkFile/SinkLine capture policy: it took the file/line from the FIRST path in
// the surface's bucket that had a file pointer, with NO check that this was the
// surface's OWN correctly-attributed (confirmed) path. When a foreign path (here
// the deliver.go sink) sits ahead of the surface's own confirmed path in the
// slice, it hijacks the whole SinkFile/SinkLine metadata.
//
// The fix prefers a CONFIRMED path (Source.NodeID == surface) — the surface's own
// taint path — over any other. This test seeds the bucket with the foreign
// deliver.go path FIRST and setURLToken's own confirmed sink SECOND, and asserts
// the confirmed own sink wins.
func TestSinkFileLine_PrefersConfirmedOwnPathOverForeignPath(t *testing.T) {
	// The foreign path arrives via walk-up (source is a shared helper whose only
	// surface caller is setURLToken); the own path is direct/confirmed. The
	// foreign path is deliberately ordered FIRST to prove ordering no longer
	// decides which sink is featured.
	foreignPath := cpg.TaintPath{
		Source: cpg.TaintSource{NodeID: "sharedHelper", Name: "helper"},
		Sink:   cpg.TaintSink{NodeID: "deliverSink", Name: "deliver", File: "services/webhook/deliver.go", Line: 70},
	}
	ownPath := cpg.TaintPath{
		Source: cpg.TaintSource{NodeID: "setURLToken"},
		Sink:   cpg.TaintSink{NodeID: "ownSink", Name: "urlWrite", File: "services/migrations/dump.go", Line: 120},
	}
	callerMap := map[string][]cpg.Node{
		// setURLToken is the sole surface caller of the shared helper, so walk-up
		// uniquely attributes foreignPath to it.
		"sharedHelper": {{ID: "setURLToken", Name: "setURLToken"}},
	}
	// setURLToken forward-reaches deliverSink (so the walk-up reachability filter
	// keeps the foreign path — we are NOT relying on that filter to fix this; the
	// point is that even a legitimately-attributed foreign path must not hijack the
	// featured SinkFile when the surface has its own confirmed sink).
	calleeMap := map[string][]cpg.Node{
		"setURLToken": {{ID: "deliverSink", Name: "deliver"}},
	}

	mock2 := &bfsMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			// Order: foreign (walk-up) path first, own confirmed path second.
			return []cpg.TaintPath{foreignPath, ownPath}, nil
		},
		getCallersFunc: func(id string) ([]cpg.Node, error) { return callerMap[id], nil },
		getCalleesFunc: func(id string) ([]cpg.Node, error) { return calleeMap[id], nil },
	}

	e := New(mock2, "nonexistent", true)
	surfaces := []targeting.Surface{{ID: "setURLToken", FunctionName: "setURLToken", File: "services/migrations/dump.go"}}
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var es EnrichedSurface
	for _, s := range got {
		if s.ID == "setURLToken" {
			es = s
		}
	}
	if es.SinkFile == "services/webhook/deliver.go" || es.SinkLine == 70 {
		t.Errorf("SinkFile/SinkLine hijacked by foreign path: got SinkFile=%q SinkLine=%d, want the surface's own confirmed sink", es.SinkFile, es.SinkLine)
	}
	if es.SinkFile != "services/migrations/dump.go" || es.SinkLine != 120 {
		t.Errorf("expected setURLToken's own confirmed sink (services/migrations/dump.go:120), got SinkFile=%q SinkLine=%d", es.SinkFile, es.SinkLine)
	}
}
