package targeting

import (
	"testing"

	"github.com/stretchr/testify/assert"

	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
)

func TestDetectSecondOrder_SurfaceMetadataPopulated(t *testing.T) {
	cg := cpg.CallGraph{
		"source1":  {"storage1"},
		"storage1": {"sink1"},
		"sink1":    {},
	}

	methods := []cpg.Node{
		{ID: "source1", Type: cpg.NodeMethod, Name: "handleRequest", File: "/project/controllers/api.java", Line: 42},
		{ID: "storage1", Type: cpg.NodeMethod, Name: "loadFromDB", File: "/project/db/repository.java", Line: 100},
		{ID: "sink1", Type: cpg.NodeMethod, Name: "writeResponse", File: "/project/io/output.java", Line: 200},
	}

	fileClass := map[string]FileClass{
		"/project/controllers/api.java": {Path: "/project/controllers/api.java", Bound: BoundarySource},
		"/project/db/repository.java":   {Path: "/project/db/repository.java", Bound: BoundaryStorage},
		"/project/io/output.java":       {Path: "/project/io/output.java", Bound: BoundarySink},
	}

	sourceReachable := map[string]bool{"source1": true, "storage1": true, "sink1": true}
	backwardReachable := map[string]bool{"source1": true, "storage1": true, "sink1": true}

	reverseCG := buildReverseCG(cg)
	surfaces := DetectSecondOrder(cg, reverseCG, methods, fileClass, sourceReachable, backwardReachable, "")
	if len(surfaces) == 0 {
		t.Fatal("expected at least one second-order surface")
	}
	for _, s := range surfaces {
		if s.IsSecondOrder {
			if s.File == "" {
				t.Errorf("surface %s: expected File to be populated", s.ID)
			}
			if s.FunctionName == "" {
				t.Errorf("surface %s: expected FunctionName to be populated", s.ID)
			}
			if s.Line == 0 {
				t.Errorf("surface %s: expected Line > 0", s.ID)
			}
		}
	}
}

// TestDetectSecondOrder_NoSurfacesWithoutGenuineExternalSource is a
// regression guard for a real over-approximation bug found while building a
// Targeting recall canary elsewhere: DetectSecondOrder computed
// storageWriters (sourceReachable ∩ storageReachable — i.e. "is this storage
// write actually driven by something reachable from a genuine external-input
// source") but never used that variable to gate its output. The final loop
// only checked backwardReachable (can this reach a sink), so ANY function
// backward-reachable from both a sink and a storage-tagged file was labeled
// second-order — even when storageWriters was provably empty, meaning
// nothing was actually attacker-reachable at all. This was the mirror-image
// problem to the indirect-registration recall gap in targeting_test.go: that
// one silently dropped a real surface, this one silently fabricated one.
//
// Fixed by gating DetectSecondOrder's output on len(storageWriters) == 0
// (second_order.go): second-order injection cannot structurally apply if no
// genuine external-input source reaches any storage write.
func TestDetectSecondOrder_NoSurfacesWithoutGenuineExternalSource(t *testing.T) {
	// caller1 calls storage1 (a storage-tagged method). Nothing reaches
	// either of them from a real external-input source — sourceReachable
	// is deliberately empty, representing "no attacker-controlled path
	// exists to this write at all" (e.g. an internal cron job, not a
	// request handler).
	cg := cpg.CallGraph{
		"caller1":  {"storage1"},
		"storage1": {},
	}
	methods := []cpg.Node{
		{ID: "caller1", Type: cpg.NodeMethod, Name: "internalCronJob", File: "/project/internal/cron.java", Line: 10},
		{ID: "storage1", Type: cpg.NodeMethod, Name: "writeCache", File: "/project/db/cache.java", Line: 50},
	}
	fileClass := map[string]FileClass{
		"/project/db/cache.java": {Path: "/project/db/cache.java", Bound: BoundaryStorage},
	}

	sourceReachable := map[string]bool{} // nothing is genuinely source-reachable
	backwardReachable := map[string]bool{"caller1": true, "storage1": true}

	reverseCG := buildReverseCG(cg)
	surfaces := DetectSecondOrder(cg, reverseCG, methods, fileClass, sourceReachable, backwardReachable, "")

	// No real source reaches either function, so storageWriters is empty and
	// no surfaces should be reported.
	assert.Empty(t, surfaces, "no surfaces should be reported when no genuine external source reaches any storage write")
}

// TestDetectSecondOrder_ThinAccessorCreditsCaller reproduces the exact
// GetWebhookByID/Deliver scenario. The storage-reader function (reader) is a
// thin accessor: it calls into storage and returns the freshly-read struct,
// but has NO forward path to a sink of its own. Its DIRECT CALLER (deliver)
// takes that freshly-read, potentially-tainted data and passes it onward
// toward a sink. Before the one-hop fallback, this whole class of surface was
// invisible because the final filter required the reader ITSELF to satisfy
// backwardReachable. Now the caller is correctly credited.
func TestDetectSecondOrder_ThinAccessorCreditsCaller(t *testing.T) {
	// deliver -> reader (thin accessor into storage; no forward path to sink)
	// deliver -> sink   (deliver is where the dangerous outbound use happens)
	cg := cpg.CallGraph{
		"source":  {"reader"}, // a genuine external source reaches the storage read
		"deliver": {"reader", "sink"},
		"reader":  {"storage"}, // thin accessor: only calls into storage
		"storage": {},
		"sink":    {},
	}
	methods := []cpg.Node{
		{ID: "source", Type: cpg.NodeMethod, Name: "createWebhook", File: "/project/routers/webhook.go", Line: 20},
		{ID: "deliver", Type: cpg.NodeMethod, Name: "Deliver", File: "/project/services/webhook/deliver.go", Line: 55},
		{ID: "reader", Type: cpg.NodeMethod, Name: "GetWebhookByID", File: "/project/models/webhook/webhook.go", Line: 100},
		{ID: "storage", Type: cpg.NodeMethod, Name: "GetEngine", File: "/project/models/db/context.go", Line: 200},
		{ID: "sink", Type: cpg.NodeMethod, Name: "httpDo", File: "/project/modules/http/client.go", Line: 300},
	}
	fileClass := map[string]FileClass{
		"/project/models/webhook/webhook.go": {Path: "/project/models/webhook/webhook.go", Bound: BoundaryStorage},
	}

	// A genuine external source reaches the storage read, so storageWriters is
	// non-empty and second-order detection is structurally applicable.
	sourceReachable := map[string]bool{"source": true, "reader": true, "storage": true}
	// reader has NO forward path to a sink (not backwardReachable); deliver does.
	backwardReachable := map[string]bool{"deliver": true, "sink": true}

	reverseCG := buildReverseCG(cg)
	surfaces := DetectSecondOrder(cg, reverseCG, methods, fileClass, sourceReachable, backwardReachable, "")

	ids := make(map[string]bool)
	for _, s := range surfaces {
		ids[s.ID] = true
		assert.True(t, s.IsSecondOrder, "surface %s should be marked second-order", s.ID)
	}
	assert.True(t, ids["deliver"], "the direct caller (Deliver) should be identified as the second-order surface")
	assert.False(t, ids["reader"], "the thin accessor itself has no forward path to a sink and should not be a surface")
}

// TestDetectSecondOrder_InconclusiveCallerDropped is the negative guard proving
// we did NOT start crediting every caller unconditionally. Here the storage
// reader has no forward path to a sink AND neither does its caller — a
// genuinely inconclusive case. Neither should be flagged: the "prefer dropping
// over guessing" guarantee still holds after a one-hop check comes up empty.
func TestDetectSecondOrder_InconclusiveCallerDropped(t *testing.T) {
	cg := cpg.CallGraph{
		"source":  {"reader"},
		"caller":  {"reader"}, // caller does NOT reach any sink
		"reader":  {"storage"},
		"storage": {},
	}
	methods := []cpg.Node{
		{ID: "source", Type: cpg.NodeMethod, Name: "createThing", File: "/project/routers/thing.go", Line: 20},
		{ID: "caller", Type: cpg.NodeMethod, Name: "logThing", File: "/project/services/thing/log.go", Line: 55},
		{ID: "reader", Type: cpg.NodeMethod, Name: "GetThingByID", File: "/project/models/thing/thing.go", Line: 100},
		{ID: "storage", Type: cpg.NodeMethod, Name: "GetEngine", File: "/project/models/db/context.go", Line: 200},
	}
	fileClass := map[string]FileClass{
		"/project/models/thing/thing.go": {Path: "/project/models/thing/thing.go", Bound: BoundaryStorage},
	}

	sourceReachable := map[string]bool{"source": true, "reader": true, "storage": true}
	// Neither reader nor either of its callers (source, caller) has a forward
	// path to a sink — a genuinely inconclusive case.
	backwardReachable := map[string]bool{}

	reverseCG := buildReverseCG(cg)
	surfaces := DetectSecondOrder(cg, reverseCG, methods, fileClass, sourceReachable, backwardReachable, "")

	assert.Empty(t, surfaces, "no surface should be flagged when neither the storage reader nor its caller reaches a sink")
}

// TestDetectSecondOrder_RelativeCPGPaths_MatchAgainstRoot is a regression
// test for a real bug: Joern CPG node File values are project-relative (the
// convention every real scan actually produces — see e.g. targeting.go's
// Run(), which joins with root before every fileClass lookup), but this
// function previously skipped any method whose File wasn't already
// absolute instead of resolving it against root. Since real File values are
// never pre-absolute, every method was silently excluded on every real
// scan — this function detected nothing in production, ever, and the only
// reason the test above passed was that its fixture used already-absolute
// paths, which never exercises the resolution path a real scan needs.
func TestDetectSecondOrder_RelativeCPGPaths_MatchAgainstRoot(t *testing.T) {
	const root = "/Users/dev/project"
	cg := cpg.CallGraph{
		"source1":  {"storage1"},
		"storage1": {"sink1"},
		"sink1":    {},
	}
	methods := []cpg.Node{
		{ID: "source1", Type: cpg.NodeMethod, Name: "handleRequest", File: "controllers/api.java", Line: 42},
		{ID: "storage1", Type: cpg.NodeMethod, Name: "loadFromDB", File: "db/repository.java", Line: 100},
		{ID: "sink1", Type: cpg.NodeMethod, Name: "writeResponse", File: "io/output.java", Line: 200},
	}
	fileClass := map[string]FileClass{
		root + "/controllers/api.java": {Path: root + "/controllers/api.java", Bound: BoundarySource},
		root + "/db/repository.java":   {Path: root + "/db/repository.java", Bound: BoundaryStorage},
		root + "/io/output.java":       {Path: root + "/io/output.java", Bound: BoundarySink},
	}
	sourceReachable := map[string]bool{"source1": true, "storage1": true, "sink1": true}
	backwardReachable := map[string]bool{"source1": true, "storage1": true, "sink1": true}

	reverseCG := buildReverseCG(cg)
	surfaces := DetectSecondOrder(cg, reverseCG, methods, fileClass, sourceReachable, backwardReachable, root)
	if len(surfaces) == 0 {
		t.Fatal("expected at least one second-order surface with realistic relative CPG paths — " +
			"if this fails, the relative-to-root path resolution regressed")
	}
}
