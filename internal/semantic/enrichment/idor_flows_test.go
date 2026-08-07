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

package enrichment

import (
	"context"
	"testing"

	"github.com/hoangharry-tm/zerotrust/internal/semantic/targeting"
	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
)

// idorMockGraph implements cpg.Graph for IDOR-flow tests, embedding the
// interface so unused methods default to a nil call (panic) unless overridden.
type idorMockGraph struct {
	cpg.Graph
	paramsByID      map[string][]cpg.Node
	projectWideFunc func(ids []string, lang string) ([]cpg.TaintPath, error)
}

func (m *idorMockGraph) GetParameters(functionID string) ([]cpg.Node, error) {
	return m.paramsByID[functionID], nil
}

func (m *idorMockGraph) GetCallers(string) ([]cpg.Node, error) { return nil, nil }
func (m *idorMockGraph) GetCallees(string) ([]cpg.Node, error) { return nil, nil }
func (m *idorMockGraph) QueryNodesByFile(string, cpg.NodeType) ([]cpg.Node, error) {
	return nil, nil
}
func (m *idorMockGraph) ProjectWideTaintPaths(ids []string, lang string) ([]cpg.TaintPath, error) {
	if m.projectWideFunc != nil {
		return m.projectWideFunc(ids, lang)
	}
	return nil, nil
}

// ─── Part A: ownership-check detection ─────────────────────────────────────

func TestHasOwnershipCheckOnPath_PositiveMatch(t *testing.T) {
	path := cpg.TaintPath{
		IntermediateNodes: []cpg.Node{
			{Code: `id := c.Param("id")`},
			{Code: `if resource.OwnerID == currentUser.ID {`},
			{Code: `db.Delete(resource)`},
		},
	}
	if !hasOwnershipCheckOnPath(path) {
		t.Error("expected ownership check to be detected on path with '.OwnerID ==' comparison")
	}
}

func TestHasOwnershipCheckOnPath_NoMatch(t *testing.T) {
	path := cpg.TaintPath{
		IntermediateNodes: []cpg.Node{
			{Code: `id := c.Param("id")`},
			{Code: `record := repo.FindByID(id)`},
			{Code: `db.Delete(record)`},
		},
	}
	if hasOwnershipCheckOnPath(path) {
		t.Error("expected no ownership check on path with zero ownership evidence")
	}
}

func TestHasOwnershipCheckOnPath_PythonSessionCheck(t *testing.T) {
	path := cpg.TaintPath{
		IntermediateNodes: []cpg.Node{
			{Code: `record_id = request.args.get('record_id')`},
			{Code: `if record.owner_id == session["user_id"]:`},
		},
	}
	if !hasOwnershipCheckOnPath(path) {
		t.Error("expected ownership check to be detected via session[\"user_id\"] pattern")
	}
}

func TestHasOwnershipCheckOnPath_JavaSpringSecurity(t *testing.T) {
	path := cpg.TaintPath{
		IntermediateNodes: []cpg.Node{
			{Code: `Long id = Long.parseLong(request.getParameter("id"));`},
			{Code: `Objects.equals(record.getOwnerId(), authentication.getName())`},
		},
	}
	if !hasOwnershipCheckOnPath(path) {
		t.Error("expected ownership check to be detected via Objects.equals/getOwnerId pattern")
	}
}

func TestHasOwnershipCheckOnPath_EmptyPath(t *testing.T) {
	if hasOwnershipCheckOnPath(cpg.TaintPath{}) {
		t.Error("expected no ownership check on an empty path")
	}
}

// ─── Part B: parameter provenance ──────────────────────────────────────────

func TestDetectExternalParam_GoGinParam(t *testing.T) {
	params := []cpg.Node{{Name: "c"}}
	code := `func Refresh(c *gin.Context) {
		id := c.Param("id")
		record := repo.FindByID(id)
		db.Save(record)
	}`
	got := detectExternalParam(params, code, "go")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (fallback to extracted key, no CPG param matched)", got, "id")
	}
}

func TestDetectExternalParam_JavaPathVariableMatchesRealParam(t *testing.T) {
	params := []cpg.Node{{Name: "userId"}, {Name: "request"}}
	code := `@GetMapping("/users/{userId}")
	public User getUser(@PathVariable Long userId) {
		return userRepository.findById(userId);
	}`
	got := detectExternalParam(params, code, "java")
	if got != "userId" {
		t.Errorf("detectExternalParam() = %q, want %q (real CPG parameter matched)", got, "userId")
	}
}

func TestDetectExternalParam_PythonFlaskRouteTemplate(t *testing.T) {
	params := []cpg.Node{{Name: "user_id"}}
	code := `@app.route("/users/<int:user_id>")
def get_user(user_id):
    return db.session.query(User).get(user_id)`
	got := detectExternalParam(params, code, "python")
	if got != "user_id" {
		t.Errorf("detectExternalParam() = %q, want %q", got, "user_id")
	}
}

func TestDetectExternalParam_NoRequestBindingFound(t *testing.T) {
	params := []cpg.Node{{Name: "internalID"}}
	code := `func computeChecksum(internalID string) string {
		return hash(internalID)
	}`
	got := detectExternalParam(params, code, "go")
	if got != "" {
		t.Errorf("detectExternalParam() = %q, want empty (no request-binding pattern present, must not fabricate a param)", got)
	}
}

func TestDetectExternalParam_GoFiberParams(t *testing.T) {
	params := []cpg.Node{{Name: "c"}}
	code := `app.Get("/user/:id", func(c fiber.Ctx) error {
		id := c.Params("id")
		record := repo.FindByID(id)
		db.Save(record)
		return nil
	})`
	got := detectExternalParam(params, code, "go")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (Fiber c.Params)", got, "id")
	}
}

func TestDetectExternalParam_GoChiURLParam(t *testing.T) {
	params := []cpg.Node{{Name: "r"}}
	code := `func GetUser(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		record := repo.FindByID(id)
		db.Save(record)
	}`
	got := detectExternalParam(params, code, "go")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (chi.URLParam)", got, "id")
	}
}

func TestDetectExternalParam_GoHTTPRouterByName(t *testing.T) {
	params := []cpg.Node{{Name: "ps"}}
	code := `func Hello(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		id := ps.ByName("id")
		record := repo.FindByID(id)
		db.Save(record)
	}`
	got := detectExternalParam(params, code, "go")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (httprouter ps.ByName)", got, "id")
	}
}

func TestDetectExternalParam_JavaJAXRSPathParamMatchesRealParam(t *testing.T) {
	params := []cpg.Node{{Name: "id"}}
	code := `@GET
	@Path("path/{id}")
	public String loginPath(@PathParam("id") String id) {
		return userRepository.findById(id);
	}`
	got := detectExternalParam(params, code, "java")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (JAX-RS @PathParam)", got, "id")
	}
}

func TestDetectExternalParam_JavaJavalinPathParam(t *testing.T) {
	params := []cpg.Node{{Name: "ctx"}}
	code := `app.get("/hello/{id}", ctx -> {
		String id = ctx.pathParam("id");
		User user = userRepository.findById(id);
		ctx.json(user);
	});`
	got := detectExternalParam(params, code, "java")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (Javalin ctx.pathParam)", got, "id")
	}
}

func TestDetectExternalParam_JavaMicronautQueryValueMatchesRealParam(t *testing.T) {
	params := []cpg.Node{{Name: "id"}}
	code := `@Get("/users")
	public HttpResponse<User> getUser(@QueryValue String id) {
		return HttpResponse.ok(userRepository.findById(id));
	}`
	got := detectExternalParam(params, code, "java")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (Micronaut @QueryValue)", got, "id")
	}
}

func TestDetectExternalParam_PythonTornadoGetArgument(t *testing.T) {
	params := []cpg.Node{{Name: "id"}}
	code := `class UserHandler(tornado.web.RequestHandler):
    def get(self):
        id = self.get_argument("id")
        user = db.session.query(User).get(id)
        self.write(user)`
	got := detectExternalParam(params, code, "python")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (Tornado self.get_argument)", got, "id")
	}
}

func TestDetectExternalParam_PythonStarlettePathParams(t *testing.T) {
	params := []cpg.Node{{Name: "postid"}}
	code := `async def post(request):
    postid = request.path_params.get("postid")
    return db.session.query(Post).get(postid)`
	got := detectExternalParam(params, code, "python")
	if got != "postid" {
		t.Errorf("detectExternalParam() = %q, want %q (Starlette request.path_params)", got, "postid")
	}
}

func TestDetectExternalParam_PythonBottleQueryAttribute(t *testing.T) {
	params := []cpg.Node{{Name: "forum_id"}}
	code := `@route('/forum')
def display_forum():
    forum_id = request.query.id
    return db.session.query(Forum).get(forum_id)`
	got := detectExternalParam(params, code, "python")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (Bottle request.query.id)", got, "id")
	}
}

func TestDetectExternalParam_PythonFalconResourceSignature(t *testing.T) {
	params := []cpg.Node{{Name: "id"}}
	code := `class UserResource:
    def on_get(self, req, resp, id):
        resp.media = db.session.query(User).get(id)`
	got := detectExternalParam(params, code, "python")
	if got != "id" {
		t.Errorf("detectExternalParam() = %q, want %q (Falcon on_get signature param)", got, "id")
	}
}

func TestDetectExternalParam_PythonDRFKwargsPk(t *testing.T) {
	params := []cpg.Node{{Name: "pk"}}
	code := `class UserDetail(APIView):
    def get_object(self):
        pk = self.kwargs['pk']
        return User.objects.get(pk=pk)`
	got := detectExternalParam(params, code, "python")
	if got != "pk" {
		t.Errorf("detectExternalParam() = %q, want %q (DRF self.kwargs['pk'])", got, "pk")
	}
}

// ─── DetectIDORFlows: field population, no placeholders ────────────────────

func TestDetectIDORFlows_PopulatesRealSourceParamAndStorageSink(t *testing.T) {
	mock := &idorMockGraph{
		paramsByID: map[string][]cpg.Node{
			"m1": {{Name: "recordID"}},
		},
	}
	e := New(mock, "nonexistent", true)
	surface := targeting.Surface{
		ID:              "m1",
		FunctionName:    "refresh",
		IsIDORCandidate: true,
	}
	es := EnrichedSurface{
		Surface:  surface,
		Code:     `func refresh(recordID string) { record := db.Find(recordID); db.Save(record) }`,
		Language: "go",
		SinkNodes: []string{"db.Save"},
		SinkFile:  "handler.go",
		SinkLine:  42,
	}
	// No request-binding pattern actually present for "recordID" in this
	// snippet — detectExternalParam should legitimately return "".
	flows, err := e.DetectIDORFlows(context.Background(), es, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	if flows[0].SourceParam == "refresh" {
		t.Error("SourceParam must never be hardcoded to the function name")
	}
	if flows[0].StorageSink != "db.Save @ handler.go:42" {
		t.Errorf("StorageSink = %q, want real sink info from SinkNodes/SinkFile/SinkLine, not \"unknown\"", flows[0].StorageSink)
	}
}

func TestDetectIDORFlows_NotIDORCandidate_ReturnsNil(t *testing.T) {
	mock := &idorMockGraph{}
	e := New(mock, "nonexistent", true)
	es := EnrichedSurface{Surface: targeting.Surface{ID: "m1", IsIDORCandidate: false}}
	flows, err := e.DetectIDORFlows(context.Background(), es, nil)
	if err != nil {
		t.Fatal(err)
	}
	if flows != nil {
		t.Errorf("expected nil flows for non-IDOR-candidate surface, got %v", flows)
	}
}

// ─── Enrich-level suppression / recall tests ───────────────────────────────

// TestEnrich_SuppressesIDORCandidateWhenOwnershipCheckFound is the positive
// case: a surface promoted to SurfaceIDORCandidate by targeting's name-only
// heuristic, whose taint path shows a genuine ownership check, must be
// demoted (IsIDORCandidate=false, Kind no longer SurfaceIDORCandidate) —
// real evidence of safety suppresses the name-based false positive.
func TestEnrich_SuppressesIDORCandidateWhenOwnershipCheckFound(t *testing.T) {
	mock := &idorMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return []cpg.TaintPath{{
				Source: cpg.TaintSource{NodeID: "surf1"},
				Sink:   cpg.TaintSink{NodeID: "sink1", Name: "db.Delete"},
				IntermediateNodes: []cpg.Node{
					{Code: `id := c.Param("id")`},
					{Code: `if resource.OwnerID == currentUser.ID {`},
				},
			}}, nil
		},
	}
	e := New(mock, "nonexistent", true)
	surfaces := []targeting.Surface{{
		ID:              "surf1",
		FunctionName:    "getProfile", // matches idorSignals' "profile"
		Kind:            targeting.SurfaceIDORCandidate,
		IsIDORCandidate: true,
	}}
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 enriched surface, got %d", len(got))
	}
	if got[0].IsIDORCandidate {
		t.Error("expected IsIDORCandidate to be suppressed (demoted to false) when a genuine ownership check was found")
	}
	if got[0].Kind == targeting.SurfaceIDORCandidate {
		t.Error("expected Kind to no longer be SurfaceIDORCandidate after ownership-check suppression")
	}
	if len(got[0].ResourceIDFlows) != 1 || !got[0].ResourceIDFlows[0].HasOwnershipCheck {
		t.Error("expected ResourceIDFlows[0].HasOwnershipCheck to be true")
	}
}

// TestEnrich_PreservesIDORCandidateWhenNoOwnershipCheck is the negative case:
// a surface with a genuinely externally-suppliable parameter and NO
// ownership check anywhere on the path must remain a promoted IDOR
// candidate — recall must be preserved, not just precision.
func TestEnrich_PreservesIDORCandidateWhenNoOwnershipCheck(t *testing.T) {
	mock := &idorMockGraph{
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return []cpg.TaintPath{{
				Source: cpg.TaintSource{NodeID: "surf1"},
				Sink:   cpg.TaintSink{NodeID: "sink1", Name: "db.Delete"},
				IntermediateNodes: []cpg.Node{
					{Code: `id := c.Param("id")`},
					{Code: `record := repo.FindByID(id)`}, // no ownership comparison anywhere
				},
			}}, nil
		},
	}
	e := New(mock, "nonexistent", true)
	surfaces := []targeting.Surface{{
		ID:              "surf1",
		FunctionName:    "getProfile",
		Kind:            targeting.SurfaceIDORCandidate,
		IsIDORCandidate: true,
	}}
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 enriched surface, got %d", len(got))
	}
	if !got[0].IsIDORCandidate {
		t.Error("expected IsIDORCandidate to remain true — no ownership check was found, recall must be preserved")
	}
	if got[0].Kind != targeting.SurfaceIDORCandidate {
		t.Errorf("expected Kind to remain SurfaceIDORCandidate, got %v", got[0].Kind)
	}
	if len(got[0].ResourceIDFlows) != 1 || got[0].ResourceIDFlows[0].HasOwnershipCheck {
		t.Error("expected ResourceIDFlows[0].HasOwnershipCheck to be false")
	}
}
