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
	"regexp"
	"strings"

	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
)

// ─── Part A: ownership-check pattern detection ─────────────────────────────
//
// ownershipCheckPatterns are source-text substrings that indicate the code
// on a taint path compares an externally-supplied resource ID against the
// identity of the currently-authenticated principal, or otherwise resolves
// the caller's own identity before using it. A match anywhere on a taint
// path's intermediate nodes (the nodes strictly between the untrusted
// source and the sink — see cpg.TaintPath.IntermediateNodes) is treated as
// evidence of a real ownership check, distinct from mere name-based
// heuristics.
//
// Kept as a single flat list (same style as targeting.idorSignals) rather
// than a per-language map: unlike Part B's request-binding syntax, ownership
// checks are matched directly against Joern's raw Code text for a node, so
// there is no per-language traversal step that needs to select a subset —
// checking the whole list against every node is cheap and harmless (a Java
// pattern will simply never match Go source).
var ownershipCheckPatterns = []string{
	// Go: direct field comparisons and common context/session accessors.
	".UserID ==", ".OwnerID ==", ".UserId ==", ".OwnerId ==",
	".Owner ==", ".AuthorID ==", ".AuthorId ==",
	"CurrentUser(", "currentUser.", "CurrentUserID(",
	"GetUserID(ctx)", "GetUserId(ctx)",
	`ctx.Value("user_id")`, `ctx.Value("userID")`,
	`r.Context().Value(`,
	`session.Values["user_id"]`,

	// Python: session/request principal lookups and common ORM ownership
	// field comparisons (Flask, Django, FastAPI).
	`session["user_id"]`, `session.get("user_id")`,
	`session['user_id']`, `session.get('user_id')`,
	"request.user.id", "request.user.pk",
	"current_user.id", "current_user.get_id(",
	"g.user.id", "get_current_user(",
	"@login_required", "@jwt_required",
	".owner_id ==", ".user_id ==",
	".owner ==", ".author_id ==",

	// Java: Spring Security principal resolution and common getter-based
	// ownership comparisons.
	"getPrincipal()", "SecurityContextHolder.getContext()",
	"authentication.getName()", "principal.getId()",
	"Objects.equals(", ".getOwnerId()", ".getUserId()",
	"@PreAuthorize", "@AuthenticationPrincipal",
	".equals(currentUser", ".equals(principal",
}

// hasOwnershipCheckOnPath reports whether any intermediate node's source
// code on the taint path matches a known ownership-check pattern. Only
// IntermediateNodes are scanned — by construction (see cpg.TaintPath) these
// are the nodes strictly between Source and Sink, i.e. everything that runs
// before the sink is reached, which is exactly where a real ownership check
// must appear to matter.
func hasOwnershipCheckOnPath(path cpg.TaintPath) bool {
	for _, n := range path.IntermediateNodes {
		if n.Code == "" {
			continue
		}
		for _, pat := range ownershipCheckPatterns {
			if strings.Contains(n.Code, pat) {
				return true
			}
		}
	}
	return false
}

// ─── Part B: parameter provenance (externally-suppliable parameter detection) ─
//
// requestBindingPatterns maps a source file extension to the regular
// expressions that recognise request-bound value extraction for that
// language's dominant frameworks (Gin/Echo/gorilla-mux/net/http/Fiber/
// httprouter/chi/fasthttp for Go; Flask/Django/FastAPI/aiohttp.web/Tornado/
// Starlette/Bottle/Falcon/Sanic/Litestar/DRF for Python; Spring/JAX-RS/
// Javalin/Vert.x/Micronaut/Ratpack for Java) — the same framework set already
// recognised as source boundaries by import_boundary.go's sourcePkgPrefixes
// table, MINUS grpc-go. Each regex must have exactly one capture group: the
// name of the externally-suppliable value (a path/query/form key name for
// Go/Python call-style bindings, or the annotated/declared parameter's own
// name for Java/FastAPI/Flask-Django/Falcon declaration-style bindings).
//
// grpc-go is a deliberate omission, not a gap: sourcePkgPrefixes' comment for
// google.golang.org/grpc argues a gRPC server receives external network
// input the same way an HTTP handler does, which is true for BOUNDARY
// classification. But this table answers a narrower question — which
// specific value, among everything the handler can see, is externally
// suppliable — and gRPC's binding shape doesn't fit that question the way
// HTTP path/query/form extraction does. A gRPC method receives one typed
// protobuf request struct (req *pb.GetUserRequest) whose fields are read via
// generated getters (req.GetUserId()) or direct field access (req.UserId);
// every field of that struct is externally suppliable — there is no
// named-key extraction call to distinguish an external value from an
// internal one the way c.Param("id") or @PathVariable do. A regex matching
// req\.Get(\w+)\(\) would fire on every getter call in the file, including
// getters over values already derived from trusted server state, producing
// noise rather than signal, and would defeat the one-capture-group contract
// of "the name of the specific externally-suppliable value" (every field
// name would qualify). The already-safer answer for gRPC is structural, not
// regex-based: the request parameter itself (e.g. "req") is already a real
// CPG PARAMETER node, and any field read off it is inherently
// request-derived — that is a job for taint/dataflow analysis on the method
// parameter, not for this string-provenance table. Left out of scope here.
var requestBindingPatterns = map[string][]*regexp.Regexp{
	".go": {
		// Gin: c.Param("id"), c.Query("id")
		regexp.MustCompile(`\bc\.Param\(\s*"([^"]+)"`),
		regexp.MustCompile(`\bc\.Query\(\s*"([^"]+)"`),
		regexp.MustCompile(`\bc\.PostForm\(\s*"([^"]+)"`),
		regexp.MustCompile(`\bc\.DefaultQuery\(\s*"([^"]+)"`),
		// Echo: ctx.Param("id"), ctx.QueryParam("id")
		regexp.MustCompile(`\b(?:ctx|c)\.QueryParam\(\s*"([^"]+)"`),
		// gorilla/mux: mux.Vars(r)["id"]
		regexp.MustCompile(`mux\.Vars\([^)]*\)\[\s*"([^"]+)"\s*\]`),
		// net/http 1.22+: r.PathValue("id")
		regexp.MustCompile(`\br\.PathValue\(\s*"([^"]+)"`),
		// net/http: r.URL.Query().Get("id"), r.FormValue("id")
		regexp.MustCompile(`r\.URL\.Query\(\)\.Get\(\s*"([^"]+)"`),
		regexp.MustCompile(`\br\.FormValue\(\s*"([^"]+)"`),
		// Fiber: c.Params("id") — verified against gofiber's own Ctx API docs
		// (docs.gofiber.io/api/ctx): "Params(key string, ...) string", e.g.
		// c.Params("name"). Fiber's Query("id") is identical in source-text
		// shape to Gin's c.Query("id") above (also confirmed against Fiber's
		// docs), so it is already covered by the existing Gin pattern above —
		// no separate entry needed.
		regexp.MustCompile(`\bc\.Params\(\s*"([^"]+)"`),
		// httprouter: ps.ByName("id") — verified against
		// pkg.go.dev/github.com/julienschmidt/httprouter: "func (ps Params)
		// ByName(name string) string", used as ps.ByName("name") in a handler
		// receiving httprouter.Params.
		regexp.MustCompile(`\bps\.ByName\(\s*"([^"]+)"`),
		// chi: chi.URLParam(r, "id") — the router's canonical accessor
		// documented at go-chi.io's routing guide.
		regexp.MustCompile(`\bchi\.URLParam\(\s*\w+,\s*"([^"]+)"`),
		// fasthttp: ctx.QueryArgs().Peek("id") — fasthttp itself is a raw
		// server with no built-in path router, so path parameters are
		// supplied by a router layered on top (fasthttprouter,
		// github.com/fasthttp/router); those routers use the same
		// ps.ByName("id")-shaped Params API as httprouter (fasthttprouter is
		// httprouter's fasthttp port), so they're already covered by the
		// ps.ByName pattern above. QueryArgs().Peek is fasthttp's own
		// query-string accessor and needs its own entry.
		regexp.MustCompile(`\.QueryArgs\(\)\.Peek\(\s*"([^"]+)"`),
	},
	".py": {
		// Flask/Django request object access.
		regexp.MustCompile(`request\.args\.get\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`request\.args\[\s*['"]([^'"]+)['"]\s*\]`),
		regexp.MustCompile(`request\.GET\.get\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`request\.GET\[\s*['"]([^'"]+)['"]\s*\]`),
		regexp.MustCompile(`request\.POST\.get\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`request\.POST\[\s*['"]([^'"]+)['"]\s*\]`),
		regexp.MustCompile(`request\.json\.get\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`request\.json\[\s*['"]([^'"]+)['"]\s*\]`),
		regexp.MustCompile(`request\.form\.get\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`request\.form\[\s*['"]([^'"]+)['"]\s*\]`),
		// Flask/FastAPI route decorator path template variables, e.g.
		// @app.route("/users/<int:user_id>") or @app.get("/users/{user_id}").
		regexp.MustCompile(`@\w+\.(?:route|get|post|put|delete|patch)\(\s*['"][^'"]*<(?:\w+:)?(\w+)>`),
		regexp.MustCompile(`@\w+\.(?:route|get|post|put|delete|patch)\(\s*['"][^'"]*\{(\w+)\}`),
		// Django urls.py path converters: path("users/<int:user_id>/", ...).
		regexp.MustCompile(`path\(\s*['"][^'"]*<(?:\w+:)?(\w+)>`),
		// aiohttp.web: request.match_info["name"] / .get("name") — verified
		// against docs.aiohttp.org's Web Server Quickstart, e.g.
		// request.match_info['name'] inside a @routes.get('/{name}') handler.
		// The route decorator itself (@routes.get(...)) already matches the
		// existing @\w+\.(?:route|get|...) decorator pattern above.
		regexp.MustCompile(`request\.match_info\[\s*['"]([^'"]+)['"]\s*\]`),
		regexp.MustCompile(`request\.match_info\.get\(\s*['"]([^'"]+)['"]`),
		// Tornado: self.get_argument("id") (query string) and
		// self.path_kwargs.get("id") (named regex-route groups) — verified
		// against Tornado's tornado.web.RequestHandler docs and test suite.
		regexp.MustCompile(`self\.get_argument\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`self\.path_kwargs\.get\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`self\.path_kwargs\[\s*['"]([^'"]+)['"]\s*\]`),
		// Starlette (and FastAPI, which is built on it): request.path_params
		// and request.query_params — verified against starlette.dev/requests.
		regexp.MustCompile(`request\.path_params\[\s*['"]([^'"]+)['"]\s*\]`),
		regexp.MustCompile(`request\.path_params\.get\(\s*['"]([^'"]+)['"]`),
		regexp.MustCompile(`request\.query_params\[\s*['"]([^'"]+)['"]\s*\]`),
		regexp.MustCompile(`request\.query_params\.get\(\s*['"]([^'"]+)['"]`),
		// Bottle: request.query.id attribute-style access — verified against
		// bottle's Request Routing docs (request.query is a FormsDict).
		regexp.MustCompile(`request\.query\.(\w+)`),
		// Bottle/Litestar: bare (non-"app."-prefixed) route decorators.
		// Bottle's docs show @route('/hello/<name>') used directly (no "app."
		// prefix, unlike Flask/FastAPI's @app.route(...) already covered
		// above); Litestar's docs show @get("/{name:str}") the same way, with
		// an optional ":type" suffix inside the braces.
		regexp.MustCompile(`@(?:route|get|post|put|delete|patch)\(\s*['"][^'"]*<(?:\w+:)?(\w+)>`),
		regexp.MustCompile(`@(?:route|get|post|put|delete|patch)\(\s*['"][^'"]*\{(\w+)(?::\w+)?\}`),
		// Falcon: URI template variables are bound positionally into the
		// resource method's own signature (def on_get(self, req, resp, id):)
		// rather than extracted via a call or annotation — a genuinely
		// different binding shape from every other pattern in this table.
		// This regex captures only the first parameter following the
		// mandatory (self, req, resp) trio; a route with multiple URI
		// template fields (def on_get(self, req, resp, id, sub_id):) only
		// yields "id". That's an accepted, documented limitation here rather
		// than a fabricated multi-capture-group regex (which the one-group
		// contract for this table does not support) — it mirrors
		// detectExternalParam's own "first extracted name" fallback when
		// multiple candidates exist. Verified against falconframework.org's
		// routing docs (add_route + on_* resource methods) and Falcon's own
		// examples (def on_get(self, req, resp, id):).
		regexp.MustCompile(`def on_\w+\(\s*self,\s*req,\s*resp,\s*(\w+)`),
		// Django REST Framework: self.kwargs['pk'] inside an overridden
		// get_object() on a class-based view — verified against DRF's
		// official "Class based views" tutorial. DRF's other binding paths
		// (request.GET/request.POST/request.data via Django's own request
		// object) are already covered by the Flask/Django patterns above.
		regexp.MustCompile(`self\.kwargs\[\s*['"]([^'"]+)['"]\s*\]`),
		// Quart: verified (Quart migration docs) to use the exact same
		// @app.route(...) decorator and request.args/request.form Werkzeug
		// API as Flask, just with async handlers — already fully covered by
		// the Flask patterns above; no distinct entry needed.
		//
		// Sanic: request.args.get("id") is identical in source-text shape to
		// Flask's request.args.get("id") (already covered above), and its
		// route decorator @app.route('/posts/<id>') matches the existing
		// @\w+\.(?:route|...)<name> pattern (it is "app."-prefixed, unlike
		// Bottle/Litestar's bare decorators) — verified against sanic.dev's
		// Routing guide; no distinct entry needed.
	},
	".java": {
		// Spring MVC: @PathVariable Long userId, @RequestParam String id,
		// @RequestBody Foo body — the annotated parameter's own declared
		// name is the externally-suppliable value.
		regexp.MustCompile(`@PathVariable(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`),
		regexp.MustCompile(`@RequestParam(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`),
		regexp.MustCompile(`@RequestBody(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`),
		// JAX-RS (javax.ws.rs / jakarta.ws.rs — plain JAX-RS apps and
		// Quarkus): @PathParam("id") String id, @QueryParam("id") int size,
		// @FormParam("name") String name — verified against JAX-RS 2.0's own
		// docs and mkyong's canonical FormParam example. Same
		// annotated-declared-name capture shape as Spring's patterns above.
		regexp.MustCompile(`@PathParam(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`),
		regexp.MustCompile(`@QueryParam(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`),
		regexp.MustCompile(`@FormParam(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`),
		// Micronaut: @PathVariable is the identical annotation name to
		// Spring's (already covered by the @PathVariable pattern above, and
		// verified as such against Micronaut's own controller examples).
		// @QueryValue is Micronaut-specific (NOT @RequestParam, verified
		// against Micronaut's official QueryValue Javadoc and its
		// Spring-Boot-vs-Micronaut migration guide) and needs its own entry.
		regexp.MustCompile(`@QueryValue(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`),
		// Javalin: ctx.pathParam("id"), ctx.queryParam("id") — verified
		// against javalin.io's own documentation and blog examples.
		regexp.MustCompile(`\bctx\.pathParam\(\s*"([^"]+)"`),
		regexp.MustCompile(`\bctx\.queryParam\(\s*"([^"]+)"`),
		// Vert.x Web: routingContext.request().getParam("id") — verified
		// against Vert.x's own RoutingContext/HttpServerRequest examples.
		// Vert.x's ctx.pathParam("id") is identical source-text shape to
		// Javalin's ctx.pathParam(...) above, so it's already covered.
		regexp.MustCompile(`\.request\(\)\.getParam\(\s*"([^"]+)"`),
		// Ratpack: ctx.getPathTokens().get("id") — verified against Ratpack's
		// own Context Javadoc and tutorial examples.
		regexp.MustCompile(`getPathTokens\(\)\.get\(\s*"([^"]+)"`),
	},
}

// extForLang maps an enrichment.EnrichedSurface.Language value (as produced
// by finding.LangFromPath) to the map key used by requestBindingPatterns.
func extForLang(lang string) string {
	switch lang {
	case "go":
		return ".go"
	case "python":
		return ".py"
	case "java":
		return ".java"
	default:
		return ""
	}
}

// extractExternalNames scans code for every requestBindingPatterns match for
// ext and returns the captured names in order of first appearance.
func extractExternalNames(code, ext string) []string {
	patterns := requestBindingPatterns[ext]
	if len(patterns) == 0 || code == "" {
		return nil
	}
	var names []string
	seen := make(map[string]bool)
	for _, re := range patterns {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			if len(m) < 2 || m[1] == "" || seen[m[1]] {
				continue
			}
			seen[m[1]] = true
			names = append(names, m[1])
		}
	}
	return names
}

// detectExternalParam determines which externally-suppliable value flows
// through this surface's code, and returns its name.
//
// Preference order:
//  1. A real CPG PARAMETER node (from params) whose name matches one of the
//     names extracted from the surface's source via requestBindingPatterns —
//     this is the strongest evidence: an actual method parameter that is
//     also demonstrably bound from the request (Java @PathVariable/
//     @RequestParam, FastAPI/Flask/Django path-template parameters).
//  2. The first extracted name on its own, when no CPG parameter matches —
//     this covers the Go/gorilla-mux/gin/echo call-style shape, where the
//     externally-supplied value is read into a local variable
//     (id := c.Param("id")) rather than being a declared method parameter;
//     the extracted key name is still genuine evidence of external
//     provenance, so it is reported as-is rather than fabricating a
//     parameter that does not exist in the CPG.
//
// Returns "" when no request-binding pattern matched — callers must treat
// that as "provenance not determined", not as "internal", and must not
// substitute a placeholder.
func detectExternalParam(params []cpg.Node, code, lang string) string {
	ext := extForLang(lang)
	names := extractExternalNames(code, ext)
	if len(names) == 0 {
		return ""
	}
	for _, p := range params {
		for _, n := range names {
			if p.Name != "" && strings.EqualFold(p.Name, n) {
				return p.Name
			}
		}
	}
	return names[0]
}
