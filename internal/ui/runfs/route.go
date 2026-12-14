package runfs

import (
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// PoCRoute is the route every view shows for a confirmed finding when
// neither its candidate_submitted event nor run.json names one: the method
// and path of its pocs file's first PoC request, the path without scheme,
// host, query or fragment (the query is where a payload usually is). The
// candidate table shows the path alone, so the column has one shape
// whether or not an event carried a method; the finding's detail shows
// both (PoCRouteText). It is the finding's own file, not a guess, but it
// is a request, not the route the agent named, so each view marks it as
// taken from the PoC request. path is "" when the file has no request.
// The results are raw: each view sanitises them.
func PoCRoute(f core.Finding) (method, path string) {
	if len(f.PoC.Requests) == 0 {
		return "", ""
	}
	r := f.PoC.Requests[0]
	p := strings.TrimSpace(r.URL)
	l := strings.ToLower(p)
	for _, pre := range []string{"http://", "https://", "//"} {
		if strings.HasPrefix(l, pre) {
			p = p[len(pre):]
			if i := strings.IndexAny(p, "/?#"); i >= 0 {
				p = p[i:]
			} else {
				p = ""
			}
			break
		}
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		p = "/"
	}
	return strings.ToUpper(strings.TrimSpace(r.Method)), p
}

// PoCRouteText is the finding detail's words for a route taken from the
// PoC request (PoCRoute): its method and path, and where they came from.
func PoCRouteText(method, path string) string {
	return strings.TrimSpace(method+" "+path) + " · from the PoC request (the candidate named none)"
}

// RouteFrom is the source a candidate's shown route came from.
type RouteFrom int

// The sources of a route, in CandidateRoute's order.
const (
	RouteNamedNone   RouteFrom = iota // no source named one
	RouteFromEvent                    // the candidate_submitted event
	RouteFromRunJSON                  // run.json's confirmed entry
	RouteFromPoC                      // the pocs file's first PoC request
)

// CandidateRoute is the route every view shows for a candidate, and its
// source, by one order:
//
//   - the candidate_submitted event's route, trimmed, with that event's
//     method;
//   - else run.json's route, which carries its own method ("GET /fetch",
//     SplitRoute);
//   - else, for a confirmed finding only, its pocs file's first PoC
//     request (PoCRoute: pocMethod, pocPath).
//
// A method with no route, or a route of spaces alone, names none. The
// results are raw: each view sanitises and lays them out.
func CandidateRoute(evMethod, evRoute, runRoute string, confirmed bool, pocMethod, pocPath string) (method, target string, from RouteFrom) {
	if t := strings.TrimSpace(evRoute); t != "" {
		return strings.TrimSpace(evMethod), t, RouteFromEvent
	}
	if m, t := SplitRoute(runRoute); t != "" {
		return m, t, RouteFromRunJSON
	}
	if confirmed && strings.TrimSpace(pocPath) != "" {
		return pocMethod, strings.TrimSpace(pocPath), RouteFromPoC
	}
	return "", "", RouteNamedNone
}

// SplitRoute splits a route as run.json records it, "GET /items", into
// its method and target, both trimmed. A route without a leading method
// (an upper-case word with no "/" or ":") gives method "".
func SplitRoute(r string) (method, target string) {
	r = strings.TrimSpace(r)
	if m, t, ok := strings.Cut(r, " "); ok && m != "" && strings.ToUpper(m) == m && !strings.ContainsAny(m, "/:") {
		return m, strings.TrimSpace(t)
	}
	return "", r
}
