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
