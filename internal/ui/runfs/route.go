package runfs

import (
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// PoCRoute is the route every view's candidate table shows for a confirmed
// finding when neither its candidate_submitted event nor run.json names
// one: the method and path of its pocs file's first PoC request, without
// scheme, host, query or fragment (the query is where a payload usually
// is). It is the finding's own file, not a guess, but it is a request, not
// the route the agent named, so each view marks it as taken from the PoC
// request. "" when the file has no request. The result is raw: each view
// sanitises it.
func PoCRoute(f core.Finding) string {
	if len(f.PoC.Requests) == 0 {
		return ""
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
	return strings.TrimSpace(strings.ToUpper(strings.TrimSpace(r.Method)) + " " + p)
}
