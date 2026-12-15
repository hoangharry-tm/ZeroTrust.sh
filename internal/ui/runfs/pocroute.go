package runfs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs/scorekey"
)

// pocRouteBudget is what ReadRunJSON reads, all PoC files together, to find
// the routes of the findings that have none (MaxPoCTotalBytes outside
// tests). A file the budget cannot cover is not read.
var pocRouteBudget int64 = MaxPoCTotalBytes

// pocFile is the part of a pocs file the benchmark scorer reads for a
// route: bench/score's pocFile, copied.
type pocFile struct {
	PoC struct {
		Requests []struct {
			URL string `json:"url"`
		} `json:"requests"`
		Victim *struct {
			URL string `json:"url"`
		} `json:"victim"`
	} `json:"poc"`
}

// resolvePoCRoutes sets PoCRoute on each confirmed entry that needs one:
// the scorer's fallback, a finding whose own route is empty and whose title
// names no path takes the URL of its PoC's first request (else its victim
// page). dir is the run directory; the entry's poc_path is read from it by
// confinedPoC and readPoCRoute, and never anything built from the entry's
// ID. An entry whose file is missing, escapes the run directory, is
// over its cap or is not JSON of that shape keeps "" and so its key falls
// back to the title, as the scorer's does for a file it cannot read.
func (j *RunJSON) resolvePoCRoutes(dir string) {
	budget := pocRouteBudget
	for i := range j.File.Confirmed {
		c := &j.File.Confirmed[i]
		if c.Route != "" || scorekey.RouteFromTitle(c.Title) != "" {
			continue
		}
		p, ok := confinedPoC(dir, c.PoCPath)
		if !ok {
			continue
		}
		u, n := readPoCRoute(p, min(MaxPoCFileBytes, budget))
		budget -= n
		c.PoCRoute = u
	}
}

// confinedPoC is the path of the file rel, a run.json poc_path, names in
// dir, the run directory, or false when it is not one the views read: rel
// must be a relative, slash-separated path of at least two segments, the
// first "pocs", with no empty, "." or ".." segment, no backslash and no NUL;
// and each directory on the way must be a real directory in its own right,
// not a symlink, so a link planted in the run directory cannot lead out of
// it. The last segment is opened by Open, which does not follow a symlink
// either. The scorer reads any path under the run directory; this reads
// only the engine's pocs/ ones.
func confinedPoC(dir, rel string) (string, bool) {
	if rel == "" || strings.ContainsAny(rel, "\x00\\") || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return "", false
	}
	parts := strings.Split(rel, "/")
	if len(parts) < 2 || parts[0] != "pocs" {
		return "", false
	}
	for _, s := range parts {
		if s == "" || s == "." || s == ".." {
			return "", false
		}
	}
	p := dir
	for _, s := range parts[:len(parts)-1] {
		p = filepath.Join(p, s)
		if st, err := os.Lstat(p); err != nil || !st.IsDir() {
			return "", false
		}
	}
	return filepath.Join(p, parts[len(parts)-1]), true
}

// readPoCRoute reads the file at p, confined (confinedPoC), at most limit
// bytes, and returns the URL the scorer takes from it: that of the first
// request with one, else the victim page's, raw, cut to one byte past
// MaxRouteRawBytes so a longer one stays one that grouping refuses. n is
// the bytes read, for the budget. "" for a file it cannot read, that is
// over limit or that is not JSON of the shape of pocFile.
func readPoCRoute(p string, limit int64) (url string, n int64) {
	if limit <= 0 {
		return "", 0
	}
	b, err := ReadFile(p, limit)
	n = int64(len(b))
	if err != nil {
		return "", n
	}
	var pf pocFile
	if json.Unmarshal(b, &pf) != nil {
		return "", n
	}
	for _, r := range pf.PoC.Requests {
		if r.URL != "" {
			return cutRouteRaw(r.URL), n
		}
	}
	if pf.PoC.Victim != nil {
		return cutRouteRaw(pf.PoC.Victim.URL), n
	}
	return "", n
}

func cutRouteRaw(s string) string { return s[:min(len(s), MaxRouteRawBytes+1)] }
