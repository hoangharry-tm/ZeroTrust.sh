package runfs

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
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
// page). dir is the run directory; the entry's poc_path is read from it
// through an os.Root on dir (openPoC), and never anything built from the
// entry's ID. An entry whose file is missing, escapes the run directory, is
// over its cap or is not JSON of that shape keeps "" and so its key falls
// back to the title, silently, as the scorer's does for a file it cannot
// read.
func (j *RunJSON) resolvePoCRoutes(dir string) {
	budget := pocRouteBudget
	var root *os.Root
	for i := range j.File.Confirmed {
		c := &j.File.Confirmed[i]
		if c.Route != "" || scorekey.RouteFromTitle(c.Title) != "" || !pocPathForm(c.PoCPath) {
			continue
		}
		if root == nil {
			r, err := os.OpenRoot(dir)
			if err != nil {
				return
			}
			defer func() { _ = r.Close() }()
			root = r
		}
		u, n := readPoCRoute(root, c.PoCPath, min(MaxPoCFileBytes, budget))
		budget -= n
		c.PoCRoute = u
	}
}

// pocPathForm reports whether rel, a run.json poc_path, has the form the
// views read: a relative, slash-separated path of at least two segments,
// the first "pocs", with no empty, "." or ".." segment, no backslash and no
// NUL. The scorer reads any path under the run directory; this reads only
// the engine's pocs/ ones.
func pocPathForm(rel string) bool {
	if rel == "" || strings.ContainsAny(rel, "\x00\\") || strings.HasPrefix(rel, "/") {
		return false
	}
	parts := strings.Split(rel, "/")
	if len(parts) < 2 || parts[0] != "pocs" {
		return false
	}
	for _, s := range parts {
		if s == "" || s == "." || s == ".." {
			return false
		}
	}
	return true
}

// openPoC opens rel, a poc_path of the form pocPathForm, in root, the run
// directory. root makes leaving the run directory impossible, by a link
// too, even if the directories change between the checks and the open; the
// rules inside it are the views': each directory on the way must be a real
// directory in its own right, not a symlink (a link that stays in the run
// directory is refused too), and the file a regular one, opened without
// following a final symlink (openNoFollowIn).
func openPoC(root *os.Root, rel string) (*os.File, error) {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		st, err := root.Lstat(strings.Join(parts[:i], "/"))
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			return nil, fmt.Errorf("%w: pocs path element is %s", ErrNotRegular, DescribeType(st.Mode()))
		}
	}
	st, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it is %s", ErrNotRegular, DescribeType(st.Mode()))
	}
	f, err := openNoFollowIn(root, rel)
	if err != nil {
		return nil, err
	}
	if fst, err := f.Stat(); err != nil || !fst.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("%w: it is %s", ErrNotRegular, DescribeType(fst.Mode()))
		}
		return nil, err
	}
	return f, nil
}

// readPoCRoute reads rel (openPoC) in root, at most limit bytes, and
// returns the URL the scorer takes from it: that of the first request with
// one, else the victim page's, raw, cut to one byte past MaxRouteRawBytes so
// a longer one stays one that grouping refuses. n is the bytes read, for
// the budget. "" for a file it cannot read, that is over limit or that is
// not JSON of the shape of pocFile.
func readPoCRoute(root *os.Root, rel string, limit int64) (url string, n int64) {
	if limit <= 0 {
		return "", 0
	}
	f, err := openPoC(root, rel)
	if err != nil {
		return "", 0
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(LimitReader(f, limit))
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
