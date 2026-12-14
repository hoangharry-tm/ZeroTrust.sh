package plain

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/theme"
)

// maxGroupID caps one member ID on a group's member line. The list itself
// is never cut: a plain log is where a CI job reads every member.
const maxGroupID = 512

// LoadPoCRoutes reads runDir/pocs, as LoadPoCKinds does, for the route of
// each confirmed finding's first PoC request (runfs.PoCRoute): the route
// every view falls back on when neither the event nor run.json names one.
func LoadPoCRoutes(runDir string) map[string][2]string {
	routes, _ := runfs.ReadPoCRoutes(filepath.Join(runDir, "pocs"), runfs.MaxPoCTotalBytes, func(string) {})
	return routes
}

// groups writes, under run.json's confirmed count, how its confirmed
// candidates group, by the rule every view shares (runfs.Groups): the
// summary line, then each group's line and one line per member, in the
// order the verdict lines were written, each member's ID in full with the
// oracle its verdict line named. Nothing when nothing groups. The words
// in the verdict column are "grouped", "group" and "member", never a
// verdict, so a log reader that counts CONFIRMED lines counts each
// candidate once.
func (r *Renderer) groups(j *RunJSON) {
	listed := map[string]string{}
	runRoute := map[string]string{}
	for _, c := range j.j.File.Confirmed {
		listed[c.ID], runRoute[c.ID] = c.Class, c.Route
	}
	ids := make([]runfs.GroupID, len(r.order))
	for i, id := range r.order {
		l, _ := j.lookup(id)
		s, p := r.subs[id], r.routes[id]
		ids[i] = runfs.CandidateGroupID(l.Confirmed, s.class, listed[id], s.method, s.route, runRoute[id], p[0], p[1])
	}
	g := runfs.Groups(ids)
	sum := g.Summary()
	if sum == "" {
		return
	}
	r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("grouped", theme.VerdictWidth)), sum)
	for _, grp := range g.Groups {
		parts := []string{sanitize.Line(grp.Class), r.paint(theme.ANSI.Muted, sanitize.Line(grp.Route))}
		if grp.FromPoC {
			parts = append(parts, "("+runfs.GroupPoCNote+")")
		}
		parts = append(parts, runfs.GroupCountText(len(grp.Members)))
		r.line(time.Time{}, "", r.paint(theme.ANSI.Fg, pad("group", theme.VerdictWidth)), strings.Join(parts, "  "))
		for _, i := range grp.Members {
			id := r.order[i]
			r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("member", theme.VerdictWidth)),
				fit(r.oracles[id], oracleWidth)+"  "+sanitize.LineLimit(id, maxGroupID))
		}
	}
}
