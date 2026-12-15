package plain

import (
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/theme"
)

// maxGroupID caps one member ID on a group's member line. The list itself
// is never cut: a plain log is where a CI job reads every member.
const maxGroupID = 512

// groups writes, under run.json's confirmed count, how its confirmed
// candidates group, by the rule every view shares (runfs.Groups) on the
// class, route and title run.json records for each: the summary line, the
// line saying how a group's class and route are normalised, then each
// group's line and one line per member, in the order the verdict lines
// were written, each member's ID in full with the oracle its verdict line
// named and its own recorded class and route. Nothing when nothing
// groups. The words in the verdict column are "grouped", "group" and
// "member", never a verdict, so a log reader that counts CONFIRMED lines
// counts each candidate once.
func (r *Renderer) groups(j *RunJSON) {
	type entry struct{ class, route, title, poc string }
	listed := map[string]entry{}
	for _, c := range j.j.File.Confirmed { // one entry per ID (runfs.RunJSON)
		listed[c.ID] = entry{c.Class, c.Route, c.Title, c.PoCRoute}
	}
	ids := make([]runfs.GroupID, len(r.order))
	for i, id := range r.order {
		l, _ := j.lookup(id)
		e := listed[id]
		ids[i] = runfs.CandidateGroupID(l.Confirmed, e.class, e.route, e.title, e.poc)
	}
	g := runfs.Groups(ids)
	sum := g.Summary()
	if sum == "" {
		return
	}
	r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("grouped", theme.VerdictWidth)), sum)
	r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("grouped", theme.VerdictWidth)), runfs.GroupKeyNote)
	if n := g.RefusedNote(); n != "" {
		r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("grouped", theme.VerdictWidth)), n)
	}
	for _, grp := range g.Groups {
		parts := []string{sanitize.Line(grp.ClassText()), r.paint(theme.ANSI.Muted, sanitize.Line(grp.RouteText())),
			runfs.GroupCountText(len(grp.Members))}
		r.line(time.Time{}, "", r.paint(theme.ANSI.Fg, pad("group", theme.VerdictWidth)), strings.Join(parts, "  "))
		for _, i := range grp.Members {
			id := r.order[i]
			cls, route := runfs.MemberText(ids[i])
			r.line(time.Time{}, "", r.paint(theme.ANSI.Muted, pad("member", theme.VerdictWidth)),
				fit(r.oracles[id], oracleWidth)+"  "+sanitize.LineLimit(id, maxGroupID)+"  "+
					sanitize.Line(cls)+"  "+r.paint(theme.ANSI.Muted, sanitize.Line(route)))
		}
	}
}
