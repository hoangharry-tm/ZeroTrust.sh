package recon

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// lead is one static hint that a vulnerability class may be reachable at a
// location: an ast-grep sink or a classified opengrep hit.
type lead struct {
	class core.VulnClass
	at    []core.Location // the sink, then the taint source when known
	why   string
}

// derivePlan builds the source+static+plan attack queue by pairing leads with
// the routes that reach them. The heuristic is deliberately simple and
// precise rather than complete: a lead is paired with a route only when the
// lead's sink — or, for a taint hit, the point where request data entered —
// lies inside that route's handler span. Leads that pair with no route stay
// visible to the agent through Sinks and ScannerFindings; they just do not get
// a queue slot.
//
// Routes whose path takes a parameter also get an authz item (probe for
// IDOR), since no sink marks missing access control.
//
// Order: sink-backed items first, most-supported first; then authz items;
// ties broken by class, path and method so the queue is deterministic.
func derivePlan(routes []route, sinks []core.Sink, signals []signal) []core.AttackPlanItem {
	var leads []lead
	for _, s := range sinks {
		leads = append(leads, lead{
			class: s.Class,
			at:    []core.Location{s.Location},
			why:   fmt.Sprintf("ast-grep: %s at %s", s.Detail, fmtLoc(s.Location)),
		})
	}
	for _, s := range signals {
		if s.class == "" {
			continue
		}
		l := lead{
			class: s.class,
			at:    []core.Location{s.Location},
			why:   fmt.Sprintf("%s %s at %s", s.Tool, s.RuleID, fmtLoc(s.Location)),
		}
		if s.source != nil {
			l.at = append(l.at, *s.source)
		}
		leads = append(leads, l)
	}

	type key struct {
		class        core.VulnClass
		method, path string
	}
	type entry struct {
		item    core.AttackPlanItem
		tier    int // 0: sink-backed, 1: authz heuristic
		reasons []string
	}
	entries := make(map[key]*entry)
	for _, l := range leads {
		for _, r := range routes {
			if !r.reaches(l.at) {
				continue
			}
			k := key{l.class, r.Method, r.Path}
			e := entries[k]
			if e == nil {
				e = &entry{item: core.AttackPlanItem{Class: l.class, Target: r.Route}}
				entries[k] = e
			}
			if !slices.Contains(e.reasons, l.why) {
				e.reasons = append(e.reasons, l.why)
			}
		}
	}
	for _, r := range routes {
		if !strings.Contains(r.Path, "{") {
			continue
		}
		k := key{core.ClassAuthz, r.Method, r.Path}
		if entries[k] == nil {
			entries[k] = &entry{
				item:    core.AttackPlanItem{Class: core.ClassAuthz, Target: r.Route},
				tier:    1,
				reasons: []string{"path takes an object identifier; check object-level authorization (IDOR)"},
			}
		}
	}

	list := make([]*entry, 0, len(entries))
	for _, e := range entries {
		e.item.Rationale = e.reasons[0]
		if n := len(e.reasons) - 1; n > 0 {
			e.item.Rationale += fmt.Sprintf(" (+%d more)", n)
		}
		list = append(list, e)
	}
	classes := core.VulnClasses()
	classRank := func(c core.VulnClass) int { return slices.Index(classes, c) }
	slices.SortFunc(list, func(a, b *entry) int {
		return cmp.Or(
			cmp.Compare(a.tier, b.tier),
			cmp.Compare(len(b.reasons), len(a.reasons)),
			cmp.Compare(classRank(a.item.Class), classRank(b.item.Class)),
			cmp.Compare(a.item.Target.Path, b.item.Target.Path),
			cmp.Compare(a.item.Target.Method, b.item.Target.Method),
		)
	})

	plan := make([]core.AttackPlanItem, len(list))
	for i, e := range list {
		plan[i] = e.item
	}
	return plan
}

// reaches reports whether any of locs lies inside the route's handler span.
func (r route) reaches(locs []core.Location) bool {
	for _, l := range locs {
		if l.File != "" && l.File == r.Handler.File && l.Line >= r.start && l.Line <= r.end {
			return true
		}
	}
	return false
}
