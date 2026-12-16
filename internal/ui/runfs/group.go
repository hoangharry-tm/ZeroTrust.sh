package runfs

import (
	"strconv"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/bench/score"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// GroupMin is the fewest confirmed candidates sharing one key that every
// view shows as a group. Two such candidates stay two rows.
const GroupMin = 3

// MaxGroupClassBytes caps a class, and MaxGroupTitleBytes a title, that
// can be grouped on: each view cuts a longer one when it shows it, so a
// reader could not check what the key was taken from.
const (
	MaxGroupClassBytes = 512
	MaxGroupTitleBytes = 512
)

// GroupID is what grouping knows of one candidate: whether its shown
// verdict is confirmed, and, when it can be grouped, the key it is
// grouped on and the values that key was taken from.
//
// Grouping is presentation only. It never hides a candidate, never
// changes a verdict and never touches the run directory: every view still
// lists every member, in its own order, with its own verdict and oracle.
type GroupID struct {
	Confirmed bool
	// Key is the benchmark scorer's identity of the finding
	// (score.IdentityKey): "" for one that is never grouped (not
	// confirmed, or a value it is taken from is not shown as recorded:
	// CandidateGroupID).
	Key string
	// Class and Route are the key's normalised class and canonical route;
	// Title, when Route is "", the normalised title the key falls back on.
	// Each is left as it is by sanitising (CandidateGroupID).
	Class, Route, Title string
	// RecordedClass and RecordedRoute are the class and route the key was
	// taken from, raw, as the candidate recorded them: each view lists
	// them for every member of a group.
	RecordedClass, RecordedRoute string
	// FromPoC is true when Route is the PoC's, the candidate having no
	// route and no path in its title. Its members list "(no route)", as
	// those keyed on a title route do.
	FromPoC bool
}

// CandidateGroupID is the identity every view groups a candidate on: the
// benchmark scorer's (bench/score, imported), so that
// "M distinct" is the count the scorer gives the same confirmed findings.
// The one thing the scorer adds is a target profile's ground-truth class
// for a route it pins; the views have no profile, so they key on the
// normalised class alone.
// confirmed is the verdict the view shows; class, route and title are the
// candidate's raw values, from run.json's confirmed entry once the view
// may show it, else from the candidate's first candidate_submitted event.
// The engine writes both from one finding, so they differ only when the
// events lack the candidate or were cut short.
//
// The key, as the scorer has it (score.Normalize, IdentityKey):
//
//   - the route: the recorded one, canonical (score.CanonRoute:
//     lowercased; a leading method word, the query and fragment, then a
//     leading scheme://host dropped; numeric segments and whole-segment
//     placeholders ({note_id}, <id>, <int:note_id>) made {id}; no trailing
//     slash); with no route, or one that becomes empty, the first path in
//     the title; with none there either, and a recorded route field empty,
//     the URL of the first request of the PoC file run.json's poc_path
//     names (pocRoute: RunConfirmed.PoCRoute, read by ReadRunJSON,
//     confined to the run directory and capped; "" when the file cannot be
//     used);
//   - the class: the first rule of score.DefaultNormRules that names
//     one for the route, then for the title; else the recorded class,
//     lowercased and trimmed;
//   - class and route, or, with no route, class and the title lowercased
//     with its whitespace collapsed.
//
// One rule is the views' own, not the scorer's: a candidate is grouped
// only when its class, route and title are each shown as recorded (no
// whitespace at either end, within the views' cap, and left as they are
// by sanitising: no escape sequence, control, format or bidi character),
// and the key's parts are too; a PoC URL is held to the same when the key
// takes its route from it. Else two values that read alike could
// differ in what is not shown, so such a candidate is never grouped and
// counts as one distinct item of its own, where the scorer could count it
// with others.
func CandidateGroupID(confirmed bool, class, route, title, pocRoute string) GroupID {
	id := GroupID{Confirmed: confirmed}
	if !confirmed || !recorded(class, MaxGroupClassBytes) || !recorded(route, MaxRouteBytes) || !recorded(title, MaxGroupTitleBytes) {
		return id
	}
	// The PoC's URL counts only when it decides the route: none recorded
	// and none in the title (score.Normalize). Then it is part of the
	// key, so it too must be shown as recorded.
	if route != "" {
		pocRoute = "" // the scorer reads a PoC only for a finding with no route field
	}
	usesPoC := pocRoute != "" && score.RouteFromTitle(title) == ""
	if usesPoC && !recorded(pocRoute, MaxRouteRawBytes) {
		return id
	}
	cls, rt, _ := score.Normalize(score.DefaultNormRules, "", score.Confirmed{Class: class, Route: route, Title: title, PoCRoute: pocRoute})
	t := ""
	if rt == "" {
		t = score.NormTitle(title)
	}
	key := score.IdentityKey(cls, rt, title)
	for _, p := range []string{cls, rt, t, key} {
		if sanitize.Line(p) != p {
			return id
		}
	}
	if len(cls) > MaxGroupClassBytes || len(rt) > MaxRouteBytes || len(t) > MaxGroupTitleBytes {
		return id
	}
	id.Key, id.Class, id.Route, id.Title = key, cls, rt, t
	id.FromPoC = usesPoC && rt != ""
	id.RecordedClass, id.RecordedRoute = class, route
	return id
}

// recorded reports whether s, possibly empty, is shown exactly as it is
// recorded: no whitespace at either end, within maxBytes, and left as it
// is by sanitising.
func recorded(s string, maxBytes int) bool {
	return len(s) <= maxBytes && strings.TrimSpace(s) == s && sanitize.Line(s) == s
}

// Group is one group of confirmed candidates: at least GroupMin that
// share a key (CandidateGroupID).
type Group struct {
	Key, Class, Route, Title string
	// Members are indices into the IDs Groups was given, in their order.
	Members []int
}

// ClassText is a group's class as every view shows it: the normalised
// class, or "(no class)".
func (g Group) ClassText() string {
	if g.Class == "" {
		return "(no class)"
	}
	return g.Class
}

// RouteText is a group's route as every view shows it: the canonical
// route, or, for findings with none, "title: " and the normalised title
// the key fell back on.
func (g Group) RouteText() string {
	if g.Route != "" {
		return g.Route
	}
	return "title: " + g.Title
}

// MemberText is a member's own class and route as every view lists them
// under its group: the recorded values, raw (each view sanitises them),
// "(no class)" or "(no route)" for one it does not have.
func MemberText(id GroupID) (class, route string) {
	class, route = id.RecordedClass, id.RecordedRoute
	if class == "" {
		class = "(no class)"
	}
	if route == "" {
		route = "(no route)"
	}
	return class, route
}

// Grouping is how a view's candidates group.
type Grouping struct {
	// Confirmed counts the confirmed candidates; Distinct the distinct
	// keys among them, each one that is never grouped counting as its
	// own.
	Confirmed, Distinct int
	// Refused counts the confirmed candidates CandidateGroupID gave no
	// key: their class, route or title is not shown as recorded, so each
	// counts on its own (RefusedNote).
	Refused int
	// Groups are the groups, in the order of their first members.
	Groups []Group
	// Of is the index into Groups of each candidate's group, -1 for none.
	Of []int
}

// Groups groups ids, a view's candidates in the order it lists them.
// Only confirmed candidates with a Key are grouped, and only GroupMin or
// more that share it; every other candidate stays on its own.
//
// Distinct is the scorer's count of distinct confirmed findings (exact when
// no target profile pins a route: the views have no profile, so the scorer's
// ground-truth class override is not applied) but in
// three cases: a candidate CandidateGroupID never groups counts on its own;
// the views count the confirmed list after the rules every view applies to
// run.json (RunJSON: a repeated ID is listed once, an ID in both lists is
// not confirmed), where the scorer reads the list as written; and a PoC
// route is read only from a poc_path of the form pocs/<name> (pocPathForm)
// with no symlink on the way, a link that stays in the run directory
// included, and at the end (openPoC), within the PoC file cap and one total
// read budget, where the scorer follows links and reads any path under the
// run directory without a cap. A finding whose file the views will not read
// is keyed on its title, silently, as the scorer keys one whose file it
// cannot read; that can make M larger or smaller than the scorer's.
func Groups(ids []GroupID) Grouping {
	g := Grouping{Of: make([]int, len(ids))}
	members := map[string][]int{}
	var order []string
	for i, id := range ids {
		g.Of[i] = -1
		if !id.Confirmed {
			continue
		}
		g.Confirmed++
		if id.Key == "" {
			g.Distinct++
			g.Refused++
			continue
		}
		if _, ok := members[id.Key]; !ok {
			g.Distinct++
			order = append(order, id.Key)
		}
		members[id.Key] = append(members[id.Key], i)
	}
	for _, k := range order {
		ms := members[k]
		if len(ms) < GroupMin {
			continue
		}
		first := ids[ms[0]]
		for _, i := range ms {
			g.Of[i] = len(g.Groups)
		}
		g.Groups = append(g.Groups, Group{Key: k, Class: first.Class, Route: first.Route, Title: first.Title, Members: ms})
	}
	return g
}

// Summary is the line every view shows beside its confirmed count when
// some candidates group: "N confirmed · M distinct by class and route".
// It is "" when nothing groups, so a run with no group reads as it did
// before grouping: no line, rather than one that repeats the count.
func (g Grouping) Summary() string {
	if len(g.Groups) == 0 {
		return ""
	}
	return strconv.Itoa(g.Confirmed) + " confirmed · " + strconv.Itoa(g.Distinct) + " distinct by class and route"
}

// RefusedNote is the line every view shows under its summary when some
// confirmed candidates were refused a key (Refused), so the reader knows
// why M can exceed the scorer's count. It is "" when there is no summary
// or nothing was refused.
func (g Grouping) RefusedNote() string {
	if len(g.Groups) == 0 || g.Refused == 0 {
		return ""
	}
	if g.Refused == 1 {
		return "1 confirmed candidate is counted on its own because its class, route or title cannot be shown as recorded."
	}
	return strconv.Itoa(g.Refused) + " confirmed candidates are counted on their own because their class, route or title cannot be shown as recorded."
}

// GroupCountText is a group's size in words: "52 candidates".
func GroupCountText(n int) string {
	if n == 1 {
		return "1 candidate"
	}
	return strconv.Itoa(n) + " candidates"
}

// GroupKeyNote is how every view says what a group's class and route
// are: the benchmark scorer's, not as any member recorded them.
const GroupKeyNote = "Class and route are normalised for counting duplicates: the route is lowercased, a leading method word, the query, the fragment and a leading scheme://host are dropped, numeric path segments and whole-segment placeholders ({id}, <id>, <int:name>) become {id} and a trailing slash goes; a candidate with no route, or one that becomes empty, takes the first path in its title, and one with no route field and no title path takes the first request URL (else the victim page) of its PoC file; the class is taken from the route or title when one of the benchmark's rules names it."

// GroupNote is each view's gloss on a group: grouping is for reading, and
// hides nothing.
const GroupNote = "Grouped for reading only: each candidate was submitted and confirmed on its own, and run.json lists every one."

// ShortID is a candidate ID without its run ID prefix ("<run>-007" ->
// "007"), as report.html's # column shows it; the ID itself when it has
// no such prefix. The result is raw: each view sanitises it.
func ShortID(runID, id string) string {
	if p := runID + "-"; runID != "" && strings.HasPrefix(id, p) && len(id) > len(p) {
		return id[len(p):]
	}
	return id
}
