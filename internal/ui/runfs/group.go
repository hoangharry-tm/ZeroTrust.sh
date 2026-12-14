package runfs

import (
	"strconv"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// GroupMin is the fewest confirmed candidates sharing one class and one
// route that every view shows as a group. Two such candidates stay two
// rows.
const GroupMin = 3

// MaxGroupClassBytes caps a class that can be grouped on: a longer one is
// cut when shown, so a reader could not check that two candidates share
// it.
const MaxGroupClassBytes = 512

// GroupID is what grouping knows of one candidate: whether its shown
// verdict is confirmed, and, when it can be grouped, the class and route
// it is grouped on.
//
// Grouping is presentation only. It never hides a candidate, never
// changes a verdict and never touches the run directory: every view still
// lists every member, in its own order, with its own verdict and oracle.
type GroupID struct {
	Confirmed bool
	// Key is the identity two candidates are grouped on: "" for one that
	// is never grouped (not confirmed, or its class or route is unknown,
	// in dispute or shown changed: CandidateGroupID).
	Key string
	// Class is the class it is grouped on, and Route its route as a group
	// shows it (GroupRouteText), both as they are shown: grouping only
	// takes values that sanitising leaves as they are.
	Class, Route string
	// FromPoC marks a route taken from the PoC request (RouteFromPoC).
	FromPoC bool
}

// CandidateGroupID is the identity every view groups a candidate on. The
// inputs are raw, as the view has them: confirmed is the verdict the view
// shows; submittedClass the class of the candidate's first
// candidate_submitted event and listedClass run.json's ("" for none); the
// rest are CandidateRoute's inputs. So the three views group the same
// candidates from the same files.
//
// A candidate is grouped only on what a reader can see is the same:
//
//   - its class: the event's, else run.json's. If both name one and they
//     differ, its class is in dispute and it is not grouped;
//   - its route: the one CandidateRoute shows, from the same source, with
//     its method. A route from the PoC request is never grouped with one
//     the candidate named, since the views show the two differently.
//
// Values are compared byte for byte, exactly as recorded: no case folding,
// no percent-decoding, the query kept. A value is used only when it is
// shown exactly as recorded: not blank, no whitespace at either end, not
// cut by a view's cap, and nothing in it that sanitising drops or marks
// (an escape sequence, a control, a format or bidi character). Else two
// values that read alike could differ in what is not shown, so such a
// candidate is not grouped. A candidate that is not grouped counts as one
// distinct item of its own (Grouping.Distinct): nothing shows that it
// repeats another.
func CandidateGroupID(confirmed bool, submittedClass, listedClass, evMethod, evRoute, runRoute, pocMethod, pocPath string) GroupID {
	id := GroupID{Confirmed: confirmed}
	if !confirmed {
		return id
	}
	class := submittedClass
	switch {
	case class == "":
		class = listedClass
	case listedClass != "" && listedClass != class:
		return id
	}
	if !shownAsIs(class, MaxGroupClassBytes) {
		return id
	}
	m, t, from := CandidateRoute(evMethod, evRoute, runRoute, true, pocMethod, pocPath)
	var asIs bool
	switch from {
	case RouteFromEvent:
		asIs = evMethod == m && evRoute == t
	case RouteFromRunJSON:
		want := t
		if m != "" {
			want = m + " " + t
		}
		asIs = runRoute == want
	case RouteFromPoC:
		asIs = pocMethod == m && pocPath == t
	}
	if !asIs || !shownAsIs(t, MaxRouteBytes) || (m != "" && !shownAsIs(m, MaxMethodBytes)) {
		return id
	}
	id.FromPoC = from == RouteFromPoC
	id.Class, id.Route = class, GroupRouteText(m, t, id.FromPoC)
	src := "named"
	if id.FromPoC {
		src = "poc"
	}
	// No part holds a NUL (sanitising marks one), so the joined key is
	// unambiguous.
	id.Key = strings.Join([]string{class, src, m, t}, "\x00")
	return id
}

// shownAsIs reports whether s is shown exactly as it is recorded: not
// blank, no whitespace at either end, within maxBytes, and left as it is
// by sanitising.
func shownAsIs(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && strings.TrimSpace(s) == s && sanitize.Line(s) == s
}

// GroupRouteText is a group's route as every view shows it: the method
// and target, or, for a route taken from the PoC request, the path alone,
// as the candidate rows show one (each view marks it as from the PoC).
// It is the route as recorded, never percent-decoded or cut to its path,
// since that is what the group's members share.
func GroupRouteText(method, target string, fromPoC bool) string {
	if fromPoC {
		return target
	}
	return strings.TrimSpace(method + " " + target)
}

// Group is one group of confirmed candidates: at least GroupMin that
// share a class and a route (CandidateGroupID).
type Group struct {
	Key, Class, Route string
	FromPoC           bool
	// Members are indices into the IDs Groups was given, in their order.
	Members []int
}

// Grouping is how a view's candidates group.
type Grouping struct {
	// Confirmed counts the confirmed candidates; Distinct the distinct
	// (class, route) pairs among them, each one that is never grouped
	// counting as its own.
	Confirmed, Distinct int
	// Groups are the groups, in the order of their first members.
	Groups []Group
	// Of is the index into Groups of each candidate's group, -1 for none.
	Of []int
}

// Groups groups ids, a view's candidates in the order it lists them.
// Only confirmed candidates with a Key are grouped, and only GroupMin or
// more that share it; every other candidate stays on its own.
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
		g.Groups = append(g.Groups, Group{Key: k, Class: first.Class, Route: first.Route, FromPoC: first.FromPoC, Members: ms})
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

// GroupCountText is a group's size in words: "52 candidates".
func GroupCountText(n int) string {
	if n == 1 {
		return "1 candidate"
	}
	return strconv.Itoa(n) + " candidates"
}

// GroupPoCNote is how a view says in words that a group's route was taken
// from its members' PoC requests: none of them named one.
const GroupPoCNote = "from the PoC request"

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
