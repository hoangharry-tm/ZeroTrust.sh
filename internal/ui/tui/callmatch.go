package tui

import (
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// A tool call's pane shows a proxy.jsonl entry as the call's own exchange
// only when the request the engine sends for the call is known for certain
// (sentRequest: its method and request-target, byte for byte, as the proxy
// logs them; "its method and route" below means these), and two
// independent readings agree on the entry:
//
//   - time: it is the one entry with the call's method and route logged
//     between the call's execute_tool and tool_returned events;
//   - order: it is the k-th entry with that method and route in
//     proxy.jsonl up to the end of the attack stage, and the call is the
//     k-th call on that method and route.
//
// The order counts from the start of proxy.jsonl, not from the start of
// the attack stage: a proxy clock behind the events' could stamp the
// first call's entry before the stage began, and leaving it out would
// shift every later count onto the wrong entry. An entry on the route
// really logged before the attack (by another stage) is counted too; it
// can only put the order out, so the call is shown no entry and says the
// order disagrees.
//
// The time reading alone would take the wrong entry if the proxy's clock
// (the container's) ran ahead of or behind the events' (the host's) by
// more than the gap between two calls on a route; the order reading alone
// would take the wrong entry if other traffic on the route (a tool the
// agent ran, the victim browser) came between. When they disagree, or
// either finds none or several, the pane shows the call's own events and
// says why.
//
// Both can still agree on an entry that is not the call's, with or without
// any clock skew. When the call's own request never reached the proxy (a
// connection error, a request the tool did not send) and other traffic on
// the route was logged while the call ran, in the place among the route's
// entries that the call's own would have had, both readings point at that
// traffic. A skew and other traffic can also cancel out. Nothing in the
// run directory tells such an entry from the call's own. The pane's
// SOURCE says only that the entry was logged while the call ran, and the
// host it came from; it does not mention the order reading, which is a
// check here, and nothing here claims the entry must be the call's
// request. A call whose request this view cannot work out (one the
// victim browser may rewrite, one of a tool other than http_request and
// xss_check) is other traffic here, as a tool the agent ran is.

// callMatch is what proxy.jsonl holds for one tool call: how many entries
// with its method and route were logged while it ran, the IDs of the
// first two, and, while there is only one, its exchange and its place
// among the route's entries up to the end of the attack stage (0 if
// logged after it).
type callMatch struct {
	n   int
	ids []string
	src string // the one entry's src, its host only (srcHost), sanitised
	ord int
	x   *exchange
}

// callPlan is what matching needs of the events, worked out before
// proxy.jsonl is read, so the log is matched as it is read and never held.
type callPlan struct {
	// byRoute holds the calls an entry may match, by key (sentKey): each
	// matchable (callMatchable), running at the same time as no other call
	// on its key and as no call events.jsonl may have cut that could
	// share it.
	byRoute map[string][]*toolCall
	// overlap counts, for a call that ran at the same time as others on
	// its key, those others; cutOverlap, those events.jsonl may have cut
	// that could share it.
	overlap, cutOverlap map[callRef]int
	// ord is each call's place among the calls on its key (from 1), by
	// start time (callStart), every call with a key counted.
	ord map[callRef]int
	// to is the end of the attack stage; zero while it runs.
	to time.Time
	// count numbers the entries on each route up to the end of the attack
	// stage as they are read; seen holds the IDs read so far.
	count map[string]int
	seen  map[string]bool
	// total counts every entry on each route, in the attack stage or not.
	total map[string]int
}

// newCallPlan folds evs into a state of its own, as the view folds them
// but keeping every call, and plans the match.
//
// An agent may run several tool calls of one turn at once, and the events
// carry no call ID: when two calls with the same method and route were
// running at the same moment, an entry logged then may be either's, and
// which tool_returned ends which call is not known either. Such calls are
// left out of the match and counted in overlap instead. With them gone,
// the windows left on a key are disjoint, so no entry falls within two.
//
// Every call with a key takes part in that and in the order, matchable or
// not: one whose route no view shows, one past the matching limit, one no
// execute_tool began (it may have started at any time before its return),
// one whose return disagrees with it (under the request each names). A
// call events.jsonl may have cut has no key, but one that ran at the same
// time as a matchable call whose request starts with its own is counted
// against that call (cutOverlap).
func newCallPlan(evs []events.Event) callPlan {
	s := newRunState()
	s.keepAllCalls = true
	for _, e := range evs {
		s.apply(e)
	}
	p := callPlan{byRoute: map[string][]*toolCall{}, overlap: map[callRef]int{}, cutOverlap: map[callRef]int{}, ord: map[callRef]int{},
		count: map[string]int{}, seen: map[string]bool{}, total: map[string]int{}}
	if st := s.findStage("attack"); st != nil {
		p.to = st.End
	}
	all := map[string][]*toolCall{}
	// cutShort pairs a call events.jsonl may have cut with what its
	// request must start with.
	type cutCall struct {
		k   *toolCall
		pfx *sentReq
	}
	var cutShort []cutCall
	for _, ag := range s.agents {
		for _, k := range ag.Calls {
			switch {
			case k.key != "":
				all[k.key] = append(all[k.key], k)
			case k.pfx != nil:
				cutShort = append(cutShort, cutCall{k, k.pfx})
			}
			switch r := k.alt; {
			case r == nil:
			case r.prefix:
				cutShort = append(cutShort, cutCall{k, r})
			case sentKey(r.method, r.target) != k.key:
				alt := sentKey(r.method, r.target)
				all[alt] = append(all[alt], k)
			}
		}
	}
	for key, ks := range all {
		sort.SliceStable(ks, func(i, j int) bool { return callStart(ks[i]).Before(callStart(ks[j])) })
		for i, k := range ks {
			p.ord[k.ref] = i + 1
			// An open call runs on: it overlaps every later call.
			for _, o := range ks[i+1:] {
				if k.Done && callStart(o).After(k.Returned) {
					break
				}
				p.overlap[k.ref]++
				p.overlap[o.ref]++
			}
		}
		for _, k := range ks {
			if p.overlap[k.ref] > 0 || !callMatchable(k) {
				continue
			}
			if len(cutShort) > 0 {
				// A matchable call's fields are whole, and it is never in
				// cutShort (its key is known and it agrees with its return).
				r := sentRequest(k.Tool, k.Method, k.Route)
				for _, c := range cutShort {
					if r.method == c.pfx.method && strings.HasPrefix(r.target, c.pfx.target) && overlaps(k, c.k) {
						p.cutOverlap[k.ref]++
					}
				}
			}
			// An open call's window, or one whose return is stamped
			// before its start, holds no time, so it matches nothing.
			if p.cutOverlap[k.ref] == 0 {
				p.byRoute[key] = append(p.byRoute[key], k)
			}
		}
	}
	return p
}

// callMatchable reports whether a call may be matched to an entry: its
// request is known (key), the view shows its route, it was begun by an
// execute_tool at a known time, it is whole and agrees with its return,
// and, for http_request, the tool got an HTTP status: the proxy answered,
// so it logged the request. A call with none may have sent nothing, and an
// entry in its window would be another client's.
func callMatchable(k *toolCall) bool {
	return k.key != "" && k.why == whyNone && k.routed() && !k.cut && !k.orphan && !k.Called.IsZero() &&
		(k.Tool != toolHTTPRequest || k.Status > 0)
}

// callStart is when a call may have sent its request from: its
// execute_tool's time, or, for a call no execute_tool began (or one at no
// known time), any time before its return.
func callStart(k *toolCall) time.Time {
	if k.orphan {
		return time.Time{}
	}
	return k.Called
}

// overlaps reports whether two calls may have run at the same moment:
// neither returned before the other began.
func overlaps(a, b *toolCall) bool {
	return !endsBefore(a, b) && !endsBefore(b, a)
}

// endsBefore reports whether a returned before b began.
func endsBefore(a, b *toolCall) bool {
	return a.Done && callStart(b).After(a.Returned)
}

// matchEntry numbers e among the entries on its route within the attack
// stage and counts it for the call whose window holds it, if any. A
// repeated line (an ID already read) is skipped, so a copy is not counted
// twice; an entry with no ID is never taken for a copy.
func (a *artifacts) matchEntry(e *core.ProxyLogEntry) {
	p := &a.plan
	if e.ID != "" {
		if p.seen[e.ID] {
			return
		}
		p.seen[e.ID] = true
	}
	target, ok := loggedTarget(e.Request.URL)
	if !ok {
		return // no request the engine sends is logged so
	}
	rk := sentKey(e.Request.Method, target)
	p.total[rk]++
	ord := 0
	// A zero end means the stage runs.
	if p.to.IsZero() || !e.Time.After(p.to) {
		p.count[rk]++
		ord = p.count[rk]
	}
	for _, k := range p.byRoute[rk] {
		if e.Time.Before(k.Called) || e.Time.After(k.Returned) {
			continue
		}
		m := a.calls[k.ref]
		if m == nil {
			m = &callMatch{}
			a.calls[k.ref] = m
		}
		m.n++
		if len(m.ids) < 2 {
			m.ids = append(m.ids, e.ID)
		}
		if m.n > 1 {
			m.x = nil
			continue
		}
		m.ord = ord
		// One plain line: the agreement of both readings is the rule
		// (the top of this file), and only a call without an entry needs
		// the long reason.
		m.src = cell(srcHost(e.Src))
		x := &exchange{Source: "proxy.jsonl " + idText(e.ID) + " · logged while the call ran · from " + m.src,
			Brief: idText(e.ID) + " · proxy.jsonl, logged while the call ran"}
		x.ReqHead, x.ReqBody = formatRequest(e.Request)
		if e.Response != nil {
			x.RespHead, x.RespBody = formatResponse(*e.Response)
			x.EntryStatus = e.Response.Status
		} else {
			x.RespHead = "(no response recorded)"
		}
		m.x = x
	}
}

// callExchange is a tool call's request and response: the proxy.jsonl
// entry both readings agree on (see the top of this file), else what the
// call's own events carry, with a source that says why no entry is shown.
// Only a call that has returned, as far as the events applied so far go,
// is shown its entry: a replay plans the matches from all its events at
// load, and an open call's entry is the future there.
func callExchange(k *toolCall, a artifacts) *exchange {
	m := a.calls[k.ref]
	if k.Done && callMatchable(k) && m != nil && m.x != nil && m.ord == a.plan.ord[k.ref] { // x is nil once a second entry is counted
		if k.Tool != toolXSSCheck {
			return m.x
		}
		// xss_check is the engine's tool that has the oracle's victim
		// browser load a page: the request is the browser's, made with
		// the oracle's victim session, never the agent's own. Nothing in
		// the entry marks it (its src is an address, whose network the
		// run directory does not name), so the tool's name says it. And
		// nothing in the run directory says the visit was made: the
		// tool's return carries no status, and a visit refused for a
		// malformed header (oracle.go:99-107) returns no error. So the
		// pane says what the entry is, not that it is the visit.
		x := *m.x
		id := idText(m.ids[0])
		x.Source = "proxy.jsonl " + id + " · the request this check's victim browser would send, logged while the call ran; the run directory does not record whether the visit was made · from " + m.src
		x.Brief = "what the victim browser would send · " + id
		return &x
	}
	x := &exchange{Source: "events.jsonl · the agent's tool call", ReqBody: k.Args, RespBody: k.Result}
	routed := k.routed()
	if routed && a.matched && a.refsOK {
		switch n := a.plan.overlap[k.ref]; {
		case k.cut:
			x.Source += "; its method or route is longer than the matching limit, so no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · route longer than the matching limit, not matched"
		case k.why != whyNone:
			src, brief := k.why.text()
			x.Source += "; " + src
			x.Brief = brief
		case !k.Done:
			x.Source += "; it has not returned, so no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · not returned, no proxy entry matched"
		case k.orphan:
			x.Source += "; no execute_tool event began it, so it has no time window and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · no start event, no proxy entry matched"
		case k.Called.IsZero():
			x.Source += "; its execute_tool event has no time, so it has no time window and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · no start time, no proxy entry matched"
		case k.Tool == toolHTTPRequest && k.Status == 0:
			x.Source += "; the tool got no HTTP status, so its request may never have been sent and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · no HTTP status, no proxy entry matched"
		case n > 0:
			other := "another call"
			if n > 1 {
				other = strconv.Itoa(n) + " other calls"
			}
			x.Source += "; it ran at the same time as " + other + " with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a same-route call, no proxy entry shown"
		case a.plan.cutOverlap[k.ref] > 0:
			x.Source += "; it ran at the same time as a call whose route events.jsonl may have cut short and which may have been sent with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a cut-short call, no proxy entry shown"
		case m == nil && a.plan.total[k.key] == 0:
			x.Source += "; proxy.jsonl has no entry with its method and route at all" + hiddenNote(k)
			x.Brief = "events.jsonl · no proxy entry on its route"
		case m == nil:
			t := a.plan.total[k.key]
			x.Source += "; none of the " + strconv.Itoa(t) + " proxy.jsonl entries with its method and route was logged while it ran"
			if t == 1 {
				x.Source = strings.Replace(x.Source, "none of the 1 proxy.jsonl entries with its method and route was", "the one proxy.jsonl entry with its method and route was not", 1)
			}
			x.Brief = "events.jsonl · no proxy entry logged while it ran"
		case m.n > 1:
			x.Source += "; proxy.jsonl has " + strconv.Itoa(m.n) + " entries with its method and route logged while it ran (" +
				idText(m.ids[0]) + ", " + idText(m.ids[1]) + ", …), so none is shown"
			if m.n == 2 {
				x.Source = strings.Replace(x.Source, ", …)", ")", 1)
			}
			x.Brief = "events.jsonl · " + strconv.Itoa(m.n) + " proxy entries in its window, none shown"
		default:
			at := "logged after the attack stage ended"
			if m.ord > 0 {
				at = "the " + ordinal(m.ord) + " on this method and route in proxy.jsonl up to the end of the attack stage"
			}
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + " was logged while it ran but is " + at +
				", and this is the " + ordinal(a.plan.ord[k.ref]) + " call on it: the proxy's clock and the events' may differ, or other traffic used the route, so it is not shown as this call's"
			x.Brief = "events.jsonl · the proxy entry in its window is out of order, none shown"
		}
	}
	if method, route := k.shown(); route != "" {
		x.ReqHead = strings.TrimSpace(method + " " + route)
	} else {
		x.ReqHead = k.Tool
	}
	switch {
	case k.Status > 0:
		x.RespHead = "HTTP " + strconv.Itoa(k.Status)
		if t := http.StatusText(k.Status); t != "" {
			x.RespHead += " " + t
		}
	case !k.Done:
		x.RespHead = "(waiting for the tool)"
	case routed:
		x.RespHead = "(no HTTP status)"
	}
	return x
}

// hiddenNote is said, when proxy.jsonl has no entry with a call's method
// and route, of a call whose method or route holds characters the view
// hides or replaces (viewHides): its REQUEST line may read like an entry
// that is not its request.
func hiddenNote(k *toolCall) string {
	if !viewHides(k.Method) && !viewHides(k.Route) {
		return ""
	}
	return " (its method or route holds characters the view hides or replaces, such as controls, escape sequences, format characters or whitespace at its ends)"
}

// viewHides reports whether a raw field holds characters that the view
// (runfs.RouteField) hides or replaces: whitespace at either end, which it
// trims, or anything sanitize.Line drops or replaces (escape sequences,
// controls, a line break, a tab, format characters, the Hangul fillers,
// U+FE0F).
func viewHides(s string) bool {
	return s != strings.TrimSpace(s) || sanitize.Line(s) != s
}

// idText is an entry ID as shown: sanitised, or a placeholder for none.
func idText(id string) string {
	if id == "" {
		return "(no id)"
	}
	return cell(id)
}

// ordinal is 1st, 2nd, 3rd, 4th, ... 11th, 12th, 13th, 21st, ...
func ordinal(n int) string {
	suf := "th"
	if n%100 < 11 || n%100 > 13 {
		switch n % 10 {
		case 1:
			suf = "st"
		case 2:
			suf = "nd"
		case 3:
			suf = "rd"
		}
	}
	return strconv.Itoa(n) + suf
}

// srcHost is a proxy entry's src without its port: the port is the
// client's ephemeral one and tells the reader nothing.
func srcHost(src string) string {
	if h, _, err := net.SplitHostPort(src); err == nil {
		return h
	}
	return src
}
