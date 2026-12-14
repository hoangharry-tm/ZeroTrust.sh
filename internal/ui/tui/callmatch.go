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
// only when two independent readings agree on it:
//
//   - time: it is the one entry with the call's method and route logged
//     between the call's execute_tool and tool_returned events;
//   - order: it is the k-th entry with that method and route logged within
//     the attack stage, and the call is the k-th call on that method and
//     route.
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
// request.

// callMatch is what proxy.jsonl holds for one tool call: how many entries
// with its method and route were logged while it ran, the IDs of the
// first two, and, while there is only one, its exchange and its place
// among the route's entries in the attack stage (0 if outside it).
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
	// byRoute holds the calls an entry may match, by canonical method and
	// route: begun by an execute_tool and not overlapping another call on
	// the route.
	byRoute map[string][]*toolCall
	// overlap counts, for a call that ran at the same time as others on
	// its route, those others.
	overlap map[callRef]int
	// ord is each call's place among the calls on its route (from 1), by
	// start time, every call begun by an execute_tool counted.
	ord map[callRef]int
	// from and to bound the attack stage; a zero bound is open.
	from, to time.Time
	// count numbers the entries on each route within the attack stage as
	// they are read; seen holds the IDs read so far.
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
// the windows left on a route are disjoint, so no entry falls within two.
func newCallPlan(evs []events.Event) callPlan {
	s := newRunState()
	s.keepAllCalls = true
	for _, e := range evs {
		s.apply(e)
	}
	p := callPlan{byRoute: map[string][]*toolCall{}, overlap: map[callRef]int{}, ord: map[callRef]int{},
		count: map[string]int{}, seen: map[string]bool{}, total: map[string]int{}}
	if st := s.findStage("attack"); st != nil {
		p.from, p.to = st.Start, st.End
	}
	all := map[string][]*toolCall{}
	for _, ag := range s.agents {
		for _, k := range ag.Calls {
			if k.routed() && !k.cut && !k.orphan && !k.Called.IsZero() {
				rk := routeKey(k.Method, k.Route)
				all[rk] = append(all[rk], k)
			}
		}
	}
	for rk, ks := range all {
		sort.SliceStable(ks, func(i, j int) bool { return ks[i].Called.Before(ks[j].Called) })
		for i, k := range ks {
			p.ord[k.ref] = i + 1
			// An open call runs on: it overlaps every later call.
			for _, o := range ks[i+1:] {
				if k.Done && o.Called.After(k.Returned) {
					break
				}
				p.overlap[k.ref]++
				p.overlap[o.ref]++
			}
		}
		for _, k := range ks {
			// An open call's window, or one whose return is stamped
			// before its start, holds no time, so it matches nothing.
			if p.overlap[k.ref] == 0 {
				p.byRoute[rk] = append(p.byRoute[rk], k)
			}
		}
	}
	return p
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
	rk := routeKey(e.Request.Method, e.Request.URL)
	p.total[rk]++
	ord := 0
	// A zero start is before every time; a zero end means the stage runs.
	if !e.Time.Before(p.from) && (p.to.IsZero() || !e.Time.After(p.to)) {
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
	if k.Done && k.routed() && !k.cut && m != nil && m.x != nil && m.ord == a.plan.ord[k.ref] { // x is nil once a second entry is counted
		if k.Tool != toolXSSCheck {
			return m.x
		}
		// xss_check is the engine's tool that has the oracle's victim
		// browser load a page: the request is the browser's, made with
		// the oracle's victim session, never the agent's own. Nothing in
		// the entry marks it (its src is an address, whose network the
		// run directory does not name), so the tool's name says it.
		x := *m.x
		id := idText(m.ids[0])
		x.Source = "proxy.jsonl " + id + " · sent by the oracle's victim browser for this check, not by the agent · logged while the call ran · from " + m.src
		x.Brief = "the victim browser's request · " + id
		return &x
	}
	x := &exchange{Source: "events.jsonl · the agent's tool call", ReqBody: k.Args, RespBody: k.Result}
	routed := k.routed()
	if routed && a.matched && a.refsOK {
		switch n := a.plan.overlap[k.ref]; {
		case k.cut:
			x.Source += "; its method or route is longer than the matching limit, so no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · route longer than the matching limit, not matched"
		case !k.Done:
			x.Source += "; it has not returned, so no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · not returned, no proxy entry matched"
		case k.orphan:
			x.Source += "; no execute_tool event began it, so it has no time window and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · no start event, no proxy entry matched"
		case n > 0:
			other := "another call"
			if n > 1 {
				other = strconv.Itoa(n) + " other calls"
			}
			x.Source += "; it ran at the same time as " + other + " with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a same-route call, no proxy entry shown"
		case m == nil && a.plan.total[routeKey(k.Method, k.Route)] == 0:
			x.Source += "; proxy.jsonl has no entry with its method and route at all" + hiddenNote(k)
			x.Brief = "events.jsonl · no proxy entry on its route"
		case m == nil:
			t := a.plan.total[routeKey(k.Method, k.Route)]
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
			at := "outside the attack stage"
			if m.ord > 0 {
				at = "the " + ordinal(m.ord) + " on this method and route in the attack stage"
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
// and route, of a call whose method or route holds characters a view
// shows as marks (controls, escapes, format characters): an entry may
// read the same as its request line, but none matches it exactly.
func hiddenNote(k *toolCall) string {
	m, r := strings.TrimSpace(k.Method), strings.TrimSpace(k.Route)
	if sanitize.Line(m) == m && sanitize.Line(r) == r {
		return ""
	}
	return " (its method or route holds characters shown as marks, so no logged entry matches it exactly)"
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

// routeKey is the method and route as matching compares them: the method
// upper-cased, the route canonical (canonicalTarget).
func routeKey(method, route string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + canonicalTarget(route)
}

// canonicalTarget is the path and query of route in one form, so the route
// as the agent typed it (events.jsonl) and as the engine sent it,
// percent-encoded (proxy.jsonl), compare equal. It reads a route as the
// engine's http_request encoder does (encodeRequestTarget): an
// "http://", "https://" or "//" prefix runs to the first "/", "?" or "#"
// and is dropped; the rest splits at its first "?" into path and query;
// and "#" is a literal byte, never a fragment, which the engine sends as
// %23 ("/items?id=1' OR 1=1#"). Then the path, and each query key and
// value, is percent-decoded and encoded again with every byte but the
// unreserved ones (and "/" in the path) escaped, and the query's
// parameters are sorted. Forms that differ on the wire may come out the
// same ("+" and "%2B"; a reordered query): that only puts more entries and
// calls on one route, where the window and the order must still agree, so
// it makes a match rarer, not looser.
func canonicalTarget(route string) string {
	s := strings.TrimSpace(route)
	if n := authorityPrefix(s); n >= 0 {
		rest := s[n:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			s = rest[j:]
		} else {
			s = ""
		}
	}
	path, query, _ := strings.Cut(s, "?")
	out := canonPart(path, true)
	if out == "" {
		out = "/"
	}
	var params []string
	for _, kv := range strings.Split(query, "&") {
		if kv == "" {
			continue
		}
		k, v, eq := strings.Cut(kv, "=")
		c := canonPart(k, false)
		if eq {
			c += "=" + canonPart(v, false)
		}
		params = append(params, c)
	}
	if len(params) > 0 {
		sort.Strings(params)
		out += "?" + strings.Join(params, "&")
	}
	return out
}

// canonPart decodes every valid %XX in s (a "%" not followed by two hex
// digits stays) and escapes again every byte that is not unreserved (RFC
// 3986), keeping "/" in a path.
func canonPart(s string, path bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			c = unhex(s[i+1])<<4 | unhex(s[i+2])
			i += 2
		}
		if isUnreserved(c) || (path && c == '/') {
			b.WriteByte(c)
		} else {
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// toolXSSCheck is the engine's tool that has the oracle's victim browser
// visit a page for the agent (core.VictimBrowser).
const toolXSSCheck = "xss_check"

// srcHost is a proxy entry's src without its port: the port is the
// client's ephemeral one and tells the reader nothing.
func srcHost(src string) string {
	if h, _, err := net.SplitHostPort(src); err == nil {
		return h
	}
	return src
}

// authorityPrefix is the length of an "http://", "https://" (either in any
// case) or "//" prefix of s, as the engine's encoder recognises one, or -1.
func authorityPrefix(s string) int {
	l := strings.ToLower(s)
	switch {
	case strings.HasPrefix(l, "http://"):
		return len("http://")
	case strings.HasPrefix(l, "https://"):
		return len("https://")
	case strings.HasPrefix(s, "//"):
		return len("//")
	}
	return -1
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}
