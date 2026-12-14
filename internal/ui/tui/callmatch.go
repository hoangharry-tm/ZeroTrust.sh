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
// logs them; "its method and route" below means these), every request that
// could share them is accounted for, and two independent readings agree on
// the entry:
//
//   - time: it is the one entry with the call's method and route logged
//     between the call's execute_tool and tool_returned events;
//   - order: it is the k-th entry with that method and route in
//     proxy.jsonl up to the end of the attack stage, and the call is the
//     k-th call on that method and route.
//
// The time reading alone would take the wrong entry if the proxy's clock
// (the container's) ran ahead of or behind the events' (the host's) by
// more than the gap between two calls on a route; the order reading alone
// would take the wrong entry if other traffic on the route came between.
// Together they are wrong only when other traffic on the route and a clock
// skew line up, so no call is matched while other traffic on its method
// and route is possible:
//
//   - another call on them ran, or may have been running, at the same time
//     (overlap), or one whose route events.jsonl may have cut and that may
//     have sent them (cutOverlap); a call with no tool_returned event runs
//     until its bound (runState.bound), or on to the end of the run;
//   - a call that may send requests this view cannot work out
//     (sendsUnknown: run_tool, xss_check's login and the page's own loads, a
//     tool not known here) ran at the same time (unknownOverlap). The windows
//     compared are both the events' (the host's clock), so no skew margin is
//     needed;
//   - an entry on them is stamped before the attack stage began (early):
//     another stage's traffic, or a call's under a proxy clock behind the
//     events'; the order cannot tell which;
//   - proxy.jsonl holds more entries on them up to the end of the attack
//     stage than there are calls that may have sent them (surplus): some
//     other traffic used them, at a time no event bounds.
//
// The order counts from the start of proxy.jsonl, so a proxy clock behind
// the events' cannot drop the first call's entry from it; with early, no
// matched call's key has an entry before the stage anyway.
//
// For http_request the entry must also answer with the status the tool got,
// or have no response when the tool got the proxy's own 502 (v2 366ac38
// internal/sandbox/ztproxy/serve.go:145-151, the ErrorHandler, which runs
// inside rp.ServeHTTP at :169). A status alone does not show that the
// proxy logged the request: ServeHTTP (:156-187) writes the entry only
// after rp.ServeHTTP returns, and a request can get a status yet never
// reach that write:
//
//   - Go's server answers some before the handler runs: 417 for an Expect
//     other than 100-continue, 431 for a header block over its limit, 400,
//     501;
//   - when the target's response body ends short (a chunked one too),
//     ReverseProxy has already sent the status and panics with
//     http.ErrAbortHandler (Go 1.26 net/http/httputil/reverseproxy.go:628),
//     which unwinds ServeHTTP past the write, while the engine keeps the
//     status and the short body (ztproxy/send.go:117 lets
//     io.ErrUnexpectedEOF through);
//   - the write itself fails (serve.go:181-186).
//
// An entry that answered 101 while the tool got 502 may be the call's own
// even though the two differ: the proxy logs the target's 101 and answers
// 502 itself when it cannot make the switch (reverseproxy.go:589-593,
// handleUpgradeResponse :835). Its status cannot vouch for it, so it is not
// shown either.
//
// What remains rests on where requests through the proxy come from during
// the attack stage. In v2 (366ac38) the egress self-test and the readiness
// wait are TCP probes (internal/sandbox/egress.go:177, sandbox.go:566-590)
// and the victim account is seeded by a command run in the target service
// (internal/oracle/browser.go:620-633): none goes through the proxy. The
// agent's tool calls do, and so can the target itself: zt-proxy listens on
// :8080 on every interface (internal/sandbox/rewrite.go:953) and is on all
// three networks, the target's included (:957-961), so a request the
// target sends to it (after an SSRF, say) is logged like any other. Its
// entry's src is an address on the target network, but the run directory
// records no network's addresses (run.json names none), so the view cannot
// set it apart.
//
// So an entry that is not the call's can still be shown when a request on
// its method and route that this view cannot attribute (the target's own,
// or one a call sent that did not run at the same time) took the place, in
// both readings, of a call on them that logged nothing (one of the cases
// above, one whose request never reached the proxy, or one whose return
// disagrees with it and that sent the other request), and was logged in
// the call's window, or a clock skew put it there. Nothing in the run
// directory tells such an entry from the call's own. The pane's SOURCE says
// only that the entry was logged while the call ran, and the host it came
// from; nothing here claims the entry must be the call's request.

// callMatch is what proxy.jsonl holds for one tool call: how many entries
// with its method and route were logged while it ran, the IDs of the
// first two, and, while there is only one, its exchange, its response's
// status and its place among the route's entries up to the end of the
// attack stage (0 if logged after it).
type callMatch struct {
	n   int
	ids []string
	src string // the one entry's src, its host only (srcHost), sanitised
	ord int
	// resp is whether the one entry has a response, status its status.
	resp   bool
	status int
	x      *exchange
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
	// that could share it; unknownOverlap, for a call that overlaps none
	// of those, the calls that may send requests this view cannot work out
	// (toolCall.unknown) that ran at the same time.
	overlap, cutOverlap, unknownOverlap map[callRef]int
	// maybe marks a call one of whose counted others may not have run at
	// the same time as it, only may have (certain): its reason says so.
	maybe map[callRef]bool
	// ord is each call's place among the calls on its key (from 1), by
	// start time (callStart), every call with a key counted; calls counts
	// them on each key.
	ord   map[callRef]int
	calls map[string]int
	// from and to are the start and the end of the attack stage; to is
	// zero while it runs.
	from, to time.Time
	// count numbers the entries on each route up to the end of the attack
	// stage as they are read; seen holds the IDs read so far.
	count map[string]int
	seen  map[string]bool
	// total counts every entry on each route, in the attack stage or not;
	// early marks a route with an entry stamped before the stage began.
	total map[string]int
	early map[string]bool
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
// against that call (cutOverlap), and so is any call that may send
// requests this view cannot work out (unknownOverlap).
func newCallPlan(evs []events.Event) callPlan {
	s := newRunState()
	s.keepAllCalls = true
	for _, e := range evs {
		s.apply(e)
	}
	p := callPlan{byRoute: map[string][]*toolCall{}, overlap: map[callRef]int{}, cutOverlap: map[callRef]int{}, unknownOverlap: map[callRef]int{}, maybe: map[callRef]bool{},
		ord: map[callRef]int{}, calls: map[string]int{}, count: map[string]int{}, seen: map[string]bool{}, total: map[string]int{}, early: map[string]bool{}}
	if st := s.findStage("attack"); st != nil {
		p.from, p.to = st.Start, st.End
	}
	all := map[string][]*toolCall{}
	// cutShort pairs a call events.jsonl may have cut with what its
	// request must start with.
	type cutCall struct {
		k   *toolCall
		pfx *sentReq
	}
	var cutShort []cutCall
	var unknown []*toolCall
	for _, ag := range s.agents {
		for _, k := range ag.Calls {
			if k.unknown {
				unknown = append(unknown, k)
			}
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
		p.calls[key] = len(ks)
		sort.SliceStable(ks, func(i, j int) bool { return callStart(ks[i]).Before(callStart(ks[j])) })
		for i, k := range ks {
			p.ord[k.ref] = i + 1
			// An open call with no bound runs on: it overlaps every
			// later call.
			for _, o := range ks[i+1:] {
				if endsBefore(k, o) {
					break
				}
				p.overlap[k.ref]++
				p.overlap[o.ref]++
				p.maybe[k.ref] = p.maybe[k.ref] || !certain(o)
				p.maybe[o.ref] = p.maybe[o.ref] || !certain(k)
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
						p.maybe[k.ref] = p.maybe[k.ref] || !certain(c.k)
					}
				}
			}
			if p.cutOverlap[k.ref] > 0 {
				continue
			}
			for _, u := range unknown {
				if u != k && overlaps(k, u) {
					p.unknownOverlap[k.ref]++
					p.maybe[k.ref] = p.maybe[k.ref] || !certain(u)
				}
			}
			// An open call's window, or one whose return is stamped
			// before its start, holds no time, so it matches nothing.
			if p.unknownOverlap[k.ref] == 0 {
				p.byRoute[key] = append(p.byRoute[key], k)
			}
		}
	}
	return p
}

// callMatchable reports whether a call may be matched to an entry: its
// request is known (key), the view shows its route, it was begun by an
// execute_tool at a known time, it is whole and agrees with its return,
// for http_request the tool got an HTTP status, and for xss_check the
// tool returned no error. An http_request with no status may have sent
// nothing, and an xss_check that failed may have made no visit: an entry
// in its window would be another client's. A status does not show that
// the proxy logged the request (Go's server answers some itself, the top
// of this file): the entry must also answer with it (statusAgrees).
func callMatchable(k *toolCall) bool {
	return k.key != "" && k.why == whyNone && k.routed() && !k.cut && !k.orphan && !k.Called.IsZero() &&
		(k.Tool != toolHTTPRequest || k.Status > 0) && (k.Tool != toolXSSCheck || !k.errored)
}

// statusAgrees reports whether the one entry in an http_request's window
// answered as the tool says it did: with the status the tool got, or with
// no response when the tool got the proxy's own 502 (the target never
// answered). xss_check returns no status, so there is nothing to compare.
func statusAgrees(k *toolCall, m *callMatch) bool {
	switch {
	case k.Tool != toolHTTPRequest:
		return true
	case m.resp:
		return m.status == k.Status
	}
	return k.Status == http.StatusBadGateway
}

// keyClear reports whether nothing on a call's key rules out counting its
// entries: none is stamped before the attack stage began, and no more were
// logged up to its end than there are calls that may have sent them.
func keyClear(k *toolCall, p *callPlan) bool {
	return !p.early[k.key] && p.count[k.key] <= p.calls[k.key]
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

// callEnd is when a call had finished by: its tool_returned event's time,
// or its bound (runState.bound); ok is false for an open call with none,
// which may run on to the end of the run.
func callEnd(k *toolCall) (end time.Time, ok bool) {
	switch {
	case k.Done:
		return k.Returned, true
	case k.bounded:
		return k.bound, true
	}
	return time.Time{}, false
}

// certain reports whether a call's window is known from both ends: it was
// begun by an execute_tool at a known time and has returned. Of two calls
// whose windows overlap, it is certain both ran at the same time only when
// both are certain; else one may only have been running then.
func certain(k *toolCall) bool {
	return k.Done && !k.orphan && !k.Called.IsZero()
}

// overlaps reports whether two calls may have run at the same moment:
// neither finished before the other began.
func overlaps(a, b *toolCall) bool {
	return !endsBefore(a, b) && !endsBefore(b, a)
}

// endsBefore reports whether a had finished before b began.
func endsBefore(a, b *toolCall) bool {
	end, ok := callEnd(a)
	return ok && callStart(b).After(end)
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
	if !p.from.IsZero() && e.Time.Before(p.from) {
		p.early[rk] = true
	}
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
		m.resp = e.Response != nil
		m.status = 0
		if m.resp {
			m.status = e.Response.Status
		}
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
	if k.Done && callMatchable(k) && m != nil && m.x != nil && m.ord == a.plan.ord[k.ref] && statusAgrees(k, m) && keyClear(k, &a.plan) { // x is nil once a second entry is counted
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
		// malformed header (oracle.go:99-107) returns no error; the
		// victim's login and the page's own loads go through the proxy
		// too. So the pane says what the entry is, never that it is the
		// visit's.
		x := *m.x
		id := idText(m.ids[0])
		x.Source = "proxy.jsonl " + id + " · " + xssSource + " · from " + m.src
		x.Brief = "an entry on the victim browser's route · " + id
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
		case !k.Done && k.bounded:
			x.Source += "; " + boundText(k.boundBy) + ", as happens when the agent calls a tool it does not have, so no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · no return event, no proxy entry matched"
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
		case k.Tool == toolXSSCheck && k.errored:
			x.Source += "; the check returned an error, so the visit may never have been made and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · the check returned an error, no proxy entry matched"
		case n > 0:
			other := "another call"
			if n > 1 {
				other = strconv.Itoa(n) + " other calls"
			}
			if a.plan.maybe[k.ref] {
				x.Source += "; " + other + " with its method and route may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
				x.Brief = "events.jsonl · a same-route call may have run alongside, no proxy entry shown"
				break
			}
			x.Source += "; it ran at the same time as " + other + " with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a same-route call, no proxy entry shown"
		case a.plan.cutOverlap[k.ref] > 0:
			if a.plan.maybe[k.ref] {
				x.Source += "; a call whose route events.jsonl may have cut short, and which may have been sent with its method and route, may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
				x.Brief = "events.jsonl · a cut-short call may have run alongside, no proxy entry shown"
				break
			}
			x.Source += "; it ran at the same time as a call whose route events.jsonl may have cut short and which may have been sent with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a cut-short call, no proxy entry shown"
		case a.plan.unknownOverlap[k.ref] > 0:
			other := "another tool call"
			if u := a.plan.unknownOverlap[k.ref]; u > 1 {
				other = strconv.Itoa(u) + " other tool calls"
			}
			ran := "ran"
			if a.plan.maybe[k.ref] {
				ran = "may have been running"
			}
			x.Source += "; " + other + " that may send requests this view cannot work out (such as run_tool or xss_check) " + ran + " at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a call with unknown requests, no proxy entry shown"
			if a.plan.maybe[k.ref] {
				x.Brief = "events.jsonl · a call with unknown requests may have run alongside, no proxy entry shown"
			}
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
		case !statusAgrees(k, m) && m.resp && m.status >= 100 && m.status < 200 && k.Status == http.StatusBadGateway:
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, answered " + strconv.Itoa(m.status) +
				", and the tool got 502: the proxy passes on no informational status as a final answer, and answers 502 itself when it cannot make a 101 switch, so the entry may be this call's or another client's and it is not shown as this call's"
			x.Brief = "events.jsonl · the proxy entry in its window answered 1xx, none shown"
		case !statusAgrees(k, m):
			ans := "has no response recorded"
			if m.resp {
				ans = "answered " + strconv.Itoa(m.status)
			}
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, " + ans + ", but the tool got " + strconv.Itoa(k.Status) +
				", so the entry may be another client's (the proxy never logs a request Go's server answers itself) and it is not shown as this call's"
			x.Brief = "events.jsonl · the proxy entry in its window answered otherwise, none shown"
		case a.plan.early[k.key]:
			x.Source += "; a proxy.jsonl entry with its method and route is stamped before the attack began: other traffic, or the proxy's clock is behind the events', so the entries on it cannot be counted and none is shown"
			x.Brief = "events.jsonl · a same-route proxy entry predates the attack, none shown"
		case !keyClear(k, &a.plan):
			upTo := "so far"
			if !a.plan.to.IsZero() {
				upTo = "up to the end of the attack stage"
			}
			// No count is named: the calls are counted over all of
			// events.jsonl, and a replay must not tell of calls it has not
			// reached.
			x.Source += "; proxy.jsonl has more entries with its method and route " + upTo + " than events.jsonl has calls that may have sent them, so other traffic used them and none is shown"
			x.Brief = "events.jsonl · more proxy entries on its route than calls, none shown"
		case m.ord == 0:
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, is stamped after the attack stage ended, so it has no place among the entries counted up to that end and is not shown as this call's"
			x.Brief = "events.jsonl · the proxy entry in its window is out of order, none shown"
		default:
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, is the " + ordinal(m.ord) + " on this method and route in proxy.jsonl up to the end of the attack stage, and this is the " +
				ordinal(a.plan.ord[k.ref]) + " call on it: the proxy's clock and the events' may differ, or other traffic used the route, so it is not shown as this call's"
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
	case !k.Done && k.bounded:
		x.RespHead = "(no tool_returned event)"
	case !k.Done:
		x.RespHead = "(waiting for the tool)"
	case routed:
		x.RespHead = "(no HTTP status)"
	}
	return x
}

// xssSource is the SOURCE of an xss_check matched to an entry, between the
// entry's ID and its host.
const xssSource = "logged while it ran, with the method and route its victim browser would request; nothing in the run directory shows it is the visit's"

// boundText says what bounded an open call (runState.bound) by its kind,
// and nothing more: a later tool_returned event may still come for it,
// and what kept it from returning is not in the run directory.
func boundText(by boundKind) string {
	switch by {
	case boundTick:
		return "no tool_returned event came for it before its agent's next model call returned (its budget_tick event)"
	case boundOther:
		return "no tool_returned event came for it before another agent's event (the engine runs one agent at a time)"
	}
	return "no tool_returned event came for it before the attack stage ended"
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
