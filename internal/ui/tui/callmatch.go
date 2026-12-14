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
//     have sent them (cutOverlap); a call with no tool_returned event, or
//     with one that has no time or is stamped before it began
//     (toolCall.mayEnd), runs until its bound (runState.bound), or on to
//     the end of the run;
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
// matched call's key has an entry before the stage anyway. The stage's
// start is the first stage_started event of the attack stage: until a
// frame has replayed it, or when it has no time, the frame shows no call
// an entry and names no start. Once a frame has replayed a second one
// (the engine starts the attack stage once), it shows no call an entry
// either: traffic of the stages between the two starts could not be told
// from the attack's. Nor is a call begun after the attack stage ended with
// no start of it between (in the order of the events): its route's
// entries then may be another stage's.
//
// A replay plans from all its events at load, but a frame judges a call's
// others from the events it has replayed (callPlan.at): a call none of
// them began or returned is not counted, and one whose return or bound
// none of them holds is open there and may have been running; a reason
// says a call ran at the same time only once both returns are replayed.
// Two things a frame decides still use events after it:
//
//   - surplus counts the calls over all of events.jsonl, as its entries
//     are counted up to the end of the attack stage, so whether a frame
//     shows a call its entry (not only the reason it gives) can depend on
//     calls replayed later;
//   - the entries are counted (count, ord) up to the attack stage's end as
//     the whole log leaves it: the last stage_ended, or none if the stage
//     started again after it, so whether an entry is at the call's place
//     can depend on an end replayed later.
//
// The reasons name neither: no count of calls or entries, no entry's place
// before the frame has replayed that end, no end the frame has not
// replayed, and no start it has not replayed.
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
// A replay plans from all its events at load; what a frame shows of the
// plan is judged from the events replayed by then only (at).
type callPlan struct {
	// byRoute holds the calls an entry may match, by key (sentKey): each
	// matchable (callMatchable). Whether one is shown its entry also
	// depends on the calls that ran at the same time (at).
	byRoute map[string][]*toolCall
	// onKey holds every call with a key, under it, and every call whose
	// return names another request, under that one's, each list in the
	// order of the calls' start times (callStart).
	onKey map[string][]planCall
	// cutShort holds the calls events.jsonl may have cut, with what their
	// request must start with; unknown, the calls that may send requests
	// this view cannot work out (toolCall.unknown).
	cutShort []cutCall
	unknown  []*toolCall
	// byCalled holds every call by the event that began it (calledN: its
	// return, for an orphan); events counts the events planned from; endN
	// numbers the one that ended the attack stage (0: none, or the stage
	// started again after it); fromN numbers its first stage_started
	// (0: none), and againN the second (0: none).
	byCalled                    map[int]*toolCall
	events, endN, fromN, againN int
	// late marks the calls begun after the attack stage ended, with no
	// start of it between (in the order of the events).
	late map[*toolCall]bool
	// calls counts the calls on each key over all of events.jsonl.
	calls map[string]int
	// from is the time of the attack stage's first stage_started event,
	// zero if it has none; to its end, zero while it runs or once it
	// started again.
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

// planCall is a call on a key: under its own (alt false), or under the
// request its return names (alt true), which is known only once it has
// returned.
type planCall struct {
	k   *toolCall
	alt bool
}

// cutCall is a call events.jsonl may have cut, with what its request must
// start with: its own (alt false), or, known once it has returned, the one
// its return names.
type cutCall struct {
	k   *toolCall
	pfx *sentReq
	alt bool
}

// in reports whether the first n events show the call under this key.
func (c planCall) in(n int) bool {
	if c.alt {
		return returnedBy(c.k, n)
	}
	return c.k.calledN <= n
}

// in reports whether the first n events show the call's prefix.
func (c cutCall) in(n int) bool {
	if c.alt {
		return returnedBy(c.k, n)
	}
	return c.k.calledN <= n
}

// newCallPlan folds evs into a state of its own, as the view folds them
// but keeping every call, and plans the match.
//
// An agent may run several tool calls of one turn at once, and the events
// carry no call ID: when two calls with the same method and route were
// running at the same moment, an entry logged then may be either's, and
// which tool_returned ends which call is not known either. Such a call is
// shown no entry, and its reason counts the others (at). With them left
// out, the windows left on a key are disjoint, so no entry falls within
// two shown calls.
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
	p := callPlan{byRoute: map[string][]*toolCall{}, onKey: map[string][]planCall{}, byCalled: map[int]*toolCall{},
		calls: map[string]int{}, count: map[string]int{}, seen: map[string]bool{}, total: map[string]int{}, early: map[string]bool{},
		late: map[*toolCall]bool{}}
	// ended is whether the attack stage's last stage event so far is its
	// end; lateN numbers the execute_tool events applied then.
	ended := false
	lateN := map[int]bool{}
	for _, e := range evs {
		s.apply(e)
		if e.Kind == events.EventToolCalled && ended {
			lateN[s.n] = true
		}
		if key(e.Stage) == key("attack") {
			switch e.Kind {
			case events.EventStageStarted:
				ended = false
				p.endN = 0
				switch {
				case p.fromN == 0:
					p.from, p.fromN = e.Time, s.n
				case p.againN == 0:
					p.againN = s.n
				}
			case events.EventStageEnded:
				ended = true
				p.endN = s.n
			}
		}
	}
	p.events = s.n
	if st := s.findStage("attack"); st != nil {
		p.to = st.End
	}
	for _, ag := range s.agents {
		for _, k := range ag.Calls {
			p.byCalled[k.calledN] = k
			if lateN[k.calledN] {
				p.late[k] = true
			}
			if k.unknown {
				p.unknown = append(p.unknown, k)
			}
			switch {
			case k.key != "":
				p.onKey[k.key] = append(p.onKey[k.key], planCall{k, false})
			case k.pfx != nil:
				p.cutShort = append(p.cutShort, cutCall{k, k.pfx, false})
			}
			switch r := k.alt; {
			case r == nil:
			case r.prefix:
				p.cutShort = append(p.cutShort, cutCall{k, r, true})
			case sentKey(r.method, r.target) != k.key:
				alt := sentKey(r.method, r.target)
				p.onKey[alt] = append(p.onKey[alt], planCall{k, true})
			}
			if callMatchable(k) {
				p.byRoute[k.key] = append(p.byRoute[k.key], k)
			}
		}
	}
	for key, ks := range p.onKey {
		p.calls[key] = len(ks)
		sort.SliceStable(ks, func(i, j int) bool { return callStart(ks[i].k).Before(callStart(ks[j].k)) })
	}
	return p
}

// callFrame is what a frame shows of the plan for one call, judged from
// the events replayed by then (callPlan.at).
type callFrame struct {
	// overlap counts the other calls on the call's key that ran, or may
	// have been running, at the same time; cutOverlap, for a matchable
	// call that overlaps none of them, the calls events.jsonl may have cut
	// that could share its key and did so; unknownOverlap, for one that
	// overlaps none of those either, the calls that may send requests this
	// view cannot work out and did so.
	overlap, cutOverlap, unknownOverlap int
	// maybe marks a call one of whose counted others may not have run at
	// the same time as it, only may have, as far as the events go: its
	// reason says so.
	maybe bool
	// ord is the call's place among the calls on its key (from 1), by
	// start time (callStart), counting the calls the frame holds.
	ord int
}

// callFor is the plan's call for the view's call k in a frame that has
// applied the first n events, or nil when the two may not be one call.
// The plan keeps every call; the view keeps only the last maxAgentCalls
// of an agent, so a tool_returned event whose call it dropped is paired
// there with another call, or made an orphan. So a call is the plan's
// only when the same event began it and, as far as the frame goes, the
// same event returned it.
func (p *callPlan) callFor(k *toolCall, n int) *toolCall {
	pk := p.byCalled[k.calledN]
	if pk == nil {
		return nil
	}
	ret := 0
	if returnedBy(pk, n) {
		ret = pk.returnedN
	}
	if ret != k.returnedN {
		return nil
	}
	return pk
}

// at is the plan for its call k as the first n events show it: a call no
// event of them began or returned (an orphan's only event is its return)
// is not counted, an open one's window runs on unless one of them bounds
// it, only one they show to have returned is certain, and a call counts as
// one that may send requests this view cannot work out once one of them
// shows it. So what a frame shows of a call's others depends on no later
// event, even when an event's time steps back: a call whose return or
// bound is placed after the frame is open there, and may have been
// running.
func (p *callPlan) at(k *toolCall, n int) callFrame {
	var f callFrame
	if k == nil || k.key == "" {
		return f
	}
	ks := p.onKey[k.key]
	self := -1
	for i, c := range ks {
		if c.k == k && !c.alt {
			self = i
			break
		}
	}
	if self < 0 {
		return f
	}
	f.ord = 1
	for i, c := range ks {
		if i == self || !c.in(n) {
			continue
		}
		if i < self {
			f.ord++
		}
		// Of two calls, the one that started first must not have finished
		// before the other began.
		first, last := c.k, k
		if i > self {
			first, last = k, c.k
		}
		if !endsBeforeAt(first, last, n) {
			f.overlap++
			f.maybe = f.maybe || !certainAt(c.k, n) || touchesAt(first, last, n)
		}
	}
	if f.overlap > 0 || !callMatchable(k) {
		return f
	}
	// A matchable call's fields are whole, and it is never in cutShort
	// (its key is known and it agrees with its return).
	r := sentRequest(k.Tool, k.Method, k.Route)
	for _, c := range p.cutShort {
		if c.in(n) && r.method == c.pfx.method && strings.HasPrefix(r.target, c.pfx.target) && overlapsAt(k, c.k, n) {
			f.cutOverlap++
			f.maybe = f.maybe || !certainAt(c.k, n) || touchesAt(k, c.k, n) || touchesAt(c.k, k, n)
		}
	}
	if f.cutOverlap > 0 {
		return f
	}
	for _, u := range p.unknown {
		if u != k && u.unknownN <= n && overlapsAt(k, u, n) {
			f.unknownOverlap++
			f.maybe = f.maybe || !certainAt(u, n) || touchesAt(k, u, n) || touchesAt(u, k, n)
		}
	}
	return f
}

// alone reports whether the frame shows no other call that ran, or may
// have been running, alongside the call and may share its requests.
func (f callFrame) alone() bool {
	return f.overlap == 0 && f.cutOverlap == 0 && f.unknownOverlap == 0
}

// callMatchable reports whether a call may be matched to an entry: its
// request is known (key), the view shows its route, its window is known
// at both ends (whole), it is whole and agrees with its return,
// for http_request the tool got an HTTP status, and for xss_check the
// tool returned no error. An http_request with no status may have sent
// nothing, and an xss_check that failed may have made no visit: an entry
// in its window would be another client's. A status does not show that
// the proxy logged the request (Go's server answers some itself, the top
// of this file): the entry must also answer with it (statusAgrees).
func callMatchable(k *toolCall) bool {
	return k.key != "" && k.why == whyNone && k.routed() && !k.cut && whole(k) &&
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

// returnedBy reports whether the first n events hold the call's
// tool_returned event.
func returnedBy(k *toolCall, n int) bool {
	return k.returnedN > 0 && k.returnedN <= n
}

// endAt is when a call had finished by, as the first n events show it: its
// tool_returned event's time, if that can end it (toolCall.mayEnd), else
// its bound (runState.bound), which a later return with no time or one
// stamped before the call began leaves in place; ok is false for a call
// with neither, which may run on to the end of the run.
func endAt(k *toolCall, n int) (end time.Time, ok bool) {
	switch {
	case returnedBy(k, n) && k.mayEnd(k.Returned):
		return k.Returned, true
	case k.bounded && k.boundN <= n:
		return k.bound, true
	}
	return time.Time{}, false
}

// certainAt reports whether the first n events show a call's whole
// window (whole). Of two calls whose windows overlap, it is certain both
// ran at the same time only when both are certain; else one may only have
// been running then.
func certainAt(k *toolCall, n int) bool {
	return returnedBy(k, n) && whole(k)
}

// whole reports whether a call's own events give it a window known at
// both ends: an execute_tool with a time began it, and a tool_returned
// that can end it (toolCall.mayEnd) ended it.
func whole(k *toolCall) bool {
	return k.Done && !k.orphan && !k.Called.IsZero() && k.mayEnd(k.Returned)
}

// overlapsAt reports whether two calls may have run at the same moment, as
// the first n events show them: neither finished before the other began.
func overlapsAt(a, b *toolCall, n int) bool {
	return !endsBeforeAt(a, b, n) && !endsBeforeAt(b, a, n)
}

// touchesAt reports whether the first n events show a finished at the
// very moment b began: the two windows share only that instant, so the
// calls may not have run at the same time.
func touchesAt(a, b *toolCall, n int) bool {
	end, ok := endAt(a, n)
	return ok && callStart(b).Equal(end)
}

// endsBeforeAt reports whether the first n events show a had finished
// before b began.
func endsBeforeAt(a, b *toolCall, n int) bool {
	end, ok := endAt(a, n)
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
		m := a.calls[k]
		if m == nil {
			m = &callMatch{}
			a.calls[k] = m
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

// callExchange is a tool call's request and response, in a frame that has
// applied the first n events: the proxy.jsonl entry both readings agree on
// (see the top of this file), else what the call's own events carry, with
// a source that says why no entry is shown. A replay plans the matches
// from all its events at load, so the frame judges the call's others from
// the events it has applied (callPlan.at). Whether it shows the entry can
// still depend on later events in the two ways the top of this file lists
// (surplus's count of calls over all of events.jsonl, and the end of the
// attack stage the entries are counted up to); everything else it
// decides from the events it has applied. Its reason names neither: no
// count of calls or entries, no entry's place before that end is
// replayed, and no start, end or second start of the attack stage it has
// not replayed.
// Only a call that has returned there is shown its entry: an open call's
// entry is the future.
func callExchange(k *toolCall, a artifacts, n int) *exchange {
	pk := a.plan.callFor(k, n)
	m := a.calls[pk]
	f := a.plan.at(pk, n)
	// complete: the frame has applied every event; started: the attack
	// stage's first start is among them, with a time; again: a second
	// start is; endSeen: the end the entries are counted up to is.
	complete := n >= a.plan.events
	started := a.plan.fromN > 0 && a.plan.fromN <= n && !a.plan.from.IsZero()
	again := a.plan.againN > 0 && a.plan.againN <= n
	endSeen := a.plan.endN > 0 && a.plan.endN <= n
	ended := complete || endSeen
	late := a.plan.late[pk]
	if started && !again && !late && k.Done && callMatchable(k) && m != nil && m.x != nil && f.alone() && m.ord == f.ord && statusAgrees(k, m) && keyClear(k, &a.plan) { // x is nil once a second entry is counted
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
		switch o := f.overlap; {
		case k.cut:
			x.Source += "; its method or route is longer than the matching limit, so no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · route longer than the matching limit, not matched"
		case pk == nil:
			x.Source += "; its agent has more tool calls than this view keeps (the last " + strconv.Itoa(maxAgentCalls) +
				"), and a tool_returned event may end one it dropped, so which call each return ends is not certain here and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · earlier calls dropped, return not certain, not matched"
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
		case k.Done && k.Returned.IsZero():
			x.Source += "; its tool_returned event has no time, so it has no time window and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · no return time, no proxy entry matched"
		case k.Done && !k.mayEnd(k.Returned):
			x.Source += "; its tool_returned event is stamped before it began, so it has no time window and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · return stamped before its start, no proxy entry matched"
		case k.Tool == toolHTTPRequest && k.Status == 0:
			x.Source += "; the tool got no HTTP status, so its request may never have been sent and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · no HTTP status, no proxy entry matched"
		case k.Tool == toolXSSCheck && k.errored:
			x.Source += "; the check returned an error, so the visit may never have been made and no proxy.jsonl entry is matched to it"
			x.Brief = "events.jsonl · the check returned an error, no proxy entry matched"
		case o > 0:
			other := "another call"
			if o > 1 {
				other = strconv.Itoa(o) + " other calls"
			}
			if f.maybe {
				x.Source += "; " + other + " with its method and route may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
				x.Brief = "events.jsonl · a same-route call may have run alongside, no proxy entry shown"
				break
			}
			x.Source += "; it ran at the same time as " + other + " with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a same-route call, no proxy entry shown"
		case f.cutOverlap > 0:
			if f.maybe {
				x.Source += "; a call whose route events.jsonl may have cut short, and which may have been sent with its method and route, may have been running at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
				x.Brief = "events.jsonl · a cut-short call may have run alongside, no proxy entry shown"
				break
			}
			x.Source += "; it ran at the same time as a call whose route events.jsonl may have cut short and which may have been sent with its method and route, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a cut-short call, no proxy entry shown"
		case f.unknownOverlap > 0:
			other := "another tool call"
			if u := f.unknownOverlap; u > 1 {
				other = strconv.Itoa(u) + " other tool calls"
			}
			ran := "ran"
			if f.maybe {
				ran = "may have been running"
			}
			x.Source += "; " + other + " that may send requests this view cannot work out (such as run_tool or xss_check) " + ran + " at the same time, so a proxy.jsonl entry cannot be told to be its own and none is shown"
			x.Brief = "events.jsonl · ran alongside a call with unknown requests, no proxy entry shown"
			if f.maybe {
				x.Brief = "events.jsonl · a call with unknown requests may have run alongside, no proxy entry shown"
			}
		case m == nil && !complete:
			// How many entries proxy.jsonl has on its route tells of
			// traffic the frame may not have reached.
			x.Source += "; no proxy.jsonl entry with its method and route was logged while it ran" + hiddenNote(k)
			x.Brief = "events.jsonl · no proxy entry logged while it ran"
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
		case again:
			held := "the events replayed so far hold"
			if complete {
				held = "events.jsonl holds"
			}
			x.Source += "; " + held + " more than one start of the attack stage, so its proxy.jsonl entries cannot be told from another stage's traffic and none is matched to it"
			x.Brief = "events.jsonl · more than one attack start, none shown"
		case !started:
			held := "the events replayed so far hold"
			if complete {
				held = "events.jsonl holds"
			}
			x.Source += "; " + held + " no start of the attack stage with a time, so the entries on its method and route cannot be told from another stage's traffic and none is shown"
			x.Brief = "events.jsonl · no attack start yet, none shown"
		case late:
			x.Source += "; it began after the attack stage ended, so its proxy.jsonl entries cannot be told from another stage's traffic and none is matched to it"
			x.Brief = "events.jsonl · began after the attack ended, none shown"
		case a.plan.early[k.key]:
			x.Source += "; a proxy.jsonl entry with its method and route is stamped before the attack began: other traffic, or the proxy's clock is behind the events', so the entries on it cannot be counted and none is shown"
			x.Brief = "events.jsonl · a same-route proxy entry predates the attack, none shown"
		case !keyClear(k, &a.plan) && !complete:
			// No count is named, and events.jsonl is not said to hold no
			// more calls: the frame has not reached them all.
			x.Source += "; proxy.jsonl has more entries with its method and route than the events replayed so far have calls that may have sent them, so the entries cannot be counted and none is shown"
			x.Brief = "events.jsonl · more proxy entries on its route than calls, none shown"
		case !keyClear(k, &a.plan):
			// With no end that has a time, every entry is counted.
			upTo := ""
			if !a.plan.to.IsZero() {
				upTo = " up to the end of the attack stage"
			}
			x.Source += "; proxy.jsonl has more entries with its method and route" + upTo + " than events.jsonl has calls that may have sent them, so other traffic used them and none is shown"
			x.Brief = "events.jsonl · more proxy entries on its route than calls, none shown"
		case m.ord == 0 && !ended:
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, is not among the entries on this method and route that this view counts, so it has no place in their order and is not shown as this call's"
			x.Brief = "events.jsonl · the proxy entry in its window is out of order, none shown"
		case m.ord == 0:
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, is stamped after the attack stage ended, so it has no place among the entries counted up to that end and is not shown as this call's"
			x.Brief = "events.jsonl · the proxy entry in its window is out of order, none shown"
		case !complete && !endSeen:
			// The entry's place is counted up to an end the frame has not
			// replayed, so it is not named.
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, is not, so far, at this call's place among the entries on this method and route that this view counts: the proxy's clock and the events' may differ, or other traffic used the route, so it is not shown as this call's"
			x.Brief = "events.jsonl · the proxy entry in its window is out of order, none shown"
		default:
			// The entries are counted up to the end of the attack stage,
			// or, with no end that has a time, over all of proxy.jsonl;
			// before the last event, the call's place is among the calls
			// so far.
			scope, so := " up to the end of the attack stage", ""
			if a.plan.to.IsZero() {
				scope = ""
			}
			if !complete {
				so = " so far"
			}
			x.Source += "; proxy.jsonl entry " + idText(m.ids[0]) + ", logged while it ran, is the " + ordinal(m.ord) + " on this method and route in proxy.jsonl" + scope + ", and this is the " +
				ordinal(f.ord) + " call on it" + so + ": the proxy's clock and the events' may differ, or other traffic used the route, so it is not shown as this call's"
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
