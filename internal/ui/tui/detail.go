package tui

import (
	"strconv"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// detailView is the right pane's content: an optional pinned caption row, a
// scrollable main part, a filler row for empty space, and a pinned foot.
type detailView struct {
	title string
	// titleFaint follows title in the faint role: a placeholder such as
	// the "—" of an unnamed stage, so it never reads as a name.
	titleFaint string
	head       line
	main       []line
	fill       line
	foot       []line
}

const labelW = 11 // "VERDICT    "

func (m *model) detailPane(lay layout) []line {
	w, h := lay.RightW, lay.TopH
	iw, ih := w-2, h-2
	focused := m.focus == paneDetail && !m.help
	dv := m.detail(iw, ih, lay.Compact)
	avail := ih - len(dv.foot)
	if dv.head != nil {
		avail--
	}
	maxOff := max(0, len(dv.main)-avail)
	m.detailOff = clampInt(m.detailOff, 0, maxOff)
	var inner []line
	if dv.head != nil {
		inner = append(inner, dv.head)
	}
	end := min(len(dv.main), m.detailOff+avail)
	shown := append([]line(nil), dv.main[m.detailOff:end]...)
	// Rows past the pane are not cut silently: as the left pane does,
	// the last row shown counts the rows below and, in a pane of three
	// rows or more, the first counts those above; ↑↓ scroll them in.
	// Either way every row can be reached: a two-row pane shows its
	// content row above the count, and a one-row pane has no room for
	// both.
	if end < len(dv.main) && avail >= 2 {
		shown[len(shown)-1] = moreLine("↓", len(dv.main)-end+1)
	}
	if m.detailOff > 0 && avail >= 3 {
		shown[0] = moreLine("↑", m.detailOff+1)
	}
	inner = append(inner, shown...)
	for len(inner) < ih-len(dv.foot) {
		inner = append(inner, dv.fill)
	}
	inner = append(inner, dv.foot...)
	return boxFaint(w, h, dv.title, dv.titleFaint, focused, inner)
}

func (m *model) detail(iw, ih int, compact bool) detailView {
	if m.detailSrc == paneLeft && m.leftActive {
		rows := m.leftRows()
		if i := m.leftIndex(rows); i >= 0 {
			r := rows[i]
			switch r.kind {
			case lkStage:
				return m.stageDetail(r.stage, iw)
			case lkNotes:
				return m.notesDetail(iw)
			case lkAgent:
				return m.agentDetail(r.agent, iw)
			case lkCall:
				return m.callDetail(r.call, iw, ih, compact)
			}
		}
	}
	if it, gr, ok := m.selectedItem(); ok {
		if it.header() {
			return m.groupDetail(gr.Groups[it.g], iw)
		}
		return m.candDetail(it.c, iw, ih, compact)
	}
	if st := m.st.running(); st != nil {
		return m.stageDetail(st, iw)
	}
	msg := "waiting for the first event"
	if m.done || !m.st.first.IsZero() {
		msg = "no candidate selected"
	}
	return detailView{title: "EVIDENCE", main: []line{{{text: " "}, {text: msg, role: rFaint}}}}
}

// labelRows renders " LABEL      value" rows, wrapping the value.
func labelRows(iw int, label string, value string, vr role, maxLines int) []line {
	vw := iw - 1 - labelW - 1
	parts := wrap(value, vw)
	if len(parts) == 0 {
		parts = []string{""}
	}
	if maxLines > 0 && len(parts) > maxLines {
		parts = parts[:maxLines]
		parts[maxLines-1] = truncate(parts[maxLines-1]+"…", vw)
		if width(parts[maxLines-1]) < vw && !strings.HasSuffix(parts[maxLines-1], "…") {
			parts[maxLines-1] += "…"
		}
	}
	var out []line
	for i, p := range parts {
		l := line{{text: " "}}
		if i == 0 {
			l = append(l, seg{text: fit(label, labelW), role: rLabel})
		} else {
			l = append(l, seg{text: strings.Repeat(" ", labelW)})
		}
		out = append(out, append(l, seg{text: p, role: vr}))
	}
	return out
}

// wordWrap breaks one line of sanitised text at spaces, and only there,
// to w cells per line, for labelRows to lay out: a word, such as a file
// name, stays whole on its line, and labelRows cuts only one longer than w.
func wordWrap(s string, w int) string {
	var out []string
	cur := ""
	for _, word := range strings.Fields(s) {
		switch {
		case cur == "":
			cur = word
		case width(cur)+1+width(word) <= w:
			cur += " " + word
		default:
			out = append(out, cur)
			cur = word
		}
	}
	return strings.Join(append(out, cur), "\n")
}

// The labels over the oracle's description where the RESPONSE well shows
// it (exchange.RespNote), by evidence kind (recordLabelFor). The
// description is the engine's text, shown as written, and it was written
// for report.html, where the request is shown below it ("the request
// below"); here the request is at left. An oob record is of the callback
// that followed the request, not of the request; a browser record is of
// the visit, whose request is the one at left. Another kind gets the
// plain label.
const (
	recordLabelOOB     = "the oracle's record of the callback that followed the request at left:"
	recordLabelBrowser = "the oracle's record of the visit (its request is the one at left):"
	recordLabelOther   = "the oracle's record:"
)

// recordLabelFor is the label over an evidence item's description of kind.
func recordLabelFor(kind core.OracleKind) string {
	switch kind {
	case core.OracleOOB:
		return recordLabelOOB
	case core.OracleBrowser:
		return recordLabelBrowser
	}
	return recordLabelOther
}

// recordShown is the evidence pane's DETAIL when the RESPONSE well already
// shows the same description, so the text is not shown twice.
const recordShown = "see the oracle's record in the response well above"

// recordLead is what replaces the RespNote and the label in a compact
// pane, so the well, a few rows tall there, still shows that it holds no
// response, what it holds instead and the record's first words. The foot
// names the oracle.
func recordLead(label string) string { return "Not a response: " + label }

// noResponse fills the RESPONSE well when there is no exchange at all.
const noResponse = "none recorded"

// exchangeRows lays out REQUEST beside the RESPONSE well. The well is the
// one boxed element: surface-2 in truecolor, captioned UNTRUSTED in every
// mode, so the response is visibly data, never instructions. compact is
// the pane's short form (a foot instead of label rows), where the well has
// room for a few rows only.
func exchangeRows(x *exchange, iw int, compact bool) (head line, rows []line, fill line) {
	wellW := iw / 2
	leftW := iw - wellW
	rw, ww := leftW-2, wellW-2
	head = line{{text: " "}, {text: fit("REQUEST", rw+1), role: rLabel}, {text: " ", well: true}}
	// RESPONSE, cut to fit, then at least one blank before UNTRUSTED, so a
	// narrow well never runs the two words together.
	capW := ww - len("UNTRUSTED")
	label := strings.Repeat(" ", max(0, capW))
	if capW-1 >= width("RESP…") {
		label = fit("RESPONSE", capW-1) + " "
	}
	head = append(head, seg{text: label, role: rLabel, well: true},
		seg{text: "UNTRUSTED", role: rAccent, well: true}, seg{text: " ", well: true})
	var req, resp []string
	faint := map[string]bool{"—": true}
	if x != nil && x.Empty != "" {
		req = wrap(wordWrap(x.Empty, rw), rw)
		resp = []string{noResponse}
		for _, l := range req {
			faint[l] = true
		}
		faint[noResponse] = true
	} else if x != nil {
		req = wrap(x.ReqHead, rw)
		if x.ReqBody != "" {
			req = append(append(req, ""), wrap(x.ReqBody, rw)...)
		}
		switch {
		case x.RespNote != "" && x.RespBody != "" && compact:
			// One lead for the note and the label: the record's first
			// rows stay in view.
			resp = wrap(wordWrap(recordLead(x.RecordLabel), ww), ww)
			for _, l := range resp {
				faint[l] = true
			}
		case x.RespNote != "":
			resp = wrap(wordWrap(x.RespNote, ww), ww)
			for _, l := range resp {
				faint[l] = true
			}
		case x.RespHead != "":
			resp = clip(x.RespHead, ww)
		}
		if x.RespBody != "" {
			// A blank row parts a response's head from its body; the
			// label goes straight under the RespNote, all of it faint.
			if len(resp) > 0 && x.RespNote == "" {
				resp = append(resp, "")
			}
			// Under a RespNote the body is the oracle's description,
			// prose: broken between words, under a faint label that says
			// what it is and that its words about layout ("the request
			// below") are report.html's. A response body is cut at the
			// edge, byte for byte.
			b := x.RespBody
			if x.RespNote != "" && compact {
				b = wordWrap(b, ww)
			} else if x.RespNote != "" {
				label := wrap(wordWrap(x.RecordLabel, ww), ww)
				for _, l := range label {
					faint[l] = true
				}
				resp = append(resp, label...)
				b = wordWrap(b, ww)
			}
			resp = append(resp, wrap(b, ww)...)
		}
	}
	if len(req) == 0 {
		req = []string{"—"}
	}
	if len(resp) == 0 {
		resp = []string{"—"}
	}
	n := max(len(req), len(resp))
	for i := 0; i < n; i++ {
		var a, b string
		ar, br := rBody, rBody
		if i < len(req) {
			a = req[i]
			if faint[a] {
				ar = rFaint
			}
		}
		if i < len(resp) {
			b = resp[i]
			if faint[b] {
				br = rFaint
			}
		}
		rows = append(rows, line{{text: " "}, {text: fit(a, rw), role: ar}, {text: " "},
			{text: " ", well: true}, {text: fit(b, ww), role: br, well: true}, {text: " ", well: true}})
	}
	fill = line{{text: strings.Repeat(" ", leftW)}, {text: strings.Repeat(" ", wellW), well: true}}
	return head, rows, fill
}

func (m *model) candDetail(c *candidate, iw, ih int, compact bool) detailView {
	x := exchangeFor(c, m.arts)
	head, rows, fill := exchangeRows(x, iw, compact || ih < 12)
	v := c.verdictOf()
	word, wr := verdictCell(v)
	orc, why := c.oracleOf(&m.arts)
	dv := detailView{title: "EVIDENCE  #" + strconv.Itoa(c.Num), head: head, main: rows, fill: fill}
	// Past the evidence-item cap, the pane says so, as report.html does
	// inside the finding: the exchange shown is from the first items only.
	// Like the evidence, only for a confirmed candidate.
	evCap := ""
	if n := m.arts.evCount[c.ID]; n > 0 && m.arts.pocsShown(c) {
		evCap = runfs.EvidenceCapLine(n)
	}
	if compact || ih < 12 {
		o, or := dash(orc)
		dv.foot = []line{{{text: " "}, {text: o, role: or}, {text: "  "}, {text: word, role: wr}}}
		if x != nil && x.brief() != "" {
			dv.foot[0] = append(dv.foot[0], seg{text: "  "}, seg{text: x.brief(), role: rFaint})
		}
		if evCap != "" {
			dv.foot = append(dv.foot, line{{text: " "}, {text: evCap, role: rAccent}})
		}
		return dv
	}
	detail := c.detailOf(&m.arts)
	o, or := dash(orc)
	if orc == "" {
		o = "— " + notProven(v, why)
	}
	dt, dr := dash(detail)
	// The well already shows this text (exchangeFor never returns nil).
	if x.RespNote != "" && x.RespBody != "" && x.RespBody == detail {
		dt, dr = recordShown, rFaint
	}
	var labels []line
	labels = append(labels, labelRows(iw, provenLabel, o, or, 1)...)
	detailLines := 1
	if ih >= 20 {
		detailLines = 2
	}
	// DETAIL and CLAIM are broken between words, as SOURCE is: a word cut
	// across two rows reads as two words.
	vw := iw - 1 - labelW - 1
	labels = append(labels, labelRows(iw, "DETAIL", wordWrap(dt, vw), dr, detailLines)...)
	if raw := c.rawOf(); raw != "" {
		word += "  verdict=" + raw
	}
	labels = append(labels, labelRows(iw, "VERDICT", word, wr, 1)...)
	if x != nil && x.Source != "" {
		// Two lines, broken between words, so a narrow pane still names
		// the pocs file that ends the source.
		labels = append(labels, labelRows(iw, "SOURCE", wordWrap(x.Source, vw), rMuted, 2)...)
	}
	if evCap != "" {
		labels = append(labels, labelRows(iw, "EVIDENCE", evCap, rAccent, 1)...)
	}
	if ih >= 22 {
		if meth, p, from := c.route(&m.arts); from == runfs.RouteFromPoC {
			labels = append(labels, labelRows(iw, "ROUTE", wordWrap(runfs.PoCRouteText(meth, p), vw), rMuted, 2)...)
		}
		t, tr := dash(c.Title)
		labels = append(labels, labelRows(iw, "CLAIM", wordWrap(t, vw), tr, 2)...)
		for i, n := range c.Notes {
			if i >= 2 {
				break
			}
			labels = append(labels, labelRows(iw, "NOTE", n, rMuted, 1)...)
		}
	}
	src := "the response is shown as inert text, never rendered"
	dv.foot = append(append([]line{nil}, labels...), nil, line{{text: " "}, {text: src, role: rFaint}})
	return dv
}

// notProven follows the "—" of the PROVEN BY field: why no oracle is
// named, from the verdict shown and runfs.ConfirmingOracle's reason.
func notProven(v string, why runfs.NoOracle) string {
	switch {
	case v == "":
		return "no verdict yet"
	case why == runfs.NoVerdictEvent:
		return "no verdict event or pocs file names the oracle"
	case why == runfs.EventNamedNone:
		return "its verdict event named no oracle, nor did pocs/"
	}
	return "no oracle confirmed it"
}

func (m *model) callDetail(k *toolCall, iw, ih int, compact bool) detailView {
	x := callExchange(k, m.arts, m.st.n)
	head, rows, fill := exchangeRows(x, iw, compact || ih < 12)
	dv := detailView{title: "CALL  " + k.Tool, head: head, main: rows, fill: fill}
	st, sr := "—", rFaint
	switch {
	case k.Status > 0:
		st, sr = strconv.Itoa(k.Status), rBody
	case !k.Done && k.bounded:
		st = "no return event" // bounded with none (runState.bound)
	case !k.Done:
		st, sr = "running", rEmph
	}
	// The pane shows a proxy entry's response; when its status is not
	// the one the tool reported, STATUS names the source of each, so the
	// two never read as one disagreeing value. Only xss_check, which
	// reports none, is shown such an entry: an http_request's must answer
	// with the tool's status (statusAgrees). (Only a returned call is
	// matched an entry.) The compact foot has room for the entry's status
	// only, the one its pane shows.
	if x.EntryStatus > 0 && x.EntryStatus != k.Status {
		tool := "none"
		if k.Status > 0 {
			tool = strconv.Itoa(k.Status)
		}
		st, sr = tool+" from the tool · "+strconv.Itoa(x.EntryStatus)+" in the proxy entry", rBody
		if compact || ih < 12 {
			st = strconv.Itoa(x.EntryStatus) + " in proxy"
		}
	}
	ag := k.Agent
	if a := m.st.agentByName[k.Agent]; a != nil {
		ag = a.Short
	}
	if compact || ih < 12 {
		dv.foot = []line{{{text: " "}, {text: ag, role: rMuted}, {text: "  "}, {text: k.Tool}, {text: "  "}, {text: st, role: sr}}}
		if b := x.brief(); b != "" {
			dv.foot[0] = append(dv.foot[0], seg{text: "  "}, seg{text: b, role: rFaint})
		}
		return dv
	}
	// A duration only for a call whose window is whole (toolCall.mayEnd)
	// and no longer than runfs.MaxSpan: an untimed start, an untimed or
	// back-stamped end, an orphan return, or a span no run could have,
	// has none.
	dur := "—"
	if whole(k) {
		if d, ok := runfs.Span(k.Called, k.Returned); ok {
			dur = fmtCall(d)
		}
	}
	var labels []line
	labels = append(labels, labelRows(iw, "AGENT", ag, rBody, 1)...)
	labels = append(labels, labelRows(iw, "TOOL", k.Tool, rBody, 1)...)
	labels = append(labels, labelRows(iw, "STATUS", st, sr, 1)...)
	labels = append(labels, labelRows(iw, "TIME", dur, rMuted, 1)...)
	// Where the request and response came from, as the candidate pane
	// says it: the one proxy.jsonl entry logged while the call ran, or the
	// call's own events and why no entry is shown.
	labels = append(labels, labelRows(iw, "SOURCE", wordWrap(x.Source, iw-1-labelW-1), rMuted, 3)...)
	dv.foot = append(append([]line{nil}, labels...), nil,
		line{{text: " "}, {text: "tool output is shown as inert text, never rendered", role: rFaint}})
	return dv
}

// fmtCall formats a tool call's duration; calls are often under a second.
func fmtCall(d time.Duration) string {
	if d < time.Second {
		return strconv.FormatInt(d.Milliseconds(), 10) + "ms"
	}
	return fmtStage(d)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("15:04:05.000")
}

func (m *model) stageDetail(st *stage, iw int) detailView {
	word, wr := m.stageStatus(st)
	dur := "—"
	if d := m.stageDur(st); d >= 0 {
		dur = fmtStage(d)
	}
	var main []line
	main = append(main, labelRows(iw, "STATUS", word, wr, 1)...)
	main = append(main, labelRows(iw, "STARTED", fmtTime(st.Start), rMuted, 1)...)
	main = append(main, labelRows(iw, "DURATION", dur, rMuted, 1)...)
	if st.Detail != "" {
		main = append(main, labelRows(iw, "DETAIL", st.Detail, rBody, 0)...)
	}
	m.eachNote(func(n note) {
		if n.Stage == st.Name && n.Stage != "" {
			main = append(main, labelRows(iw, strings.ToUpper(n.Kind), n.Text, rBody, 0)...)
		}
	})
	if st.Name == "" {
		return detailView{title: "STAGE  ", titleFaint: stageTitle(st), main: main}
	}
	return detailView{title: "STAGE  " + st.Name, main: main}
}

func (m *model) notesDetail(iw int) detailView {
	var main []line
	ns := m.notes()
	for _, n := range ns {
		label := strings.ToUpper(n.Kind)
		text := n.Text
		if n.Stage != "" {
			text = n.Stage + ": " + text
		}
		r := rBody
		if n.Kind == "display" {
			label = "NOTE"
		}
		// Broken between words, as DETAIL is.
		main = append(main, labelRows(iw, label, wordWrap(text, iw-1-labelW-1), r, 0)...)
	}
	return detailView{title: "NOTES  " + strconv.Itoa(len(ns)), main: main}
}

// The agent detail's notes for the agent invoked last, once it has gone a
// second or more past its last event: why its time runs on.
const (
	heldEndedNote   = "This agent sent no event after LAST EVENT. The engine runs one agent at a time and sends no event when one finishes, so its time runs to the end of the attack stage."
	heldRunningNote = "This agent has sent no event since LAST EVENT. The engine runs one agent at a time and sends no event when one finishes, so its time runs on while the attack stage does."
)

func (m *model) agentDetail(a *agent, iw int) detailView {
	var main []line
	main = append(main, labelRows(iw, "AGENT", a.Name, rBody, 1)...)
	main = append(main, labelRows(iw, "TOOL CALLS", strconv.Itoa(a.callCount()), rMuted, 1)...)
	now := m.clock()
	active := "—"
	if d, ok := m.st.span(a, now); ok {
		active = fmtClock(d)
	}
	main = append(main, labelRows(iw, "ACTIVE", active, rMuted, 1)...)
	main = append(main, labelRows(iw, "FIRST", fmtTime(a.First), rMuted, 1)...)
	main = append(main, labelRows(iw, "LAST EVENT", fmtTime(a.Last), rMuted, 1)...)
	// The agent invoked last runs on past its last event (heldUntil); a
	// second or more of that is said, not left for the reader to work out
	// from FIRST, LAST EVENT and ACTIVE.
	if h := m.st.heldUntil(now); a == m.st.lastInvoked && h.Sub(a.Last) >= time.Second {
		if st := m.st.findStage("attack"); st != nil && !st.End.IsZero() {
			main = append(main, labelRows(iw, "UNTIL", fmtTime(h)+", the end of the attack stage", rMuted, 1)...)
			main = append(main, labelRows(iw, "NOTE", wordWrap(heldEndedNote, iw-1-labelW-1), rBody, 0)...)
		} else {
			main = append(main, labelRows(iw, "NOTE", wordWrap(heldRunningNote, iw-1-labelW-1), rBody, 0)...)
		}
	}
	cands := 0
	for _, c := range m.st.cands {
		if c.Agent == a.Name {
			cands++
		}
	}
	main = append(main, labelRows(iw, "SUBMITTED", plural(cands, "candidate"), rMuted, 1)...)
	hint := "⏎ shows its tool calls"
	if a.Expanded {
		hint = "⏎ hides its tool calls"
	}
	main = append(main, nil, line{{text: " "}, {text: hint, role: rFaint}})
	return detailView{title: "AGENT  " + a.Short, main: main}
}
