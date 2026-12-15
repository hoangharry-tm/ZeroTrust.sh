package tui

import (
	"strconv"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/theme"
)

// Candidate groups: three or more confirmed candidates that share the
// benchmark scorer's key, a normalised class and a canonical route
// (runfs.CandidateGroupID, runfs.GroupMin), fold into one row of the
// candidates table, which ⏎ or → opens to show every member under it and
// ⏎ or ← closes. It is presentation only, the rule report.html and a
// plain replay share: a member keeps its own row, verdict, oracle and
// evidence, and nothing is dropped.

// groupCut cuts a raw class or title for grouping to one byte past
// runfs.MaxGroupClassBytes or MaxGroupTitleBytes (both 512), so a longer
// value stays one that grouping refuses, while the state holds no more
// than that.
func groupCut(s string) string {
	return s[:min(len(s), max(runfs.MaxGroupClassBytes, runfs.MaxGroupTitleBytes)+1)]
}

// groupID is c's identity for grouping, from the raw values report.html
// and a plain replay give runfs.CandidateGroupID: the verdict shown, and
// the class, route and title run.json confirms c with once the pane may
// use them (pocsShown, which a replay reaches only with c's verdict
// event), else those of c's first candidate_submitted event. With
// run.json decoded, a candidate is confirmed only by run.json (useFinal),
// so the event's values group only a live run or one with no valid
// run.json. A replayed frame groups only candidates whose verdict events
// it has reached: before that none is confirmed.
func (c *candidate) groupID(a *artifacts) runfs.GroupID {
	confirmed := c.verdictOf() == verdictConfirmed
	if a.finalOK {
		if !a.pocsShown(c) {
			return runfs.GroupID{Confirmed: confirmed}
		}
		f := a.final[c.ID]
		return runfs.CandidateGroupID(confirmed, f.RawClass, f.Route, f.RawTitle, f.RawPoCRoute)
	}
	return runfs.CandidateGroupID(confirmed, c.rawClass, c.Route, c.rawTitle, "")
}

// grouping groups every candidate of the state, whatever the filter
// shows: a group is a fact of the run, not of the filter.
func (m *model) grouping() runfs.Grouping {
	ids := make([]runfs.GroupID, len(m.st.cands))
	for i, c := range m.st.cands {
		ids[i] = c.groupID(&m.arts)
	}
	return runfs.Groups(ids)
}

// candItem is one row of the candidates table: a candidate, on its own or
// as a member of an open group, or a group's own row (c nil).
type candItem struct {
	c *candidate
	// g is the index of the row's group in the grouping, -1 for a
	// candidate in none.
	g int
	// branch leads a member's row: the tree mark of an open group.
	branch string
}

// header reports whether the row is a group's own row.
func (it candItem) header() bool { return it.c == nil }

// candItems is the candidates table: the candidates the filter shows, in
// their order, with each group's row where its first shown member would
// be, and, for an open group, its shown members under it in their order.
func (m *model) candItems() ([]candItem, runfs.Grouping) {
	gr := m.grouping()
	at := make(map[*candidate]int, len(m.st.cands))
	for i, c := range m.st.cands {
		at[c] = i
	}
	vis := m.visibleCands()
	shown := make(map[*candidate]bool, len(vis))
	for _, c := range vis {
		shown[c] = true
	}
	var items []candItem
	placed := map[int]bool{}
	for _, c := range vis {
		g := gr.Of[at[c]]
		if g < 0 {
			items = append(items, candItem{c: c, g: -1})
			continue
		}
		if placed[g] {
			continue
		}
		placed[g] = true
		items = append(items, candItem{g: g})
		if !m.groupOpen[gr.Groups[g].Key] {
			continue
		}
		var ms []*candidate
		for _, i := range gr.Groups[g].Members {
			if c := m.st.cands[i]; shown[c] {
				ms = append(ms, c)
			}
		}
		for k, mc := range ms {
			b := "├ "
			if k == len(ms)-1 {
				b = "└ "
			}
			items = append(items, candItem{c: mc, g: g, branch: b})
		}
	}
	return items, gr
}

// itemIndex is the selected row: the group row named by candGroup, else
// the candidate named by candSel, or, when that candidate is in a closed
// group, its group's row; else the first row.
func (m *model) itemIndex(items []candItem, gr runfs.Grouping) int {
	for i, it := range items {
		if it.header() {
			if m.candGroup != "" && gr.Groups[it.g].Key == m.candGroup {
				return i
			}
			continue
		}
		if m.candGroup == "" && it.c.ID == m.candSel {
			return i
		}
	}
	if m.candGroup == "" {
		if c := m.st.candByID[m.candSel]; c != nil {
			for i, it := range items {
				if it.header() && containsCand(m.st.cands, gr.Groups[it.g].Members, c) {
					return i
				}
			}
		}
	}
	return 0
}

func containsCand(cs []*candidate, members []int, c *candidate) bool {
	for _, i := range members {
		if cs[i] == c {
			return true
		}
	}
	return false
}

// selectItem makes it the selection.
func (m *model) selectItem(it candItem, gr runfs.Grouping) {
	if it.header() {
		m.candGroup = gr.Groups[it.g].Key
		return
	}
	m.candGroup, m.candSel = "", it.c.ID
}

// selectedItem is the selected row of the candidates table, ok false
// when the table is empty.
func (m *model) selectedItem() (candItem, runfs.Grouping, bool) {
	items, gr := m.candItems()
	if len(items) == 0 {
		return candItem{}, gr, false
	}
	return items[m.itemIndex(items, gr)], gr, true
}

// openGroup opens (open) or closes the group of the selected row. Closing
// from a member selects its group's row, which stays where the member's
// group was. It reports whether the selection is in a group.
func (m *model) openGroup(open bool) bool {
	it, gr, ok := m.selectedItem()
	if !ok || it.g < 0 {
		return false
	}
	k := gr.Groups[it.g].Key
	if m.groupOpen == nil {
		m.groupOpen = map[string]bool{}
	}
	if open {
		m.groupOpen[k] = true
	} else {
		delete(m.groupOpen, k)
		m.candGroup = k
	}
	return true
}

// groupIDsText is a group row's member count and IDs, within w columns:
// "52 candidates · 001, 002, 003 +49 more", as many IDs as fit, in order,
// then how many more there are; the count alone when none fits. ids are
// already sanitised.
func groupIDsText(ids []string, w int) string {
	head := runfs.GroupCountText(len(ids))
	best, cw := head, width(head+" · ")
	var b strings.Builder
	b.WriteString(head + " · ")
	for n, id := range ids {
		if n > 0 {
			b.WriteString(", ")
			cw += 2
		}
		b.WriteString(id)
		cw += width(id)
		rest := ""
		if n+1 < len(ids) {
			rest = " +" + strconv.Itoa(len(ids)-n-1) + " more"
		}
		if cw+width(rest) > w {
			break
		}
		best = b.String() + rest
	}
	return best
}

// groupRow is a group's own row: the rule and verdict its members share,
// "+" for a closed group or "−" for an open one in the # column, its
// normalised class and canonical route (runfs.Group.ClassText,
// RouteText), then the member count and as many member IDs as fit, then
// how many more there are. The evidence pane lists every member.
func (m *model) groupRow(g runfs.Group, cols candCols, iw int, selected bool) line {
	glyph := "+"
	if m.groupOpen[g.Key] {
		glyph = "−"
	}
	marker := seg{text: " "}
	if selected {
		marker = seg{text: theme.SelectionMarker, role: rAccent}
	}
	word, wr := verdictCell(verdictConfirmed)
	cells := line{{text: " "}, {text: fitRight(glyph, cols.numW), role: rEmph}, {text: " "},
		{text: fit(word, theme.VerdictWidth), role: wr}, {text: "  "},
		{text: fit(cell(g.ClassText()), 9), role: rBody}, {text: strings.Repeat(" ", cols.clsGap)}}
	rest := iw - 3 - cells.width()
	ids := m.memberIDs(g, true)
	route := cell(g.RouteText())
	// The route keeps its column's start; it gives up room, down to
	// eight columns, so the member count is never cut.
	routeW := max(1, min(width(route), max(8, rest-2-width(runfs.GroupCountText(len(ids))))))
	cells = append(cells, seg{text: fit(route, routeW), role: rBody}, seg{text: "  "},
		seg{text: groupIDsText(ids, max(0, rest-routeW-2)), role: rMuted})
	cells = fitLine(cells, iw-3)
	if selected {
		for i := range cells {
			cells[i].sel = true
		}
	}
	return append(line{{text: "▌", role: rAlarm}, marker}, append(cells, seg{text: " "})...)
}

// memberIDs is every member's ID, in order, as shown: without the run ID
// prefix when short (runfs.ShortID), else whole; sanitised, and quoted
// with its escapes visible when sanitising changed it (word).
func (m *model) memberIDs(g runfs.Group, short bool) []string {
	run := m.runID()
	out := make([]string, 0, len(g.Members))
	for _, i := range g.Members {
		id := m.st.cands[i].ID
		if short {
			id = runfs.ShortID(run, id)
		}
		out = append(out, word(id))
	}
	return out
}

// groupDetail is the evidence pane for a group's own row: the key its
// members share, how that key is normalised, the gloss that grouping
// hides nothing, and every member's full ID with the class and route it
// recorded. Each member's own evidence is on its row.
func (m *model) groupDetail(g runfs.Group, iw int) detailView {
	word, wr := verdictCell(verdictConfirmed)
	vw := iw - 1 - labelW - 1
	ids := m.memberIDs(g, false)
	members := make([]string, len(g.Members))
	for k, i := range g.Members {
		cls, route := runfs.MemberText(m.st.cands[i].groupID(&m.arts))
		members[k] = ids[k] + " · " + cell(cls) + " · " + cell(route)
	}
	var main []line
	main = append(main, labelRows(iw, "VERDICT", word+" · each by its own oracle", wr, 1)...)
	main = append(main, labelRows(iw, "CLASS", cell(g.ClassText()), rBody, 0)...)
	main = append(main, labelRows(iw, "ROUTE", cell(g.RouteText()), rBody, 0)...)
	main = append(main, labelRows(iw, "KEY", wordWrap(runfs.GroupKeyNote, vw), rMuted, 0)...)
	main = append(main, labelRows(iw, "NOTE", wordWrap(runfs.GroupNote, vw), rMuted, 0)...)
	main = append(main, labelRows(iw, "MEMBERS", strings.Join(members, "\n"), rBody, 0)...)
	hint := "⏎ → shows its members"
	if m.groupOpen[g.Key] {
		hint = "⏎ ← hides its members"
	}
	return detailView{title: "GROUP  " + runfs.GroupCountText(len(g.Members)), main: main,
		foot: []line{nil, {{text: " "}, {text: hint, role: rFaint}}}}
}
