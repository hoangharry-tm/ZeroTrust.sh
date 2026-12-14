package tui

import (
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// hostileMethods are raw methods that the shared rule (runfs.MethodField)
// must decide alike in every view.
var hostileMethods = []struct{ name, raw string }{
	{"plain", "GET"},
	{"bidi only", "\u202e"},
	{"bidi only, long", strings.Repeat("\u202e", 7000)},
	{"ESC only, long", strings.Repeat("\x1b", 10000)},
	{pastRawCap, strings.Repeat("\x1b", 20000)},
	{"marks then text", "\u202e\x1b[1mGET"},
	{"OSC straddling the cap", strings.Repeat("M", 33) + "\x1b]8;;http://x/\x1b\\link\x1b]8;;\x1b\\"},
	{"bidi straddling the cap", strings.Repeat("M", 32) + "\u202eX"},
	{"leading newline", "\n GET"},
	{"exactly the cap", strings.Repeat("M", 40)},
	{"one past the cap", strings.Repeat("M", 41)},
}

// pastRawCap names a method too long for an events.jsonl line
// (events.MaxLineBytes, three times over as JSON escapes): only the pocs
// file carries it.
const pastRawCap = "ESC only, past the raw cap"

var (
	evCell  = regexp.MustCompile(`(?s)<td class="ev">(?:<span class="lead [^"]*">([^<]*)</span>)?(.*?)</td>`)
	preCell = regexp.MustCompile(`(?s)<pre>(.*?)</pre>`)
	metaRow = regexp.MustCompile(`(?s)<dt class="lab">PoC request</dt><dd[^>]*>(.*?)</dd>`)
)

// traceRow is the text of report.html's trace row with the given lead.
func traceRow(t *testing.T, page, lead string) string {
	t.Helper()
	for _, m := range evCell.FindAllStringSubmatch(page, -1) {
		if m[1] == lead {
			return html.UnescapeString(m[2])
		}
	}
	t.Fatalf("report.html has no %q trace row", lead)
	return ""
}

// paneHead is the first line of the report.html pane whose first line
// ends with suffix.
func paneHead(t *testing.T, page, suffix string) string {
	t.Helper()
	for _, m := range preCell.FindAllStringSubmatch(page, -1) {
		first, _, _ := strings.Cut(html.UnescapeString(m[1]), "\n")
		if strings.HasSuffix(first, suffix) {
			return first
		}
	}
	t.Fatalf("report.html has no pane on %q", suffix)
	return ""
}

// TestMethodParity: every view shows a method by runfs.MethodField on the
// raw value, whatever the method holds: report.html's trace rows (a tool
// call, a candidate), request panes and PoC request row; the TUI's call
// row, call REQUEST head, evidence REQUEST head and candidate route; and
// plain's submitted line.
func TestMethodParity(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	for _, tc := range hostileMethods {
		t.Run(tc.name, func(t *testing.T) {
			mf, evMethod := runfs.MethodField(tc.raw), tc.raw
			if tc.name == pastRawCap {
				evMethod = "GET"
			}
			with := func(route string) string { return strings.TrimSpace(mf + " " + route) }

			// The candidate names its route; the evidence and the PoC
			// carry the method too.
			dir := t.TempDir()
			confirmedRun(t, dir, id)
			f := pocFinding(id, "/poc-url", core.Evidence{Kind: core.OracleCanary,
				Request: &core.HTTPRequest{Method: tc.raw, URL: "http://zt-target/evidence-url"}})
			f.PoC.Requests[0].Method = tc.raw
			writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
			v := replayAll(t, dir, []events.Event{
				{Seq: 1, Kind: events.EventStageStarted, Time: t0, Stage: "attack"},
				{Seq: 2, Kind: events.EventToolCalled, Time: t0, Stage: "attack", Agent: "x", Tool: "http_request", Method: evMethod, Route: "/tool-route"},
				{Seq: 3, Kind: events.EventToolReturned, Time: t0.Add(time.Second), Stage: "attack", Agent: "x", Tool: "http_request", Method: evMethod, Route: "/tool-route", HTTPStatus: 200},
				{Seq: 4, Kind: events.EventCandidateSubmitted, Time: t0.Add(2 * time.Second), Stage: "attack", CandidateID: id, Class: "injection", Method: evMethod, Route: "/cand-route"},
				{Seq: 5, Kind: events.EventOracleVerdict, Time: t0.Add(3 * time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
			}, nil)

			check := func(where, got, want string) {
				t.Helper()
				if got != want {
					t.Errorf("%s = %q, want %q", where, got, want)
				}
			}
			check("report.html evidence request", paneHead(t, v.page, "/evidence-url"), mf+" http://zt-target/evidence-url")
			check("report.html PoC request", paneHead(t, v.page, "/poc-url"), mf+" http://zt-target/poc-url")
			x := v.m.arts.evidence[key(id)]
			if x == nil {
				t.Fatal("no evidence exchange")
			}
			first, _, _ := strings.Cut(x.ReqHead, "\n")
			check("TUI evidence REQUEST head", first, mf+" /evidence-url")

			// run.json names the route: report.html shows the PoC's first
			// request on its own row.
			dir2 := t.TempDir()
			writeJSON(t, filepath.Join(dir2, "run.json"), map[string]any{"run_id": "r1",
				"confirmed": []map[string]any{{"id": id, "class": "injection", "route": "GET /items"}}})
			if err := os.MkdirAll(filepath.Join(dir2, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			writeJSON(t, filepath.Join(dir2, "pocs", id+".json"), f)
			v2 := replayAll(t, dir2, []events.Event{
				{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection"},
				{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
			}, nil)
			pr := metaRow.FindStringSubmatch(v2.page)
			if pr == nil {
				t.Fatal("report.html has no PoC request row")
			}
			check("report.html PoC request row", html.UnescapeString(pr[1]), with("http://zt-target/poc-url"))
			if tc.name == pastRawCap {
				return
			}

			// The events' method.
			check("report.html tool row", traceRow(t, v.page, "tool"), "x → http_request · "+with("/tool-route"))
			check("report.html candidate row", traceRow(t, v.page, "candidate"), id+" · injection · "+with("/cand-route"))

			k := v.m.st.agents[0].Calls[0]
			row := strings.TrimSpace(lineText(v.m.callCells(leftRow{call: k}, 100)))
			check("TUI call row", strings.TrimSpace(strings.TrimSuffix(row, "200")), "├ "+with("/tool-route"))
			check("TUI call REQUEST head", callExchange(k, v.m.arts, v.m.st.n).ReqHead, with("/tool-route"))
			check("TUI candidate route", displayRoute(v.m.st.cands[0].routeShown(&v.m.arts)), with("/cand-route"))

			var sub string
			for _, l := range strings.Split(v.plain, "\n") {
				if strings.Contains(l, "/cand-route") {
					sub = l
				}
			}
			if !strings.HasSuffix(strings.TrimRight(sub, " "), " "+with("/cand-route")) {
				t.Errorf("plain submitted line %q does not end in %q", sub, with("/cand-route"))
			}
		})
	}
}

// TestCallParity: a tool call's route, and the method of a call that
// only its tool_returned event names, are shown by the shared rule on the
// raw values (runfs.RouteField, runfs.MethodField) in report.html's tool
// row and the TUI's call row and REQUEST head. A route that shows nothing
// is no route: the TUI shows the tool, report.html no route.
func TestCallParity(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	routes := []struct{ name, raw string }{
		{"plain", "/r"},
		{"bidi only", "\u202e"},
		{"leading newline", "\n /r"},
		{"marks then text", "\u202e\x1b[1m/r"},
		{"line break inside", "/a\nb"},
	}
	for _, rt := range routes {
		for _, mt := range hostileMethods {
			if mt.name == pastRawCap {
				continue
			}
			t.Run(rt.name+"/"+mt.name, func(t *testing.T) {
				mf, rf := runfs.MethodField(mt.raw), runfs.RouteField(rt.raw)
				dir := t.TempDir()
				writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
				evs := []events.Event{
					{Seq: 1, Kind: events.EventStageStarted, Time: t0, Stage: "attack"},
					{Seq: 2, Kind: events.EventToolCalled, Time: t0, Stage: "attack", Agent: "x", Tool: "http_request", Method: mt.raw, Route: rt.raw},
					{Seq: 3, Kind: events.EventToolReturned, Time: t0.Add(time.Second), Stage: "attack", Agent: "x", Tool: "http_request", Method: mt.raw, Route: rt.raw, HTTPStatus: 200},
					// A return with no call before it.
					{Seq: 4, Kind: events.EventToolReturned, Time: t0.Add(2 * time.Second), Stage: "attack", Agent: "y", Tool: "http_request", Method: mt.raw, Route: rt.raw, HTTPStatus: 200},
				}
				v := replayAll(t, dir, evs, nil)
				want, head := "x → http_request", "http_request"
				if rf != "" {
					head = strings.TrimSpace(mf + " " + rf)
					want += " · " + head
				}
				if got := traceRow(t, v.page, "tool"); got != want {
					t.Errorf("report.html tool row = %q, want %q", got, want)
				}
				for _, c := range []struct {
					k    *toolCall
					head string
				}{{v.m.st.agents[0].Calls[0], head}, {v.m.st.agents[1].Calls[0], head}} {
					if got := callExchange(c.k, v.m.arts, v.m.st.n).ReqHead; got != c.head {
						t.Errorf("TUI REQUEST head = %q, want %q", got, c.head)
					}
					row := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(lineText(v.m.callCells(leftRow{call: c.k}, 100))), "200"))
					if row != "├ "+c.head {
						t.Errorf("TUI call row = %q, want %q", row, "├ "+c.head)
					}
				}
			})
		}
	}
}
