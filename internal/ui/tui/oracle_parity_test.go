package tui

import (
	"bytes"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	plainui "github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

var (
	pageOracleRe  = regexp.MustCompile(`<span class="c-o( empty)?"><span class="vh">Proven by: </span>([^<]*)</span>`)
	plainOracleRe = regexp.MustCompile(`(?m)\bCONFIRMED +ssrf +(\S+) `)
)

// TestConfirmingOracleParity: the three views name the same confirming
// oracle by the one shared rule (runfs.ConfirmingOracle), for an ID
// run.json confirms: the kind its pocs file names, else the oracle of its
// verdict event when that event is itself confirmed, else none, and the
// TUI's field says which case left it empty.
func TestConfirmingOracleParity(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	for _, tc := range []struct {
		name    string
		verdict string // the verdict event's, "" for none
		oracle  string // the verdict event's
		then    string // the verdict of a second verdict event, "" for none; it names thenOr
		thenOr  string
		pocs    []core.Evidence
		want    string // "" for none
		why     string // the TUI field's words, when want is ""
	}{
		// (a) run.json confirms; the event says unconfirmed and names
		// canary: canary is not paired with run.json's verdict.
		{"event unconfirmed names canary", "unconfirmed", "canary", "", "", nil, "", "— its verdict event named no oracle, nor did pocs/"},
		// (b) confirmed; the event names no oracle but the pocs file does.
		{"pocs name it", "confirmed", "", "", "", []core.Evidence{{Kind: core.OracleReplay}, {Kind: core.OracleOOB, Description: "token seen"}}, "oob", ""},
		// (c) confirmed with no verdict event at all.
		{"no verdict event", "", "", "", "", nil, "", "— no verdict event or pocs file names the oracle"},
		{"no verdict event, pocs name it", "", "", "", "", []core.Evidence{{Kind: core.OracleBrowser}}, "browser", ""},
		// The pocs file's kind before the event's.
		{"pocs before the event", "confirmed", "canary", "", "", []core.Evidence{{Kind: core.OracleOOB}}, "oob", ""},
		{"event names it", "confirmed", "canary", "", "", nil, "canary", ""},
		{"only replay evidence", "confirmed", "canary", "", "", []core.Evidence{{Kind: core.OracleReplay}}, "canary", ""},
		// The last verdict event decides, as report.html reads it.
		{"a later event names none", "confirmed", "canary", "unconfirmed", "", nil, "", "— its verdict event named no oracle, nor did pocs/"},
		{"a later event names it", "unconfirmed", "", "confirmed", "browser", nil, "browser", ""},
		{"a later unconfirmed event names one", "confirmed", "", "unconfirmed", "canary", nil, "", "— its verdict event named no oracle, nor did pocs/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
				"confirmed": []map[string]any{{"id": id, "class": "ssrf", "route": "GET /fetch"}}})
			if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.pocs != nil {
				writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/fetch", tc.pocs...))
			}
			evs := []events.Event{{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Method: "GET", Route: "/fetch"}}
			if tc.verdict != "" {
				evs = append(evs, events.Event{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Oracle: tc.oracle, Verdict: tc.verdict})
			}
			if tc.then != "" {
				evs = append(evs, events.Event{Seq: 3, Kind: events.EventOracleVerdict, Time: t0.Add(2 * time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Verdict: tc.then, Oracle: tc.thenOr})
			}
			v := replayAll(t, dir, evs, nil)

			c := v.m.st.candByID[id]
			if c == nil || c.verdictOf() != verdictConfirmed {
				t.Fatalf("TUI does not show %s as confirmed", id)
			}
			if got := c.oracleName(&v.m.arts); got != tc.want {
				t.Errorf("TUI: proven by %q, want %q", got, tc.want)
			}
			v.m.w, v.m.h, v.m.candSel = 120, 44, id
			frame := plain(v.m.render())
			field := "PROVEN BY  " + tc.want
			if tc.want == "" {
				field = "PROVEN BY  " + tc.why
			}
			if !strings.Contains(frame, field) {
				t.Errorf("TUI frame lacks %q:\n%s", field, frame)
			}

			pm := pageOracleRe.FindAllStringSubmatch(v.page, -1)
			if len(pm) != 1 {
				t.Fatalf("report.html: %d proven-by cells, want 1", len(pm))
			}
			if got := pm[0][2]; (tc.want == "" && (pm[0][1] == "" || got != "—")) || (tc.want != "" && got != tc.want) {
				t.Errorf("report.html: proven by %q, want %q", got, tc.want)
			}

			// plain prints a line per verdict event, each by its own
			// event; the last is the one the others show.
			lm := plainOracleRe.FindAllStringSubmatch(v.plain, -1)
			if n := max(1, len(evs)-1); len(lm) != n {
				t.Fatalf("plain: %d CONFIRMED lines, want %d:\n%s", len(lm), n, v.plain)
			}
			want := tc.want
			if want == "" {
				want = "-"
			}
			if got := lm[len(lm)-1][1]; got != want {
				t.Errorf("plain: proven by %q, want %q:\n%s", got, want, v.plain)
			}
		})
	}
}

// TestConfirmingOracleWithoutRunJSON: with no run.json, the TUI and a plain
// replay show the events' verdicts, and both still prefer the oracle the
// pocs file names to the verdict event's (plain reads pocs/ whatever
// run.json is).
func TestConfirmingOracleWithoutRunJSON(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/fetch", core.Evidence{Kind: core.OracleOOB}))
	evs := []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Method: "GET", Route: "/fetch"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Oracle: "canary", Verdict: "confirmed"},
	}
	writeEvents(t, dir, evs)

	m := replayModel(t, nil, 100, 34, modeNone, false)
	m.setArts(loadArtifacts(dir, evs))
	for _, e := range evs {
		m.st.apply(e)
	}
	m.done = true
	m.st.merge(&m.arts)
	if c := m.st.candByID[id]; c == nil || c.oracleName(&m.arts) != "oob" {
		t.Errorf("TUI without run.json does not name the pocs oracle")
	}

	var buf bytes.Buffer
	r := plainui.New(&buf, false)
	r.UsePoCKinds(plainui.LoadPoCKinds(dir))
	for _, e := range evs {
		r.Handle(e)
	}
	r.Close()
	if lm := plainOracleRe.FindAllStringSubmatch(buf.String(), -1); len(lm) != 1 || lm[0][1] != "oob" {
		t.Errorf("plain without run.json: proven by %v, want oob:\n%s", lm, buf.String())
	}
}

// TestStrayPoCNamesNoOracle: a pocs file for a candidate run.json lists as
// unconfirmed (and whose verdict event says so) names no oracle in any
// view, and its description is no view's detail: the pocs file speaks only
// for a confirmed verdict.
func TestStrayPoCNamesNoOracle(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"unconfirmed_candidates": []map[string]any{{"id": id, "class": "ssrf", "verdict": "unconfirmed"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/fetch", core.Evidence{Kind: core.OracleOOB, Description: "stray sink record"}))
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Method: "GET", Route: "/fetch"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Verdict: "unconfirmed", Detail: "no callback"},
	}, nil)
	c := v.m.st.candByID[id]
	if c == nil {
		t.Fatal("no candidate")
	}
	if o, why := c.oracleOf(&v.m.arts); o != "" || why != runfs.NotConfirmed {
		t.Errorf("TUI: proven by %q (%d), want none", o, why)
	}
	if pm := pageOracleRe.FindAllStringSubmatch(v.page, -1); len(pm) != 1 || pm[0][2] != "—" {
		t.Errorf("report.html: %v", pm)
	}
	// Nor its description: DETAIL is the verdict event's.
	if got := c.detailOf(&v.m.arts); got != "no callback" {
		t.Errorf("TUI: DETAIL %q, want the verdict event's", got)
	}
	if strings.Contains(v.page, "stray sink record") {
		t.Error("report.html shows the stray pocs description")
	}
	if strings.Contains(v.plain, "oob") || !regexp.MustCompile(`UNCONFIRMED +ssrf +- `).MatchString(v.plain) {
		t.Errorf("plain names the stray pocs oracle:\n%s", v.plain)
	}
}

// TestConfirmingDetailParity: the TUI's DETAIL and report.html's "Why"
// for a confirmed finding are the description of the evidence item its
// PROVEN BY names (runfs.ConfirmingDetail), sanitised: not a replay's, and
// not the verdict event's detail, which they show only without one. A
// colour code is dropped and a bidi control named, in both.
func TestConfirmingDetailParity(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	pageWhyRe := regexp.MustCompile(`<span class="c-why( empty)?"><span class="vh">Why: </span>([^<]*)</span>`)
	for _, tc := range []struct {
		name string
		pocs []core.Evidence
		want string
	}{
		{"the oracle's item", []core.Evidence{
			{Kind: core.OracleReplay, Description: "replayed twice"},
			{Kind: core.OracleOOB, Description: "sink record 3: GET \"/TOKEN\"\x1b[31m from\u202e 172.24.0.3"},
		}, `sink record 3: GET "/TOKEN" from⟦U+202E⟧ 172.24.0.3`},
		{"a line break", []core.Evidence{{Kind: core.OracleOOB, Description: "sink record 3\r\nfrom 172.24.0.3\nend"}}, "sink record 3␤from 172.24.0.3␤end"},
		{"no description", []core.Evidence{{Kind: core.OracleOOB}}, "event detail"},
		{"no pocs file", nil, "event detail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
				"confirmed": []map[string]any{{"id": id, "class": "ssrf", "route": "GET /fetch"}}})
			if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.pocs != nil {
				writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/fetch", tc.pocs...))
			}
			v := replayAll(t, dir, []events.Event{
				{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Method: "GET", Route: "/fetch"},
				{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Oracle: "oob", Verdict: "confirmed", Detail: "event detail"},
			}, nil)
			c := v.m.st.candByID[id]
			if c == nil {
				t.Fatal("no candidate")
			}
			if got := c.detailOf(&v.m.arts); got != tc.want {
				t.Errorf("TUI: DETAIL %q, want %q", got, tc.want)
			}
			v.m.w, v.m.h, v.m.candSel = 120, 44, id
			if frame := plain(v.m.render()); !strings.Contains(frame, "DETAIL     "+tc.want) {
				t.Errorf("TUI frame lacks DETAIL %q:\n%s", tc.want, frame)
			}
			pm := pageWhyRe.FindAllStringSubmatch(v.page, -1)
			if len(pm) != 1 || html.UnescapeString(pm[0][2]) != tc.want {
				t.Errorf("report.html: why %q, want %q", pm, tc.want)
			}
		})
	}
}

// TestEvidenceWithoutResponse: for an oob or browser evidence item with a
// request and no response, the TUI's RESPONSE side and report.html's
// response pane say in the same fixed words what the evidence is
// (runfs.NoResponseText), and the TUI shows the oracle's description,
// sanitised, under them; a canary item with no response says none is
// recorded.
func TestEvidenceWithoutResponse(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	pageRespRe := regexp.MustCompile(`<span class="lab">Response</span>.*?<p class="none">([^<]*)</p>`)
	req := &core.HTTPRequest{Method: "GET", URL: "http://zt-target:8080/fetch?url=http://zt-oob:8081/TOKEN"}
	for _, tc := range []struct {
		kind  core.OracleKind
		want  string // the words, "" for none
		label string // over the record: what it is a record of
	}{
		{core.OracleOOB, "Not a response: after this request the target called the out-of-band sink", "the oracle's record of the callback that followed the request at left:"},
		{core.OracleBrowser, "Not a response: the victim browser sent this request and ran the payload", "the oracle's record of the visit (its request is the one at left):"},
		{core.OracleCanary, "", ""},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
				"confirmed": []map[string]any{{"id": id, "class": "ssrf", "route": "GET /fetch"}}})
			if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/fetch",
				core.Evidence{Kind: tc.kind, Request: req, Description: "sink record 3: GET \"/TOKEN\"\x1b[2J"}))
			v := replayAll(t, dir, []events.Event{
				{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Method: "GET", Route: "/fetch"},
				{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Verdict: "confirmed"},
			}, nil)
			x := v.m.arts.evidence[id]
			if x == nil {
				t.Fatal("no exchange")
			}
			if got := runfs.NoResponseText(tc.kind); !strings.HasPrefix(got, tc.want) || (tc.want == "") != (got == "") {
				t.Fatalf("NoResponseText(%s) = %q", tc.kind, got)
			}
			pm := pageRespRe.FindStringSubmatch(v.page)
			if pm == nil {
				t.Fatal("report.html has no empty response pane")
			}
			if tc.want == "" {
				if x.RespNote != "" || x.RespBody != "" || pm[1] != "no response recorded" {
					t.Errorf("canary: TUI %q/%q, report.html %q", x.RespNote, x.RespBody, pm[1])
				}
				return
			}
			if x.RecordLabel != tc.label {
				t.Errorf("TUI record label %q, want %q", x.RecordLabel, tc.label)
			}
			if x.RespNote != runfs.NoResponseText(tc.kind) || x.RespBody != `sink record 3: GET "/TOKEN"` {
				t.Errorf("TUI: note %q, body %q", x.RespNote, x.RespBody)
			}
			if html.UnescapeString(pm[1]) != x.RespNote {
				t.Errorf("report.html: response %q, want %q", pm[1], x.RespNote)
			}
			v.m.w, v.m.h, v.m.candSel = 120, 44, id
			frame := plain(v.m.render())
			if !strings.Contains(frame, "Not a response:") || strings.Count(frame, `sink record 3: GET "/TOKEN"`) != 1 {
				t.Errorf("TUI frame lacks the words, or does not show the record once:\n%s", frame)
			}
			// DETAIL points at the well, where the record already is.
			if !strings.Contains(frame, "DETAIL     "+recordShown) {
				t.Errorf("TUI DETAIL does not point at the well:\n%s", frame)
			}
		})
	}
}

// TestEventDetailLineBreakParity: an unconfirmed candidate's DETAIL, its
// verdict event's detail, shows a line break as ␤, as report.html's "Why"
// does.
func TestEventDetailLineBreakParity(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"unconfirmed_candidates": []map[string]any{{"id": id, "class": "ssrf", "verdict": "unconfirmed"}}})
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Method: "GET", Route: "/fetch"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Verdict: "unconfirmed", Detail: "no callback\nwithin 10s"},
	}, nil)
	const want = "no callback␤within 10s"
	if got := v.m.st.candByID[id].detailOf(&v.m.arts); got != want {
		t.Errorf("TUI: DETAIL %q, want %q", got, want)
	}
	if !strings.Contains(v.page, `<span class="vh">Why: </span>`+want+`</span>`) {
		t.Error("report.html's Why differs")
	}
}

// TestPoCRouteParity: a confirmed finding no source names a route for
// shows its PoC request's path in the table (runfs.PoCRoute), the
// column's shape for every row, marked as taken from the PoC: faint in
// the TUI's table, with a ROUTE row giving the method and saying where it
// came from, and in report.html's table with its own class, with a Route
// row that gives the method. A
// confirmed finding with a route keeps it; an unconfirmed one keeps "—",
// even with a stray pocs file.
func TestPoCRouteParity(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	pageRouteRe := regexp.MustCompile(`<span class="c-route( poc| empty)?"><span class="vh">(Route[^<]*)</span>([^<]*)</span>`)
	for _, tc := range []struct {
		name      string
		confirmed bool
		route     string // the candidate_submitted event's
		want      string // the table's route
		poc       bool
	}{
		{"confirmed, no route", true, "", "/reflect", true},
		{"confirmed, a route", true, "/search", "/search", false},
		{"unconfirmed, no route", false, "", "—", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			verdict := "unconfirmed"
			if tc.confirmed {
				verdict = "confirmed"
				writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
					"confirmed": []map[string]any{{"id": id, "class": "xss"}}})
			} else {
				writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
					"unconfirmed_candidates": []map[string]any{{"id": id, "class": "xss", "verdict": "unconfirmed"}}})
			}
			if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			f := pocFinding(id, "/reflect?q=%3Cscript%3E", core.Evidence{Kind: core.OracleBrowser})
			f.PoC.Requests[0].URL = "http://zt-target:8080/reflect?q=%3Cscript%3E"
			writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
			v := replayAll(t, dir, []events.Event{
				{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "xss", Route: tc.route},
				{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "xss", Verdict: verdict},
			}, nil)
			c := v.m.st.candByID[id]
			row := v.m.candRow(c, candColumns(116, 1), 116, false)
			var cell seg
			for _, s := range row {
				if strings.TrimSpace(s.text) == tc.want {
					cell = s
				}
			}
			if cell.text == "" {
				t.Fatalf("TUI row lacks %q: %q", tc.want, lineText(row))
			}
			if faint := cell.role == rFaint; faint != (tc.poc || tc.want == "—") {
				t.Errorf("TUI route %q is role %v", tc.want, cell.role)
			}
			// The filter matches the route taken from the PoC, method too.
			v.m.filter = "get /reflect"
			if got := len(v.m.visibleCands()) == 1; got != tc.poc {
				t.Errorf("filter on the PoC route matched: %v, want %v", got, tc.poc)
			}
			v.m.filter = ""
			v.m.w, v.m.h, v.m.candSel = 120, 44, id
			frame := plain(v.m.render())
			if got := strings.Contains(frame, "ROUTE      GET /reflect · taken from the PoC request"); got != tc.poc {
				t.Errorf("TUI ROUTE row shown: %v, want %v", got, tc.poc)
			}
			// A screen reader hears where the route came from, as the
			// faint mark shows it.
			label := "Route: "
			if tc.poc {
				label = "Route, taken from the PoC request; the candidate gave none: "
			}
			pm := pageRouteRe.FindAllStringSubmatch(v.page, -1)
			if len(pm) != 1 || pm[0][3] != tc.want || (pm[0][1] == " poc") != tc.poc || pm[0][2] != label {
				t.Errorf("report.html route cell %q, want %q labelled %q (from the PoC: %v)", pm, tc.want, label, tc.poc)
			}
			if got := strings.Contains(v.page, "GET /reflect · taken from the PoC request"); got != tc.poc {
				t.Errorf("report.html Route row shown: %v, want %v", got, tc.poc)
			}
		})
	}
}

// TestCandidateRouteParity: both views take a candidate's route by the
// one order (runfs.CandidateRoute): the event's route, else run.json's,
// else, confirmed only, the PoC request's. A method alone, or a route of
// spaces, is no route. Each case checks the table's route, whether it is
// marked as the PoC's, and the detail rows that name its source.
func TestCandidateRouteParity(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	pageRouteRe := regexp.MustCompile(`<span class="c-route( poc| empty)?"><span class="vh">(Route[^<]*)</span>([^<]*)</span>`)
	for _, tc := range []struct {
		name               string
		evMethod, evRoute  string // the candidate_submitted event's
		runRoute           string // run.json's
		tuiWant, pageWant  string // the table's route in each view
		poc                bool   // marked as the PoC's
		submitted, request bool   // report.html's Submitted route / PoC request rows
	}{
		{"no event route, run.json /fetch", "", "", "GET /fetch", "GET /fetch", "GET /fetch", false, false, true},
		{"no event route, run.json another route", "", "", "POST /api/notes/1", "POST /api/notes/1", "POST /api/notes/1", false, false, true},
		{"an event method, no route", "GET", "", "", "/reflect", "/reflect", true, false, false},
		{"an event route of spaces, run.json /fetch", "GET", "   ", "GET /fetch", "GET /fetch", "GET /fetch", false, false, true},
		{"an event route beats run.json's", "GET", " /items ", "GET /fetch", "GET /items", "GET /items", false, true, false},
		// Hostile fields: both views give runfs.CandidateRoute the raw
		// values, so a field of controls, escapes or format characters
		// alone is no route in each, and a blank method is dropped.
		{"an event route of a colour code alone", "GET", "\x1b[1m", "", "/reflect", "/reflect", true, false, false},
		{"an event route of a line break alone", "GET", "\n", "", "/reflect", "/reflect", true, false, false},
		{"an event route of CR LF and spaces, run.json /fetch", "GET", " \r\n ", "GET /fetch", "GET /fetch", "GET /fetch", false, false, true},
		{"an event route of one space", "GET", " ", "", "/reflect", "/reflect", true, false, false},
		{"an event route of a bidi override alone", "GET", "\u202e", "", "/reflect", "/reflect", true, false, false},
		{"an event method of a line break, route /x", "\n", "/x", "", "/x", "/x", false, true, false},
		{"an event route with a colour code in it", "GET", "/x\x1b[1m", "", "GET /x", "GET /x", false, true, false},
		{"run.json's route a method alone", "", "", "GET", "/reflect", "/reflect", true, false, false},
		{"run.json's route a bidi override alone", "", "", "\u202e", "/reflect", "/reflect", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			entry := map[string]any{"id": id, "class": "xss"}
			if tc.runRoute != "" {
				entry["route"] = tc.runRoute
			}
			writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "confirmed": []map[string]any{entry}})
			if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			f := pocFinding(id, "/reflect?q=1", core.Evidence{Kind: core.OracleBrowser})
			f.PoC.Requests[0].URL = "http://zt-target:8080/reflect?q=1"
			writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
			v := replayAll(t, dir, []events.Event{
				{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "xss", Method: tc.evMethod, Route: tc.evRoute},
				{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "xss", Verdict: "confirmed"},
			}, nil)
			c := v.m.st.candByID[id]
			row := v.m.candRow(c, candColumns(116, 1), 116, false)
			var cell seg
			for _, s := range row {
				if strings.TrimSpace(s.text) == tc.tuiWant {
					cell = s
				}
			}
			if cell.text == "" {
				t.Fatalf("TUI row lacks %q: %q", tc.tuiWant, lineText(row))
			}
			if faint := cell.role == rFaint; faint != tc.poc {
				t.Errorf("TUI route %q faint: %v, want %v", tc.tuiWant, faint, tc.poc)
			}
			v.m.w, v.m.h, v.m.candSel = 120, 44, id
			frame := plain(v.m.render())
			if got := strings.Contains(frame, "ROUTE      GET /reflect · taken from the PoC request"); got != tc.poc {
				t.Errorf("TUI ROUTE row shown: %v, want %v", got, tc.poc)
			}
			if got := strings.Contains(frame, "from the PoC request"); got != tc.poc {
				t.Errorf("TUI names the PoC as the route's source: %v, want %v", got, tc.poc)
			}
			label := "Route: "
			if tc.poc {
				label = "Route, taken from the PoC request; the candidate gave none: "
			}
			pm := pageRouteRe.FindAllStringSubmatch(v.page, -1)
			if len(pm) != 1 || pm[0][3] != tc.pageWant || (pm[0][1] == " poc") != tc.poc || pm[0][2] != label {
				t.Errorf("report.html route cell %q, want %q labelled %q (from the PoC: %v)", pm, tc.pageWant, label, tc.poc)
			}
			if got := strings.Contains(v.page, `<dt class="lab">Route</dt><dd>GET /reflect · taken from the PoC request</dd>`); got != tc.poc {
				t.Errorf("report.html Route row shown: %v, want %v", got, tc.poc)
			}
			if got := strings.Contains(v.page, `<dt class="lab">Submitted route</dt>`); got != tc.submitted {
				t.Errorf("report.html Submitted route row shown: %v, want %v", got, tc.submitted)
			}
			if tc.submitted && !strings.Contains(v.page, `<dt class="lab">Submitted route</dt><dd>`+tc.pageWant+`</dd>`) {
				t.Errorf("report.html Submitted route row is not %q", tc.pageWant)
			}
			// The plain replay's submitted line names the event's route by
			// the same rule, and none when the event gave none.
			var sub string
			for _, l := range strings.Split(v.plain, "\n") {
				if strings.Contains(l, "submitted") {
					sub = strings.TrimSpace(l)
				}
			}
			if want := "xss"; tc.submitted {
				if !strings.HasSuffix(sub, "  "+tc.pageWant) {
					t.Errorf("plain submitted line %q does not end with the event's route %q", sub, tc.pageWant)
				}
			} else if !strings.HasSuffix(sub, " "+want) {
				t.Errorf("plain submitted line %q names a route; the event gave none", sub)
			}
			// run.json's route is a template row only when it names one
			// the table does not show: here, under the event's route.
			wantTpl := tc.submitted && tc.runRoute != ""
			if got := strings.Contains(v.page, `<dt class="lab">Route template</dt>`); got != wantTpl {
				t.Errorf("report.html Route template row shown: %v, want %v", got, wantTpl)
			}
			if got := strings.Contains(v.page, `<dt class="lab">PoC request</dt><dd>GET http://zt-target:8080/reflect?q=1</dd>`); got != tc.request {
				t.Errorf("report.html PoC request row shown: %v, want %v", got, tc.request)
			}
		})
	}
}

// TestFirstSubmittedKept: a candidate submitted twice keeps the first
// event's class, title, method, route and agent in the TUI, as report.html
// keeps the first event; a repeat does not replace them.
func TestFirstSubmittedKept(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"unconfirmed_candidates": []map[string]any{{"id": id, "verdict": "unconfirmed"}}})
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventAgentInvoked, Time: t0, Stage: "attack", Agent: "xss"},
		{Seq: 2, Kind: events.EventCandidateSubmitted, Time: t0.Add(time.Second), Stage: "attack", Agent: "xss", CandidateID: id, Class: "xss", Title: "first title", Method: "GET", Route: "/first"},
		{Seq: 3, Kind: events.EventAgentInvoked, Time: t0.Add(2 * time.Second), Stage: "attack", Agent: "ssrf"},
		{Seq: 4, Kind: events.EventCandidateSubmitted, Time: t0.Add(3 * time.Second), Stage: "attack", Agent: "ssrf", CandidateID: id, Class: "ssrf", Title: "second title", Method: "POST", Route: "/second"},
		{Seq: 5, Kind: events.EventOracleVerdict, Time: t0.Add(4 * time.Second), Stage: "confirm", CandidateID: id, Verdict: "unconfirmed"},
	}, nil)
	c := v.m.st.candByID[id]
	if c.Class != "xss" || c.Title != "first title" || c.Agent != "xss" || !c.Submitted.Equal(t0.Add(time.Second)) {
		t.Errorf("TUI kept class %q, title %q, agent %q, time %v", c.Class, c.Title, c.Agent, c.Submitted)
	}
	if m, r, _ := c.route(&v.m.arts); m != "GET" || r != "/first" {
		t.Errorf("TUI route %q %q, want the first event's", m, r)
	}
	pm := regexp.MustCompile(`<span class="c-route"><span class="vh">Route: </span>([^<]*)</span>`).FindStringSubmatch(v.page)
	if pm == nil || pm[1] != "GET /first" {
		t.Errorf("report.html route cell %q, want the first event's", pm)
	}
}

// TestPoCRouteSanitised: the PoC request's path is agent-written, so the
// route taken from it is sanitised (by runfs.CandidateRoute, from the raw
// value the TUI keeps) before the table shows it.
func TestPoCRouteSanitised(t *testing.T) {
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed": []map[string]any{{"id": id, "class": "xss"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for method, want := range map[string]string{
		"G\x1b[1mET": "GET", // the colour code dropped
		"\u202e":     "",    // a method of a format character alone is none
	} {
		f := pocFinding(id, "/re\x1b[2Jflect\u202e")
		f.PoC.Requests[0].Method = method
		writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
		a := loadArtifacts(dir, nil)
		p := a.pocRoute[id] // raw: the shared rule sanitises it
		if m, r, from := runfs.CandidateRoute("", "", "", true, p[0], p[1]); m != want || r != "/reflect⟦U+202E⟧" || from != runfs.RouteFromPoC {
			t.Errorf("method %q: route %q %q from %v", method, m, r, from)
		}
	}
}

// TestLongPoCMethodKeepsTheSource: a PoC method is shown within
// runfs.MaxMethodBytes, so even a long one leaves the ROUTE row room to
// say the route was taken from the PoC request.
func TestLongPoCMethodKeepsTheSource(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	confirmedRun(t, dir, id)
	f := pocFinding(id, "/reflect")
	f.PoC.Requests[0].Method = strings.Repeat("M", 512)
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
	}, nil)
	v.m.w, v.m.h, v.m.candSel = 120, 44, id
	if frame := plain(v.m.render()); !strings.Contains(frame, "/reflect · taken from") || !strings.Contains(frame, "the PoC request ") {
		t.Errorf("the ROUTE row lost its source:\n%s", frame)
	}
	if !strings.Contains(v.page, "/reflect · taken from the PoC request") {
		t.Error("report.html's Route row lost its source")
	}
}

// TestLongPoCMethodInRequestRow: when run.json names the route,
// report.html shows the PoC's first request on its own "PoC request" row;
// its method is capped at runfs.MaxMethodBytes there too, so the URL
// after it stays on the row.
func TestLongPoCMethodInRequestRow(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed": []map[string]any{{"id": id, "class": "injection", "route": "GET /items"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	f := pocFinding(id, "/reflect")
	f.PoC.Requests[0].Method = strings.Repeat("M", 512)
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
	}, nil)
	i := strings.Index(v.page, ">PoC request<")
	if i < 0 {
		t.Fatal("report.html has no PoC request row")
	}
	row := v.page[i:min(len(v.page), i+400)]
	if strings.Contains(row, strings.Repeat("M", runfs.MaxMethodBytes+1)) || !strings.Contains(row, "http://zt-target/reflect") {
		t.Errorf("the PoC request row does not cap the method:\n%s", row)
	}
}

// TestRecordShownOnce: DETAIL points at the response well only when the
// well shows the oracle's record (an oob or browser item with no
// response) and it is DETAIL's own text, a line break included; never for
// an empty record, nor for a response body that reads the same.
func TestRecordShownOnce(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	req := &core.HTTPRequest{Method: "GET", URL: "http://zt-target:8080/fetch"}
	for _, tc := range []struct {
		name string
		ev   []core.Evidence
		want string // DETAIL
	}{
		{"a record with a line break", []core.Evidence{{Kind: core.OracleOOB, Request: req, Description: "sink record 3\nfrom 172.24.0.3"}}, recordShown},
		{"an empty record", []core.Evidence{{Kind: core.OracleOOB, Request: req}}, "—"},
		{"a response that reads the same", []core.Evidence{{Kind: core.OracleCanary, Request: req,
			Response: &core.HTTPResponse{Status: 200, Body: []byte("canary seen")}, Description: "canary seen"}}, "canary seen"},
		// The well shows the second item's record; DETAIL is the first's.
		{"another item's record", []core.Evidence{{Kind: core.OracleOOB, Description: "sink record 1"},
			{Kind: core.OracleBrowser, Request: req, Description: "probe fired"}}, "sink record 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
				"confirmed": []map[string]any{{"id": id, "class": "ssrf"}}})
			if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/fetch", tc.ev...))
			v := replayAll(t, dir, []events.Event{
				{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Route: "/fetch"},
				{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Verdict: "confirmed"},
			}, nil)
			v.m.w, v.m.h, v.m.candSel = 120, 44, id
			frame := plain(v.m.render())
			if !strings.Contains(frame, "DETAIL     "+tc.want) {
				t.Errorf("DETAIL is not %q:\n%s", tc.want, frame)
			}
			if tc.want == recordShown && strings.Count(frame, "sink record 3␤from") != 1 {
				t.Errorf("the record is not shown once, as one field:\n%s", frame)
			}
			// At 80x24 the pane is compact: one lead stands for the note
			// and the label, and the record's first words stay in view.
			if tc.want == recordShown {
				v.m.w, v.m.h = 80, 24
				frame = plain(v.m.render())
				for _, w := range []string{"Not a response: the", "callback that followed", "the request at left:", "sink record 3␤from"} {
					if !strings.Contains(frame, w) {
						t.Errorf("80x24 well lacks %q:\n%s", w, frame)
					}
				}
			}
		})
	}
}
