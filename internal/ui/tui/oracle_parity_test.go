package tui

import (
	"bytes"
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
// view: the pocs kind is only ever the confirming oracle of a confirmed
// verdict.
func TestStrayPoCNamesNoOracle(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"unconfirmed_candidates": []map[string]any{{"id": id, "class": "ssrf", "verdict": "unconfirmed"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/fetch", core.Evidence{Kind: core.OracleOOB}))
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "ssrf", Method: "GET", Route: "/fetch"},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "ssrf", Verdict: "unconfirmed"},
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
	if strings.Contains(v.plain, "oob") || !regexp.MustCompile(`UNCONFIRMED +ssrf +- `).MatchString(v.plain) {
		t.Errorf("plain names the stray pocs oracle:\n%s", v.plain)
	}
}
