package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/htmlreport"
	plainui "github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// The tests here hold the rule that run.json, when it decodes, is the only
// source of a CONFIRMED verdict and of a candidate's pocs evidence, and
// that the events decide only when run.json is missing or corrupt.

// capItems is how many evidence items the pocs files below hold: past the
// cap, so a shown file brings the in-pane cap line.
const capItems = runfs.MaxEvidenceItems + 3

// capPoC writes pocs/<id>.json with capItems evidence items, the first of
// which carries the oracle's request to /evidence-<id>.
func capPoC(t *testing.T, dir, id string) {
	t.Helper()
	ev := []core.Evidence{{Kind: core.OracleCanary, Request: &core.HTTPRequest{Method: "GET", URL: "http://zt-target/evidence-" + id}}}
	for len(ev) < capItems {
		ev = append(ev, core.Evidence{Kind: core.OracleCanary})
	}
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/poc-"+id, ev...))
}

// submitted is a candidate_submitted event for id on route, then, if
// verdict is not empty, an oracle_verdict event with that raw verdict.
func submitted(id, route, verdict string) []events.Event {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	evs := []events.Event{{Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection", Method: "GET", Route: route}}
	if verdict != "" {
		evs = append(evs, events.Event{Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Oracle: "canary", Verdict: verdict})
	}
	return evs
}

// writeEvents writes evs as dir/events.jsonl, which report.html reads.
func writeEvents(t *testing.T, dir string, evs []events.Event) {
	t.Helper()
	var b strings.Builder
	for _, e := range evs {
		j, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	mustWriteFile(t, filepath.Join(dir, "events.jsonl"), b.String())
}

// frames renders the evidence pane for candidate id, wide (100x34) and
// compact (80x24). merged says whether run.json has been merged into the
// state, as at the end of a replay, or not yet, as during one.
func frames(t *testing.T, evs []events.Event, a artifacts, id string, merged bool) (wide, compact string) {
	t.Helper()
	render := func(w, h int) string {
		m := replayModel(t, evs, w, h, modeNone, false)
		m.arts = a
		if merged {
			m.done = true
			m.st.merge(&m.arts)
		}
		m.candSel = key(id)
		return plain(m.render())
	}
	return render(100, 34), render(80, 24)
}

// shownCap is the in-pane cap line's leading words for a capItems file.
var shownCap = fmt.Sprintf("%d of %d evidence items shown", runfs.MaxEvidenceItems, capItems)

// TestEventsOnlyConfirmedNeverShowsPoCs: run.json confirms "other"; the
// events alone submit and confirm "o", whose pocs file holds evidence past
// the cap. During the replay, before run.json is merged, the pane for "o"
// shows neither that evidence nor the cap line (the round-5 bug showed the
// line); the evidence-item count is not kept; and pocsShown refuses "o"
// although its events verdict is confirmed.
func TestEventsOnlyConfirmedNeverShowsPoCs(t *testing.T) {
	dir := t.TempDir()
	confirmedRun(t, dir, "other")
	capPoC(t, dir, "o")
	capPoC(t, dir, "other")
	evs := append(submitted("o", "/o", "confirmed"), submitted("other", "/other", "")...)
	a := loadArtifacts(dir, evs)

	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	c := s.candidateFor("o")
	if c.verdictOf() != verdictConfirmed || c.Final != "" {
		t.Fatalf("setup: the events should confirm o, unmerged: %q %q", c.verdictOf(), c.Final)
	}
	if a.pocsShown(c) {
		t.Error("pocsShown allows o, which run.json does not confirm")
	}
	// "other" has no verdict event: before the merge it awaits its
	// verdict, and its pocs file, written at confirm time, is not shown
	// yet; once the run is over (merge) it is.
	if a.pocsShown(s.candidateFor("other")) {
		t.Error("pocsShown allows other before its verdict event, before the merge")
	}
	if n := a.evCount["o"]; n != 0 {
		t.Errorf("the evidence-item count of o was kept: %d", n)
	}
	if x := exchangeFor(c, a); x == nil || x.ReqHead != "" || x.RespHead != "" || x.Empty != runfs.NoExchangeText {
		t.Errorf("exchangeFor gives o an exchange: %+v", x)
	}
	wide, compact := frames(t, evs, a, "o", false)
	for _, f := range []string{wide, compact} {
		if strings.Contains(f, "pocs/o.json") || strings.Contains(f, shownCap) || strings.Contains(f, "/evidence-o") {
			t.Errorf("before the merge, o shows its pocs file:\n%s", f)
		}
	}
	// Before the merge as after it, o is not confirmed: the pane says no
	// exchange is recorded for it, and matches none to it by route.
	if !strings.Contains(wide, "SOURCE     none · pocs/ is written for confirmed findings") {
		t.Errorf("o should say no exchange is recorded:\n%s", wide)
	}
	s.merge(&a)
	if !a.pocsShown(s.candidateFor("other")) {
		t.Error("pocsShown refuses other, which run.json confirms, after the merge")
	}
}

// TestEventsFallbackPoCs: with run.json missing or corrupt, the events'
// verdict decides: a candidate they confirm shows its pocs evidence and
// the cap line; one they leave unconfirmed, error, not_evaluated or an
// unknown string shows neither. report.html has no such fallback: it is
// not written without a valid run.json, so only the TUI is tested here.
func TestEventsFallbackPoCs(t *testing.T) {
	for _, runJSON := range []string{"missing", "corrupt"} {
		for _, verdict := range []string{"confirmed", "unconfirmed", "error", "not_evaluated", "Confirmed "} {
			t.Run(runJSON+"/"+verdict, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
					t.Fatal(err)
				}
				if runJSON == "corrupt" {
					mustWriteFile(t, filepath.Join(dir, "run.json"), `{"run_id":"r1","confirmed":[{"id":"o"`)
				}
				capPoC(t, dir, "o")
				evs := submitted("o", "/o", verdict)
				a := loadArtifacts(dir, evs)
				if a.finalOK {
					t.Fatal("setup: run.json decoded")
				}
				if _, err := htmlreport.Write(dir); err == nil {
					t.Error("report.html was written without a valid run.json")
				}
				want := verdict == "confirmed"
				wide, compact := frames(t, evs, a, "o", true)
				for _, c := range []struct {
					what string
					got  bool
				}{
					{"wide oracle evidence source", strings.Contains(wide, "SOURCE     oracle evidence, pocs/o.json")},
					{"wide evidence request", strings.Contains(wide, "GET /evidence-o")},
					{"wide cap row", strings.Contains(wide, "EVIDENCE   "+shownCap)},
					{"compact evidence source", strings.Contains(compact, "pocs/o.json")},
					{"compact cap line", strings.Contains(compact, " "+shownCap)},
				} {
					if c.got != want {
						t.Errorf("%s present = %v, want %v", c.what, c.got, want)
					}
				}
				if t.Failed() {
					t.Logf("wide:\n%s\ncompact:\n%s", wide, compact)
				}
			})
		}
	}
}

// findingRows counts report.html's finding rows, and those whose verdict
// is confirmed.
func findingRows(page string) (rows, confirmed int) {
	return strings.Count(page, `<summary class="row">`), strings.Count(page, `<summary class="row"><span class="c-v"><span class="vh">Verdict: </span><span class="v v-confirmed">`)
}

// TestBothListedParity: an ID run.json lists both as confirmed and as
// unconfirmed is shown once by both views, as not confirmed with the
// unconfirmed entry's verdict, without its pocs evidence or cap line and
// without a missing-evidence note, and both make the same note.
func TestBothListedParity(t *testing.T) {
	for _, withPoC := range []bool{true, false} {
		name := "pocs file"
		if !withPoC {
			name = "no pocs file"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
				"confirmed":              []map[string]any{{"id": "d", "class": "injection"}, {"id": "c", "class": "injection"}},
				"unconfirmed_candidates": []map[string]any{{"id": "d", "verdict": "error"}}})
			if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
				t.Fatal(err)
			}
			capPoC(t, dir, "c")
			if withPoC {
				capPoC(t, dir, "d")
			}
			evs := append(submitted("d", "/d", "confirmed"), submitted("c", "/c", "confirmed")...)
			writeEvents(t, dir, evs)
			a := loadArtifacts(dir, evs)
			page := reportPage(t, dir)
			bothHave(t, a, page, runfs.ContradictionNote([]string{"d"}))
			if strings.Contains(noteTexts(a), "pocs/d.json is missing") || strings.Contains(page, "pocs/d.json was not readable") {
				t.Error("a missing-evidence note was made for d, which is not confirmed")
			}
			if rows, conf := findingRows(page); rows != 2 || conf != 1 {
				t.Errorf("report.html: %d rows, %d confirmed; want 2 and 1 (c only)", rows, conf)
			}
			if !strings.Contains(page, "1 confirmed of 2 candidates") {
				t.Error("report.html counts d as confirmed or twice")
			}
			if strings.Contains(page, "/evidence-d") {
				t.Error("report.html shows d's evidence")
			}
			if n := strings.Count(page, `<p class="callout warn evcap">`); n != 1 { // c's only
				t.Errorf("report.html shows %d cap lines, want 1 (c's)", n)
			}

			wide, compact := frames(t, evs, a, "d", true)
			m := replayModel(t, evs, 100, 34, modeNone, false)
			m.arts = a
			m.done = true
			m.st.merge(&m.arts)
			n := 0
			for _, c := range m.st.cands {
				if c.ID == "d" {
					n++
					if v := c.verdictOf(); v != verdictError {
						t.Errorf("TUI verdict of d = %q, want error", v)
					}
				}
			}
			if n != 1 || len(m.st.cands) != 2 {
				t.Errorf("TUI lists d %d times among %d candidates", n, len(m.st.cands))
			}
			for _, f := range []string{wide, compact} {
				if strings.Contains(f, "pocs/d.json") || strings.Contains(f, shownCap) || strings.Contains(f, "/evidence-d") || strings.Contains(f, "VERDICT    CONFIRMED") {
					t.Errorf("TUI shows d as confirmed or with its pocs file:\n%s", f)
				}
			}
			if !strings.Contains(wide, "VERDICT    ERROR") {
				t.Errorf("TUI should show d's unconfirmed-entry verdict:\n%s", wide)
			}
		})
	}
}

// TestOrphanCandidateParity: with run.json decoded, a candidate only
// events.jsonl submits, confirmed there, is in neither view's findings once
// the replay has merged run.json, and both views name it on the same note.
// One only an oracle_verdict event mentions is dropped by both without a
// note. Before the merge the TUI shows the events' verdict but never the
// pocs evidence (TestEventsOnlyConfirmedNeverShowsPoCs).
func TestOrphanCandidateParity(t *testing.T) {
	dir := t.TempDir()
	confirmedRun(t, dir, "other")
	capPoC(t, dir, "other")
	capPoC(t, dir, "o")
	evs := append(submitted("o", "/o", "confirmed"), submitted("other", "/other", "confirmed")...)
	evs = append(evs, events.Event{Kind: events.EventOracleVerdict, Stage: "confirm", CandidateID: "v", Oracle: "canary", Verdict: "confirmed"})
	writeEvents(t, dir, evs)
	a := loadArtifacts(dir, evs)
	page := reportPage(t, dir)

	m := replayModel(t, evs, 100, 34, modeNone, false)
	if len(m.st.cands) != 3 {
		t.Fatalf("setup: %d candidates before the merge, want 3", len(m.st.cands))
	}
	m.arts = a
	m.done = true
	m.st.merge(&m.arts)
	bothHave(t, m.arts, page, runfs.OrphanNote([]string{"o"}))
	if strings.Contains(page, ": o, v") || strings.Contains(noteTexts(m.arts), ": o, v") {
		t.Error("a candidate no candidate_submitted event names was put on the note")
	}
	if len(m.st.cands) != 1 || m.st.cands[0].ID != "other" {
		t.Errorf("TUI candidates after the merge: %d, want only other", len(m.st.cands))
	}
	if m.st.candByID["o"] != nil || m.st.candByID["v"] != nil {
		t.Error("TUI keeps a dropped candidate in its index")
	}
	if rows, conf := findingRows(page); rows != 1 || conf != 1 {
		t.Errorf("report.html: %d rows, %d confirmed; want 1 and 1", rows, conf)
	}
	frame := plain(m.render())
	if strings.Count(frame, "CONFIRMED") != 2 { // other's row and its VERDICT row
		t.Errorf("TUI frame should show CONFIRMED only for other:\n%s", frame)
	}
	if !strings.Contains(frame, "CANDIDATES  1") {
		t.Errorf("TUI candidates title should count 1:\n%s", frame)
	}
	// A second merge finds nothing to drop and makes no second note.
	before := len(m.arts.notes)
	m.st.merge(&m.arts)
	if len(m.arts.notes) != before {
		t.Error("a second merge made another note")
	}
}

// TestMergeNotePastTheCap: a note merge makes after loadArtifacts has
// reached maxNotes is counted on the closing note, which stays last.
func TestMergeNotePastTheCap(t *testing.T) {
	dir := t.TempDir()
	confirmedRun(t, dir, "other")
	for i := range maxNotes + 5 {
		mustWriteFile(t, filepath.Join(dir, "pocs", fmt.Sprintf("bad-%03d.json", i)), "{not json")
	}
	evs := submitted("o", "/o", "confirmed")
	a := loadArtifacts(dir, evs)
	// The bad files and other's missing pocs file: 6 past the cap.
	if ns := shownNotes(a, true); ns[len(ns)-1] != "+6 more run-directory notes not shown" {
		t.Fatalf("closing note before the merge = %q", ns[len(ns)-1])
	}
	s := newRunState()
	for _, e := range evs {
		s.apply(e)
	}
	s.merge(&a)
	ns := shownNotes(a, true)
	if len(ns) != maxNotes+1 {
		t.Fatalf("%d notes, want %d", len(ns), maxNotes+1)
	}
	if last := ns[maxNotes]; last != "+7 more run-directory notes not shown" {
		t.Errorf("closing note after the merge = %q", last)
	}
}

// TestReplayNeverConfirmsAgainstRunJSON: in a replay, run.json decides
// every verdict from the first frame, not only after the merge. The events
// confirm "o" and "other"; run.json confirms only "other" and lists "o" as
// unconfirmed, or does not list "o". At every replay step, wide and
// compact, with "o" selected, no frame shows CONFIRMED for "o" and no more
// rows carry the confirmed rule than run.json confirms. "o" shows pending
// until its verdict event, then run.json's verdict (UNCONFIRMED) or, when
// run.json does not list it, pending until the merge drops it.
func TestReplayNeverConfirmsAgainstRunJSON(t *testing.T) {
	oRow := regexp.MustCompile(`injection +GET /o-only`)
	for _, listed := range []bool{true, false} {
		name := "o unconfirmed in run.json"
		if !listed {
			name = "o not in run.json"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			run := map[string]any{"run_id": "r1", "confirmed": []map[string]any{{"id": "other", "class": "injection"}}}
			if listed {
				run["unconfirmed_candidates"] = []map[string]any{{"id": "o", "class": "injection", "verdict": "unconfirmed"}}
			}
			writeJSON(t, filepath.Join(dir, "run.json"), run)
			evs := append(submitted("other", "/other", ""), submitted("o", "/o-only", "confirmed")...)
			evs = append(evs, submitted("other", "/other", "confirmed")[1])
			a := loadArtifacts(dir, evs)
			for _, sz := range [][2]int{{100, 34}, {80, 24}} {
				m := replayModel(t, nil, sz[0], sz[1], modeNone, false)
				m.setArts(a)
				check := func(step string, wantO string) {
					t.Helper()
					m.candSel = key("o")
					out := plain(m.render())
					rows, rules := 0, 0
					for _, l := range lines(out) {
						if strings.Contains(l, "│▌") {
							rules++
						}
						if oRow.MatchString(l) {
							if confirmedWord.MatchString(l) {
								t.Errorf("%dx%d %s: o's row shows CONFIRMED: %q", sz[0], sz[1], step, l)
							}
							rows++
							if wantO != "" && !strings.Contains(l, wantO) {
								t.Errorf("%dx%d %s: o's row lacks %q: %q", sz[0], sz[1], step, wantO, l)
							}
						}
					}
					if (wantO != "") != (rows == 1) {
						t.Errorf("%dx%d %s: o has %d table rows", sz[0], sz[1], step, rows)
					}
					// other's row is the one CONFIRMED allowed, plus its
					// detail or foot only once the merge dropped o and the
					// selection fell back to other.
					allowed := 1
					if c := m.selectedCand(); c != nil && c.ID == "other" {
						allowed = 2
					}
					if n := len(confirmedWord.FindAllString(out, -1)); n > allowed {
						t.Errorf("%dx%d %s: %d CONFIRMED words, %d allowed:\n%s", sz[0], sz[1], step, n, allowed, out)
					}
					if rules > 1 {
						t.Errorf("%dx%d %s: %d rows carry the confirmed rule, run.json confirms 1", sz[0], sz[1], step, rules)
					}
				}
				for i, e := range evs {
					m.st.apply(e)
					want := ""
					switch {
					case i == 1: // o submitted, no verdict event yet
						want = "pending"
					case i > 1 && listed:
						want = "UNCONFIRMED"
					case i > 1:
						want = "pending"
					}
					check(fmt.Sprintf("after event %d", i+1), want)
				}
				m.done = true
				m.st.merge(&m.arts)
				check("after the merge", map[bool]string{true: "UNCONFIRMED", false: ""}[listed])
			}
		})
	}
}

// TestRepeatedIDParity: an ID run.json's confirmed list, or its unconfirmed
// list, repeats is shown once by both views, from that list's first entry,
// and both make the same note.
func TestRepeatedIDParity(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed": []map[string]any{
			{"id": "c", "class": "injection", "title": "first-c"}, {"id": "x", "class": "injection", "title": "conf-x"},
			{"id": "c", "class": "injection", "title": "second-c"}, {"id": "x", "class": "injection", "title": "conf-x"}},
		"unconfirmed_candidates": []map[string]any{
			{"id": "u", "class": "injection", "title": "first-u", "verdict": "error"},
			{"id": "x", "class": "injection", "title": "unc-x", "verdict": "not_evaluated"},
			{"id": "u", "class": "injection", "title": "second-u", "verdict": "unconfirmed"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	capPoC(t, dir, "c")
	evs := append(submitted("c", "/c", "confirmed"), submitted("u", "/u", "error")...)
	evs = append(evs, submitted("x", "/x", "confirmed")...)
	writeEvents(t, dir, evs)
	a := loadArtifacts(dir, evs)
	page := reportPage(t, dir)
	// x, twice confirmed and once unconfirmed, is both repeated and
	// contradicted: both notes, so the rules cannot run in the other order.
	bothHave(t, a, page, runfs.RepeatNote([]string{"c", "u", "x"}))
	bothHave(t, a, page, runfs.ContradictionNote([]string{"x"}))
	if rows, conf := findingRows(page); rows != 3 || conf != 1 {
		t.Errorf("report.html: %d rows, %d confirmed; want 3 and 1", rows, conf)
	}
	if !strings.Contains(page, "1 confirmed of 3 candidates") {
		t.Error("report.html counts a repeated entry")
	}
	if !strings.Contains(page, "first-c") || !strings.Contains(page, "first-u") || strings.Contains(page, "second-") {
		t.Error("report.html does not show only each list's first entry")
	}
	if n := strings.Count(page, `<p class="callout warn evcap">`); n != 1 {
		t.Errorf("report.html shows %d cap lines, want 1", n)
	}

	m := replayModel(t, nil, 100, 34, modeNone, false)
	m.setArts(a)
	for _, e := range evs {
		m.st.apply(e)
	}
	m.done = true
	m.st.merge(&m.arts)
	if len(m.st.cands) != 3 {
		t.Fatalf("TUI lists %d candidates, want 3", len(m.st.cands))
	}
	if x := m.st.candByID["x"]; x.verdictOf() != verdictNotEvaluated || x.Title != "unc-x" {
		t.Errorf("TUI x: %q %q, want not_evaluated, unc-x", x.verdictOf(), x.Title)
	}
	c, u := m.st.candByID["c"], m.st.candByID["u"]
	if c.verdictOf() != verdictConfirmed || c.Title != "first-c" {
		t.Errorf("TUI c: %q %q, want confirmed, first-c", c.verdictOf(), c.Title)
	}
	if u.verdictOf() != verdictError || u.Title != "first-u" {
		t.Errorf("TUI u: %q %q, want error, first-u", u.verdictOf(), u.Title)
	}
	if out := plain(m.render()); strings.Contains(out, "second-") {
		t.Errorf("TUI shows a repeated entry:\n%s", out)
	}
}

// TestRunJSONNotesParityWithPlain: for one run directory with a repeated
// ID, an ID in both lists and an orphan, the TUI, report.html and a plain
// replay make the same three shared notes and agree on run.json's
// confirmed count.
func TestRunJSONNotesParityWithPlain(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
		"confirmed":              []map[string]any{{"id": "c"}, {"id": "c"}, {"id": "d"}},
		"unconfirmed_candidates": []map[string]any{{"id": "d", "verdict": "error"}, {"id": "u", "verdict": "unconfirmed"}, {"id": "u", "verdict": "error"}}})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	capPoC(t, dir, "c")
	var evs []events.Event
	for _, id := range []string{"c", "d", "u", "o"} {
		evs = append(evs, submitted(id, "/"+id, "confirmed")...)
	}
	writeEvents(t, dir, evs)

	a := loadArtifacts(dir, evs)
	m := replayModel(t, nil, 100, 34, modeNone, false)
	m.setArts(a)
	for _, e := range evs {
		m.st.apply(e)
	}
	m.done = true
	m.st.merge(&m.arts)
	page := reportPage(t, dir)
	j, err := plainui.LoadRunJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r := plainui.New(&buf, false)
	r.UseRunJSON(j)
	for _, e := range evs {
		r.Handle(e)
	}
	r.Close()
	text := buf.String()
	for _, n := range []string{runfs.RepeatNote([]string{"c", "u"}), runfs.ContradictionNote([]string{"d"}), runfs.OrphanNote([]string{"o"})} {
		bothHave(t, m.arts, page, n)
		if !strings.Contains(text, n) {
			t.Errorf("plain lacks %q:\n%s", n, text)
		}
	}
	if !strings.Contains(page, "1 confirmed of 3 candidates") || !strings.Contains(text, "1 confirmed of 3 candidates") {
		t.Errorf("report.html or plain does not count run.json's 1 of 3:\n%s", text)
	}
	conf := 0
	for _, c := range m.st.cands {
		if c.verdictOf() == verdictConfirmed {
			conf++
		}
	}
	if conf != 1 || len(m.st.cands) != 3 {
		t.Errorf("TUI: %d confirmed of %d, want 1 of 3", conf, len(m.st.cands))
	}
}
