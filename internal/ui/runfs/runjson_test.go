package runfs

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestDecodeRunJSONValidity holds the one validity rule every view uses.
func TestDecodeRunJSONValidity(t *testing.T) {
	invalidCases := map[string]string{
		`null`:                              "not a JSON object",
		`{}`:                                "no run_id",
		`[]`:                                "not a JSON object",
		`"r1"`:                              "not a JSON object",
		`{"run_id":"r1"`:                    "not valid JSON",
		`{"confirmed":[]}`:                  "no run_id",
		`{"run_id":null}`:                   "run_id is not a string",
		`{"run_id":5}`:                      "run_id is not a string",
		`{"run_id":"  "}`:                   "run_id is empty",
		`{"RUN_ID":"r1"}`:                   "no run_id",
		`{"run_id":"r1","confirmed":{}}`:    "confirmed is not a list",
		`{"run_id":"r1","confirmed":["x"]}`: "confirmed[0] is not an object",
		`{"run_id":"r1","confirmed":[{}]}`:  "confirmed[0] has no id",
		`{"run_id":"r1","confirmed":[{"id":""}]}`:                                      "confirmed[0].id is empty",
		`{"run_id":"r1","confirmed":[{"id":7}]}`:                                       "confirmed[0].id is not a string",
		`{"run_id":"r1","confirmed":[{"id":null}]}`:                                    "confirmed[0].id is not a string",
		`{"run_id":"r1","unconfirmed_candidates":"x"}`:                                 "unconfirmed_candidates is not a list",
		`{"run_id":"r1","unconfirmed_candidates":[{"id":"x"}]}`:                        "unconfirmed_candidates[0] has no verdict",
		`{"run_id":"r1","unconfirmed_candidates":[{"id":"x","verdict":1}]}`:            "unconfirmed_candidates[0].verdict is not a string",
		`{"run_id":"r1","unconfirmed_candidates":[{"id":"x","verdict":"error"},null]}`: "unconfirmed_candidates[1] is not an object",
	}
	for in, want := range invalidCases {
		_, err := DecodeRunJSON([]byte(in))
		var bad *InvalidRunJSON
		if !errors.As(err, &bad) || !strings.HasPrefix(bad.Reason, want) {
			t.Errorf("DecodeRunJSON(%s) = %v; want an *InvalidRunJSON %q", in, err, want)
		}
	}
	for _, in := range []string{
		`{"run_id":"r1"}`,
		`{"run_id":"r1","confirmed":null,"unconfirmed_candidates":null}`,
		`{"run_id":"r1","confirmed":[{"id":"c"}],"unconfirmed_candidates":[{"id":"u","verdict":""}]}`,
		// Display fields of the wrong type do not make it invalid.
		`{"run_id":"r1","settings":{"budget_usd":"lots"},"confirmed":[{"id":"c","line":"x"}],"manifest":7}`,
	} {
		if _, err := DecodeRunJSON([]byte(in)); err != nil {
			t.Errorf("DecodeRunJSON(%s): %v", in, err)
		}
	}
}

// TestDecodeRunJSONDisplayFields: a display field of the wrong type loses
// only itself, and DisplayNote names it by its schema path; the verdicts
// and every other field are kept.
func TestDecodeRunJSONDisplayFields(t *testing.T) {
	j, err := DecodeRunJSON([]byte(`{"run_id":"r1","model":"m","settings":{"budget_usd":"lots","target_dir":"/t"},
		"recon_gaps":["a",3,"c"],"manifest":{"started":"not a time","stages":[{"stage":"attack","status":"complete"}]},
		"confirmed":[{"id":"c","title":"t","line":"x"}],
		"unconfirmed_candidates":[{"id":"u","verdict":"unconfirmed","notes":"n"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	f := j.File
	if f.RunID != "r1" || f.Model != "m" || f.Settings.TargetDir != "/t" || f.Settings.BudgetUSD != 0 {
		t.Errorf("top-level fields: %+v", f)
	}
	// The item of the wrong type is dropped, not kept blank.
	if !reflect.DeepEqual(f.ReconGaps, []string{"a", "c"}) {
		t.Errorf("recon_gaps = %q", f.ReconGaps)
	}
	if f.Manifest == nil || len(f.Manifest.Stages) != 1 || f.Manifest.Stages[0].Stage != "attack" || !f.Manifest.Started.IsZero() {
		t.Errorf("manifest = %+v", f.Manifest)
	}
	if len(f.Confirmed) != 1 || f.Confirmed[0].Title != "t" || f.Confirmed[0].Line != 0 {
		t.Errorf("confirmed = %+v", f.Confirmed)
	}
	if l, ok := j.Lookup("u"); !ok || l.Confirmed || l.Verdict != "unconfirmed" {
		t.Errorf("Lookup(u) = %+v, %v", l, ok)
	}
	// In schema order: struct fields first to last, list items in order.
	want := "run.json has 5 field(s) of the wrong type; each is left out: " +
		"manifest.started, settings.budget_usd, recon_gaps[1], confirmed[0].line, unconfirmed_candidates[0].notes"
	if got := j.DisplayNote(); got != want {
		t.Errorf("DisplayNote = %q\nwant %q", got, want)
	}

	ok, err := DecodeRunJSON([]byte(`{"run_id":"r1"}`))
	if err != nil || ok.DisplayNote() != "" {
		t.Errorf("a clean run.json: %v, note %q", err, ok.DisplayNote())
	}
}

// TestDisplayNoteCapsItsList: past maxBadFields paths the rest are counted.
func TestDisplayNoteCapsItsList(t *testing.T) {
	gaps := strings.Repeat("1,", 11) + "1"
	j, err := DecodeRunJSON([]byte(`{"run_id":"r1","recon_gaps":[` + gaps + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	n := j.DisplayNote()
	if !strings.HasPrefix(n, "run.json has 12 field(s)") || !strings.HasSuffix(n, "recon_gaps[7] and 4 more") || strings.Contains(n, "recon_gaps[8]") {
		t.Errorf("DisplayNote = %q", n)
	}
}

// TestDecodeRunJSONRules: an ID twice in the confirmed list and once in the
// unconfirmed list is repeated and contradicted: both notes, in that
// order, and it is shown once, as not confirmed. Applying the rules the
// other way round (contradiction first) would lose the repeat note.
func TestDecodeRunJSONRules(t *testing.T) {
	j, err := DecodeRunJSON([]byte(`{"run_id":"r1",
		"confirmed":[{"id":"x","title":"x1"},{"id":"c","title":"c1"},{"id":"x","title":"x2"},{"id":"c","title":"c2"}],
		"unconfirmed_candidates":[{"id":"x","verdict":"error","title":"ux"},{"id":"u","verdict":"unconfirmed"},{"id":"u","verdict":"error"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{RepeatNote([]string{"c", "u", "x"}), ContradictionNote([]string{"x"})}
	if !reflect.DeepEqual(j.Notes, want) {
		t.Errorf("Notes = %q, want %q", j.Notes, want)
	}
	if len(j.File.Confirmed) != 1 || j.File.Confirmed[0].ID != "c" || j.File.Confirmed[0].Title != "c1" {
		t.Errorf("confirmed = %+v", j.File.Confirmed)
	}
	if len(j.File.Unconfirmed) != 2 || j.File.Unconfirmed[0].ID != "x" || j.File.Unconfirmed[1].Verdict != "unconfirmed" {
		t.Errorf("unconfirmed = %+v", j.File.Unconfirmed)
	}
	if l, _ := j.Lookup("x"); l.Confirmed || l.Verdict != "error" {
		t.Errorf("Lookup(x) = %+v", l)
	}
	if j.ConfirmedCount() != 1 || j.CandidateCount() != 3 {
		t.Errorf("counts %d of %d, want 1 of 3", j.ConfirmedCount(), j.CandidateCount())
	}
	var none *RunJSON
	if _, ok := none.Lookup("x"); ok {
		t.Error("a nil RunJSON lists x")
	}
}

// TestReadRunJSON: read errors come back as they are; an invalid file is an
// *InvalidRunJSON; a file over the cap is refused.
func TestReadRunJSON(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadRunJSON(filepath.Join(dir, "run.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	p := filepath.Join(dir, "run.json")
	if err := os.WriteFile(p, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	var bad *InvalidRunJSON
	if _, err := ReadRunJSON(p); !errors.As(err, &bad) || err.Error() != "not a JSON object" {
		t.Errorf("array: %v", err)
	}
	if err := os.WriteFile(p, []byte(`{"run_id":"r1","x":"`+strings.Repeat("a", MaxRunJSONBytes)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRunJSON(p); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the cap: %v", err)
	}
}

// TestSpan: a duration is known only with both times, in order, and no
// longer than MaxSpan; a year-9999 end, whose span saturates, is unknown.
func TestSpan(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	far := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	cases := []struct {
		a, b time.Time
		d    time.Duration
		ok   bool
	}{
		{t0, t0.Add(67 * time.Second), 67 * time.Second, true},
		{t0, t0, 0, true},
		{t0, t0.Add(MaxSpan), MaxSpan, true},
		{t0, t0.Add(MaxSpan + time.Second), 0, false},
		{t0, far, 0, false},
		{time.Time{}, t0, 0, false},
		{time.Time{}, time.Time{}.Add(time.Hour), 0, false}, // no start, though the span would pass
		{t0, time.Time{}, 0, false},
		{t0, t0.Add(-time.Second), 0, false},
	}
	for _, c := range cases {
		if d, ok := Span(c.a, c.b); d != c.d || ok != c.ok {
			t.Errorf("Span(%v, %v) = %v, %v; want %v, %v", c.a, c.b, d, ok, c.d, c.ok)
		}
	}
}
