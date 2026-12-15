package runfs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
)

// MaxRunJSONBytes caps the run.json every view reads, so a file one view
// accepts is never refused by another for its size.
const MaxRunJSONBytes = 32 << 20

// MaxNoteBytes caps one run-directory note in every view. A note is shown
// on one sanitised line (sanitize.LineLimit), so an untrusted value in it
// never starts a line of its own.
const MaxNoteBytes = 2 << 10

// InvalidRunJSON is the error for a run.json that was read but is not a
// valid one (DecodeRunJSON). Reason is plain words: it may quote one
// character of the file, never more.
type InvalidRunJSON struct{ Reason string }

func (e *InvalidRunJSON) Error() string { return e.Reason }

func invalid(format string, args ...any) error {
	return &InvalidRunJSON{Reason: fmt.Sprintf(format, args...)}
}

// RunFile is run.json as every view displays it. It mirrors the report
// package's record, with string fields where the engine uses enum types, so
// an unexpected value is shown rather than failing the decode. Only the
// candidate IDs and verdicts are canonical (DecodeRunJSON); every other
// field is display-only and decoded on its own.
type RunFile struct {
	RunID            string            `json:"run_id"`
	ZeroTrustVersion string            `json:"zerotrust_version"`
	Overall          string            `json:"overall"`
	Manifest         *RunManifest      `json:"manifest"`
	Environment      RunEnvironment    `json:"environment"`
	Provider         string            `json:"provider"`
	Model            string            `json:"model"`
	ContextMode      string            `json:"context_mode"`
	Settings         report.Settings   `json:"settings"`
	Usage            report.TokenUsage `json:"usage"`
	StopReason       string            `json:"stop_reason"`
	Entry            RunEntryPoint     `json:"entry"`
	ReconGaps        []string          `json:"recon_gaps"`
	OracleNotes      []string          `json:"oracle_notes"`
	AttackGaps       []string          `json:"attack_gaps"`
	SafetyChanges    []string          `json:"safety_rewrite_changes"`
	CapabilityOptIns []string          `json:"capability_opt_ins"`
	CandidateCount   int               `json:"candidate_count"`
	ConfirmedCount   int               `json:"confirmed_count"`
	Confirmed        []RunConfirmed    `json:"confirmed"`
	Unconfirmed      []RunUnconfirmed  `json:"unconfirmed_candidates"`
}

// MaxSpan bounds a believable time between two moments of one run. A
// longer span, up to the saturated 2562047h a year-9999 time gives, comes
// from a corrupt or crafted time, and every view shows it as unknown ("—")
// rather than as a duration (Span).
const MaxSpan = 7 * 24 * time.Hour

// Span is the time from a to b, as every view shows a run's or a stage's
// duration: ok is false, and the view shows "—", when either time is
// unset, b is before a, or the span is longer than MaxSpan.
func Span(a, b time.Time) (d time.Duration, ok bool) {
	if a.IsZero() || b.IsZero() || b.Before(a) {
		return 0, false
	}
	if d = b.Sub(a); d > MaxSpan {
		return 0, false
	}
	return d, true
}

// RunManifest is run.json's manifest.
type RunManifest struct {
	RunID   string             `json:"run_id"`
	Started time.Time          `json:"started"`
	Ended   time.Time          `json:"ended"`
	Stages  []core.StageResult `json:"stages"`
}

// RunEnvironment is run.json's environment.
type RunEnvironment struct {
	DockerVersion  string                     `json:"docker_version"`
	ComposeVersion string                     `json:"compose_version"`
	Scanners       map[string]report.ToolInfo `json:"scanners"`
}

// RunEntryPoint is run.json's entry.
type RunEntryPoint struct {
	Service string `json:"service"`
	Port    int    `json:"port"`
}

// RunConfirmed is one entry of run.json's confirmed list.
type RunConfirmed struct {
	ID         string `json:"id"`
	Class      string `json:"class"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	CWE        string `json:"cwe"`
	Route      string `json:"route"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Specialist string `json:"specialist"`
	PoCPath    string `json:"poc_path"`

	// PoCRoute is the URL of the PoC's first request, the scorer's
	// fallback route for a finding that names none (resolvePoCRoutes). It
	// is not in run.json: ReadRunJSON sets it, raw, from the entry's
	// poc_path, and only when the entry needs it.
	PoCRoute string `json:"-"`
}

// RunUnconfirmed is one entry of run.json's unconfirmed_candidates list.
type RunUnconfirmed struct {
	ID      string   `json:"id"`
	Class   string   `json:"class"`
	Title   string   `json:"title"`
	Verdict string   `json:"verdict"`
	Notes   []string `json:"notes"`
}

// RunJSON is a valid run.json, decoded once for every view.
//
// File's lists have the shared rules applied: an ID a list repeats keeps
// that list's first entry (Repeated), and an ID in both lists is dropped
// from the confirmed list, so it is shown once, as not confirmed
// (BothListed). Notes holds the notes those rules make, raw, in the order
// every view shows them: the repeat note, then the contradiction note. A
// view adds OrphanNote after them, then DisplayNote.
type RunJSON struct {
	File  RunFile
	Notes []string

	index    map[string]Listing // every listed ID, after the rules
	bad      []string           // display fields left out, the first maxBadFields
	badCount int
}

// Listing is what a valid run.json says about one candidate, after the
// rules.
type Listing struct {
	Confirmed bool
	Verdict   string // the unconfirmed entry's raw verdict; "" when Confirmed
}

// ReadRunJSON reads the run.json at path through ReadFile (no symlink, no
// FIFO, at most MaxRunJSONBytes) and decodes it with DecodeRunJSON. A read
// error is returned as is (fs.ErrNotExist for a missing file); an invalid
// file is an *InvalidRunJSON. It then sets PoCRoute on each confirmed entry
// that needs one (resolvePoCRoutes); a PoC file that cannot be read leaves
// it empty and never fails the read.
func ReadRunJSON(path string) (*RunJSON, error) {
	b, err := ReadFile(path, MaxRunJSONBytes)
	if err != nil {
		return nil, err
	}
	j, err := DecodeRunJSON(b)
	if err != nil {
		return nil, err
	}
	j.resolvePoCRoutes(filepath.Dir(path))
	return j, nil
}

// DecodeRunJSON decodes b with the validity rule every view shares. run.json
// is valid if and only if it is a JSON object with a non-empty string
// run_id, and its confirmed and unconfirmed_candidates lists (absent or
// null: empty) are arrays of objects, each with a non-empty string id, and
// each unconfirmed entry with a string verdict. Keys match exactly. An
// invalid file is an *InvalidRunJSON: the TUI and a plain replay then show
// the events' verdicts with a warning, and report.html is not written.
//
// Every other field is display-only. Each is decoded on its own, so a value
// of the wrong type loses only that field (DisplayNote names it); the IDs
// and verdicts stay canonical.
func DecodeRunJSON(b []byte) (*RunJSON, error) {
	if !json.Valid(b) {
		var v any
		err := json.Unmarshal(b, &v)
		if err == nil { // not reached: json.Valid and Unmarshal agree
			err = fmt.Errorf("invalid JSON")
		}
		return nil, invalid("not valid JSON: %v", err)
	}
	if !isObject(b) {
		return nil, invalid("not a JSON object")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return nil, invalid("not a JSON object")
	}
	raw, ok := top["run_id"]
	if !ok {
		return nil, invalid("no run_id")
	}
	id, ok := jsonString(raw)
	if !ok {
		return nil, invalid("run_id is not a string")
	}
	if strings.TrimSpace(id) == "" {
		return nil, invalid("run_id is empty")
	}
	if err := checkEntries(top, "confirmed", false); err != nil {
		return nil, err
	}
	if err := checkEntries(top, "unconfirmed_candidates", true); err != nil {
		return nil, err
	}

	j := &RunJSON{}
	var bad badFields
	decodeLenient(b, reflect.ValueOf(&j.File).Elem(), "", &bad)
	j.bad, j.badCount = bad.paths, bad.count
	j.applyRules()
	j.index = make(map[string]Listing, len(j.File.Confirmed)+len(j.File.Unconfirmed))
	for _, c := range j.File.Confirmed {
		j.index[c.ID] = Listing{Confirmed: true}
	}
	for _, c := range j.File.Unconfirmed {
		j.index[c.ID] = Listing{Verdict: c.Verdict}
	}
	return j, nil
}

// checkEntries checks the list top[key]: absent or null, or an array of
// objects each with a non-empty string id and, when verdict is set, a
// string verdict.
func checkEntries(top map[string]json.RawMessage, key string, verdict bool) error {
	raw, ok := top[key]
	if !ok || isNull(raw) {
		return nil
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return invalid("%s is not a list", key)
	}
	for i, e := range list {
		if !isObject(e) {
			return invalid("%s[%d] is not an object", key, i)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(e, &obj); err != nil {
			return invalid("%s[%d] is not an object", key, i)
		}
		rid, ok := obj["id"]
		if !ok {
			return invalid("%s[%d] has no id", key, i)
		}
		id, ok := jsonString(rid)
		if !ok {
			return invalid("%s[%d].id is not a string", key, i)
		}
		if id == "" {
			return invalid("%s[%d].id is empty", key, i)
		}
		if !verdict {
			continue
		}
		rv, ok := obj["verdict"]
		if !ok {
			return invalid("%s[%d] has no verdict", key, i)
		}
		if _, ok := jsonString(rv); !ok {
			return invalid("%s[%d].verdict is not a string", key, i)
		}
	}
	return nil
}

// applyRules keeps each list's first entry for an ID it repeats and drops
// from the confirmed list every ID the unconfirmed list also has, making
// the notes for both, in that order.
func (j *RunJSON) applyRules() {
	f := &j.File
	conf, unc := make([]string, 0, len(f.Confirmed)), make([]string, 0, len(f.Unconfirmed))
	for _, c := range f.Confirmed {
		conf = append(conf, c.ID)
	}
	for _, c := range f.Unconfirmed {
		unc = append(unc, c.ID)
	}
	rep, both := Repeated(conf, unc), BothListed(conf, unc)
	if len(rep) > 0 {
		j.Notes = append(j.Notes, RepeatNote(rep))
	}
	if len(both) > 0 {
		j.Notes = append(j.Notes, ContradictionNote(both))
	}
	drop := make(map[string]bool, len(both))
	for _, id := range both {
		drop[id] = true
	}
	seen := map[string]bool{}
	keptC := f.Confirmed[:0]
	for _, c := range f.Confirmed {
		if !seen[c.ID] && !drop[c.ID] {
			keptC = append(keptC, c)
		}
		seen[c.ID] = true
	}
	clear(f.Confirmed[len(keptC):])
	f.Confirmed = keptC
	seen = map[string]bool{}
	keptU := f.Unconfirmed[:0]
	for _, c := range f.Unconfirmed {
		if !seen[c.ID] {
			keptU = append(keptU, c)
		}
		seen[c.ID] = true
	}
	clear(f.Unconfirmed[len(keptU):])
	f.Unconfirmed = keptU
}

// Lookup is what run.json says about the candidate id, after the rules;
// ok is false when it does not list id. j may be nil (no run.json).
func (j *RunJSON) Lookup(id string) (l Listing, ok bool) {
	if j == nil {
		return Listing{}, false
	}
	l, ok = j.index[id]
	return l, ok
}

// ConfirmedCount is how many candidates run.json confirms, after the rules.
func (j *RunJSON) ConfirmedCount() int { return len(j.File.Confirmed) }

// CandidateCount is how many candidates run.json lists, after the rules.
func (j *RunJSON) CandidateCount() int { return len(j.index) }

// DisplayNote is the note for the display-only fields of the wrong type
// that were left out, or "" when there are none. The field names come from
// the schema, never from the file.
func (j *RunJSON) DisplayNote() string {
	if j.badCount == 0 {
		return ""
	}
	list := strings.Join(j.bad, ", ")
	if more := j.badCount - len(j.bad); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("run.json has %d field(s) of the wrong type; each is left out: %s", j.badCount, list)
}

// maxBadFields caps the field names DisplayNote lists; the rest are
// counted.
const maxBadFields = 8

type badFields struct {
	paths []string
	count int
}

func (b *badFields) add(path string) {
	b.count++
	if len(b.paths) < maxBadFields {
		b.paths = append(b.paths, path)
	}
}

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

// decodeLenient decodes raw into v field by field: a struct key by key, a
// slice element by element, so a value of the wrong type leaves only its
// own field zero, or is dropped from its list, and is recorded in bad by
// its path. A map, a type with its own UnmarshalJSON and a scalar are
// decoded whole. null leaves v zero, except as a list item, where it is
// dropped and recorded like an item of the wrong type. Keys match the json tag exactly. ok is
// false when raw itself is of the wrong type for v (a field inside it of
// the wrong type does not count).
func decodeLenient(raw []byte, v reflect.Value, path string, bad *badFields) (ok bool) {
	if isNull(raw) {
		return true
	}
	t := v.Type()
	if reflect.PointerTo(t).Implements(unmarshalerType) {
		return decodeWhole(raw, v, path, bad)
	}
	switch t.Kind() {
	case reflect.Pointer:
		p := reflect.New(t.Elem())
		if !decodeLenient(raw, p.Elem(), path, bad) {
			return false
		}
		v.Set(p)
	case reflect.Struct:
		var obj map[string]json.RawMessage
		if !isObject(raw) || json.Unmarshal(raw, &obj) != nil {
			bad.add(fieldPath(path))
			return false
		}
		for i := range t.NumField() {
			sf := t.Field(i)
			if !sf.IsExported() || sf.Anonymous {
				continue
			}
			name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = sf.Name
			}
			if r, ok := obj[name]; ok {
				decodeLenient(r, v.Field(i), join(path, name), bad)
			}
		}
	case reflect.Slice:
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			bad.add(fieldPath(path))
			return false
		}
		// An item of the wrong type, null included, is dropped, not kept
		// as a blank one; its path keeps its index in the file.
		s := reflect.MakeSlice(t, 0, len(list))
		for i, r := range list {
			at := fmt.Sprintf("%s[%d]", path, i)
			if isNull(r) {
				bad.add(at)
				continue
			}
			e := reflect.New(t.Elem()).Elem()
			if decodeLenient(r, e, at, bad) {
				s = reflect.Append(s, e)
			}
		}
		v.Set(s)
	default:
		return decodeWhole(raw, v, path, bad)
	}
	return true
}

func decodeWhole(raw []byte, v reflect.Value, path string, bad *badFields) bool {
	p := reflect.New(v.Type())
	if err := json.Unmarshal(raw, p.Interface()); err != nil {
		bad.add(fieldPath(path))
		return false
	}
	v.Set(p.Elem())
	return true
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func fieldPath(path string) string {
	if path == "" {
		return "(top level)"
	}
	return path
}

func isNull(raw []byte) bool { return string(bytes.TrimSpace(raw)) == "null" }

func isObject(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{'
}

// jsonString decodes raw as a JSON string; null is not one.
func jsonString(raw []byte) (string, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(t, &s); err != nil {
		return "", false
	}
	return s, true
}

// NoEventsNote is how every view says that a run directory has no
// events.jsonl, so `zerotrust view` shows run.json's results and pocs/
// alone, with nothing to replay; NoEventsShort is the TUI key bar's
// shorter form.
const (
	NoEventsNote  = "no events.jsonl in this run: results only, no replay"
	NoEventsShort = "no events.jsonl: results only, no replay"
)
