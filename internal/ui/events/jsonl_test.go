package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// TestWireTags pins core.Event's JSON tags (aliased here as Event) to the
// events contract v1. If this fails, the frozen wire format of
// runs/<id>/events.jsonl has changed and every reader and fixture must follow.
func TestWireTags(t *testing.T) {
	want := map[string]string{
		"Seq": "seq", "Time": "time", "Kind": "kind",
		"Stage": "stage,omitempty", "Status": "status,omitempty",
		"Agent": "agent,omitempty", "Tool": "tool,omitempty",
		"Method": "method,omitempty", "Route": "route,omitempty",
		"HTTPStatus": "http_status,omitempty", "CandidateID": "candidate_id,omitempty",
		"Class": "class,omitempty", "Title": "title,omitempty",
		"Oracle": "oracle,omitempty", "Verdict": "verdict,omitempty",
		"Detail": "detail,omitempty", "Usage": "usage,omitempty",
	}
	checkTags(t, reflect.TypeFor[core.Event](), want)
	checkTags(t, reflect.TypeFor[core.Usage](), map[string]string{
		"PromptTokens": "prompt_tokens", "OutputTokens": "output_tokens",
		"LLMCalls": "llm_calls", "USD": "usd", "BudgetUSD": "budget_usd,omitempty",
	})
}

func checkTags(t *testing.T, typ reflect.Type, want map[string]string) {
	t.Helper()
	if typ.NumField() != len(want) {
		t.Errorf("%s has %d fields, contract has %d", typ.Name(), typ.NumField(), len(want))
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if got := f.Tag.Get("json"); got != want[f.Name] {
			t.Errorf("%s.%s json tag = %q, want %q", typ.Name(), f.Name, got, want[f.Name])
		}
	}
}

func readFixture(t *testing.T, name string) ([]Event, []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := ReadJSONL(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return evs, data
}

var (
	stages   = set("sandbox", "recon", "oracle", "attack", "confirm", "teardown", "report")
	statuses = set("complete", "partial", "failed")
	classes  = set("injection", "xss", "ssrf", "authz", "ssti")
	oracles  = set("", "canary", "oob", "browser", "replay")
	verdicts = set("confirmed", "unconfirmed", "error", "not_evaluated")
)

func set(s ...string) map[string]bool {
	m := map[string]bool{}
	for _, v := range s {
		m[v] = true
	}
	return m
}

// TestFixturesMatchContract validates every complete fixture against the
// contract rules, so golden tests built on them start from valid input.
func TestFixturesMatchContract(t *testing.T) {
	for _, name := range []string{"vulnapp-full.jsonl", "partial-failed.jsonl", "adversarial.jsonl", "stalled-agent.jsonl"} {
		t.Run(name, func(t *testing.T) {
			evs, _ := readFixture(t, name)
			if len(evs) == 0 {
				t.Fatal("no events")
			}
			open := map[string]bool{}
			var prev time.Time
			for i, e := range evs {
				if e.Seq != uint64(i+1) {
					t.Fatalf("event %d: seq %d, want %d", i, e.Seq, i+1)
				}
				if e.Time.Before(prev) {
					t.Fatalf("seq %d: time goes backwards", e.Seq)
				}
				prev = e.Time
				if !KnownKind(e.Kind) {
					t.Fatalf("seq %d: unknown kind %q", e.Seq, e.Kind)
				}
				if e.Stage != "" && !stages[e.Stage] {
					t.Fatalf("seq %d: bad stage %q", e.Seq, e.Stage)
				}
				if len(e.Detail) > 2048 {
					t.Fatalf("seq %d: detail is %d bytes, contract caps it at 2 KiB", e.Seq, len(e.Detail))
				}
				switch e.Kind {
				case EventStageStarted:
					open[e.Stage] = true
				case EventStageEnded:
					if !open[e.Stage] || !statuses[e.Status] {
						t.Fatalf("seq %d: stage_ended %q/%q without start or bad status", e.Seq, e.Stage, e.Status)
					}
					delete(open, e.Stage)
				case EventCandidateSubmitted:
					if e.CandidateID == "" || !classes[e.Class] {
						t.Fatalf("seq %d: bad candidate %+v", e.Seq, e)
					}
				case EventOracleVerdict:
					if e.CandidateID == "" || !classes[e.Class] || !oracles[e.Oracle] || !verdicts[e.Verdict] {
						t.Fatalf("seq %d: bad verdict %+v", e.Seq, e)
					}
				case EventBudgetTick:
					if e.Usage == nil {
						t.Fatalf("seq %d: budget_tick without usage", e.Seq)
					}
				}
			}
			if len(open) != 0 {
				t.Fatalf("stages never ended: %v", open)
			}
		})
	}
}

func TestFullFixtureCoversEveryVerdict(t *testing.T) {
	evs, _ := readFixture(t, "vulnapp-full.jsonl")
	seen := map[string]bool{}
	for _, e := range evs {
		if e.Kind == EventOracleVerdict {
			seen[e.Verdict] = true
		}
	}
	for v := range verdicts {
		if !seen[v] {
			t.Errorf("vulnapp-full.jsonl has no %q verdict", v)
		}
	}
}

// TestFixtureRoundTrip re-encodes the plain fixtures and compares bytes,
// proving the files are exactly what this Event type writes.
func TestFixtureRoundTrip(t *testing.T) {
	for _, name := range []string{"vulnapp-full.jsonl", "partial-failed.jsonl", "stalled-agent.jsonl"} {
		evs, data := readFixture(t, name)
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		for _, e := range evs {
			if err := enc.Encode(e); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(buf.Bytes(), data) {
			t.Errorf("%s does not round-trip through Event", name)
		}
	}
}

// TestAdversarialFixtureIsHostileAndSanitisable checks that the adversarial
// fixture really carries injection payloads in its untrusted fields, and that
// sanitize.Line neutralises every one of them.
func TestAdversarialFixtureIsHostileAndSanitisable(t *testing.T) {
	evs, _ := readFixture(t, "adversarial.jsonl")
	hostile := 0
	for _, e := range evs {
		for _, f := range []string{e.Route, e.Title, e.Detail, e.Tool, e.Agent} {
			if strings.ContainsFunc(f, sanitize.IsUnsafe) {
				hostile++
			}
			out := sanitize.Line(f)
			if strings.ContainsFunc(out, sanitize.IsUnsafe) || strings.ContainsAny(out, "\n\t") {
				t.Fatalf("seq %d: sanitize.Line left a control in %q", e.Seq, out)
			}
		}
	}
	if hostile < 8 {
		t.Fatalf("only %d hostile fields; the fixture lost its payloads", hostile)
	}
	// The lone-surrogate escape decodes to U+FFFD, not to invalid UTF-8.
	var gap Event
	for _, e := range evs {
		if e.Kind == EventGap {
			gap = e
		}
	}
	if !strings.Contains(gap.Detail, "\uFFFD") {
		t.Fatalf("lone surrogate not replaced: %q", gap.Detail)
	}
}

func TestReadJSONLTruncatedLastLine(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "truncated.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := ReadJSONL(bytes.NewReader(data))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("err = %v, want ErrTruncated", err)
	}
	var le *LineError
	if !errors.As(err, &le) || le.Line != 13 {
		t.Fatalf("err = %v, want a LineError on line 13", err)
	}
	if len(evs) != 12 {
		t.Fatalf("got %d events before the truncated line, want 12", len(evs))
	}
}

func TestReader(t *testing.T) {
	line := func(seq int) string {
		return `{"seq":` + string(rune('0'+seq)) + `,"time":"2026-12-12T15:30:00Z","kind":"gap"}`
	}
	tests := []struct {
		name    string
		in      string
		n       int
		wantErr error // nil, ErrTruncated, ErrLineTooLong, or errAnyJSON
	}{
		{"empty", "", 0, nil},
		{"one complete", line(1) + "\n", 1, nil},
		{"last line without newline parses", line(1) + "\n" + line(2), 2, nil},
		{"blank lines and crlf", "\n" + line(1) + "\r\n\r\n" + line(2) + "\r\n\n", 2, nil},
		{"truncated tail", line(1) + "\n" + `{"seq":2,"ti`, 1, ErrTruncated},
		{"malformed middle", line(1) + "\n{not json}\n" + line(3) + "\n", 1, errAnyJSON},
		{"trailing garbage", line(1) + "{}\n", 0, errAnyJSON},
		{"null line", line(1) + "\nnull\n", 1, ErrNotObject},
		{"array line", "[]\n", 0, ErrNotObject},
		{"string line", "\"seq\"\n", 0, ErrNotObject},
		{"number line", "  42\r\n", 0, ErrNotObject},
		{"unknown fields and kinds kept", `{"seq":1,"kind":"future_kind","novel":true}` + "\n", 1, nil},
		{"invalid utf-8 bytes", "{\"seq\":1,\"kind\":\"gap\",\"detail\":\"a\xffb\"}\n", 1, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			evs, err := ReadJSONL(strings.NewReader(tt.in))
			if len(evs) != tt.n {
				t.Fatalf("got %d events, want %d (err %v)", len(evs), tt.n, err)
			}
			switch {
			case tt.wantErr == nil && err != nil:
				t.Fatalf("unexpected error %v", err)
			case tt.wantErr == errAnyJSON:
				var le *LineError
				var se *json.SyntaxError
				if !errors.As(err, &le) || !errors.As(err, &se) {
					t.Fatalf("err = %v, want a LineError wrapping a JSON syntax error", err)
				}
			case tt.wantErr != nil && !errors.Is(err, tt.wantErr):
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
	evs, _ := ReadJSONL(strings.NewReader("{\"seq\":1,\"kind\":\"gap\",\"detail\":\"a\xffb\"}\n"))
	if evs[0].Detail != "a\uFFFDb" {
		t.Fatalf("invalid UTF-8 decoded as %q", evs[0].Detail)
	}
}

var errAnyJSON = errors.New("any JSON error")

func TestReaderLineCap(t *testing.T) {
	long := `{"seq":1,"kind":"gap","detail":"` + strings.Repeat("x", 300) + `"}`
	in := `{"seq":1,"kind":"gap"}` + "\n" + long + "\n" + `{"seq":3,"kind":"gap"}` + "\n"
	r := NewReaderSize(strings.NewReader(in), 128)
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	_, err := r.Next()
	var le *LineError
	if !errors.Is(err, ErrLineTooLong) || !errors.As(err, &le) || le.Line != 2 {
		t.Fatalf("err = %v, want ErrLineTooLong on line 2", err)
	}
	if _, err2 := r.Next(); err2 != err { // sticky: the same error value
		t.Fatalf("error not sticky: %v", err2)
	}

	// A line of exactly the cap is accepted.
	exact := `{"seq":1,"kind":"gap","detail":"` + strings.Repeat("y", 100) + `"}`
	r = NewReaderSize(strings.NewReader(exact+"\n"), len(exact))
	if _, err := r.Next(); err != nil {
		t.Fatalf("line at the cap rejected: %v", err)
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("want io.EOF, got %v", err)
	}

	// The CR of a CRLF does not count toward the cap, even when the CR ends
	// one internal 4096-byte read and the LF starts the next.
	prefix, suffix := `{"seq":1,"kind":"gap","detail":"`, `"}`
	edge := prefix + strings.Repeat("w", 4095-len(prefix)-len(suffix)) + suffix
	r = NewReaderSize(strings.NewReader(edge+"\r\n"), len(edge))
	if _, err := r.Next(); err != nil {
		t.Fatalf("CRLF line at the cap, split across reads, rejected: %v", err)
	}
	r = NewReaderSize(strings.NewReader(exact+"\r\n"), len(exact))
	if _, err := r.Next(); err != nil {
		t.Fatalf("CRLF line at the cap rejected: %v", err)
	}
	r = NewReaderSize(strings.NewReader(exact+"x\r\n"), len(exact))
	if _, err := r.Next(); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("line one over the cap: err = %v, want ErrLineTooLong", err)
	}

	// The default cap rejects a multi-megabyte line without buffering it all.
	huge := strings.Repeat("z", 4<<20)
	_, err = ReadJSONL(strings.NewReader(huge))
	if !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("huge line: err = %v, want ErrLineTooLong", err)
	}
}
