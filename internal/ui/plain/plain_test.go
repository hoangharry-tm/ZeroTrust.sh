package plain

import (
	"bytes"
	"errors"
	"flag"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// fixtureDir holds the shared synthetic events.jsonl fixtures.
const fixtureDir = "../events/testdata"

func loadFixture(t *testing.T, name string) []events.Event {
	t.Helper()
	f, err := os.Open(filepath.Join(fixtureDir, name+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	evs, err := events.ReadJSONL(f)
	if err != nil && !errors.Is(err, events.ErrTruncated) {
		t.Fatalf("%s: %v", name, err)
	}
	if len(evs) == 0 {
		t.Fatalf("%s: no events", name)
	}
	return evs
}

func render(evs []events.Event, color bool) string {
	var buf bytes.Buffer
	r := New(&buf, color)
	for _, e := range evs {
		r.Handle(e)
	}
	r.Close()
	return buf.String()
}

// visibleESC makes colour goldens reviewable: the repository stores no raw
// ESC bytes, only the two-character marker \e.
func visibleESC(s string) string { return strings.ReplaceAll(s, "\x1b", `\e`) }

func TestGolden(t *testing.T) {
	for _, name := range []string{"vulnapp-full", "partial-failed", "adversarial", "truncated", "stalled-agent"} {
		for _, color := range []bool{false, true} {
			golden := name + ".golden"
			if color {
				golden = name + ".color.golden"
			}
			t.Run(golden, func(t *testing.T) {
				got := visibleESC(render(loadFixture(t, name), color))
				path := filepath.Join("testdata", golden)
				if *update {
					if err := os.MkdirAll("testdata", 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run go test ./internal/ui/plain -update)", err)
				}
				if got != string(want) {
					t.Errorf("output differs from %s (rerun with -update to accept):\n--- got\n%s\n--- want\n%s", path, got, want)
				}
			})
		}
	}
}

// ownSGR matches the colour sequences the renderer itself writes.
var ownSGR = regexp.MustCompile("\x1b\\[[0-9;]*m")

// TestAdversarialNoControlBytes renders the injection fixture and checks that
// nothing but a newline (and, with colour on, the renderer's own SGR codes)
// reaches the terminal.
func TestAdversarialNoControlBytes(t *testing.T) {
	evs := loadFixture(t, "adversarial")
	for _, color := range []bool{false, true} {
		out := render(evs, color)
		if !color && strings.ContainsRune(out, 0x1b) {
			t.Errorf("colour off: output contains ESC")
		}
		stripped := ownSGR.ReplaceAllString(out, "")
		for i, r := range stripped {
			if r == '\n' {
				continue
			}
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || sanitize.IsUnsafe(r) {
				t.Fatalf("color=%v: unsafe rune %U at byte %d in %q", color, r, i, stripped)
			}
		}
	}
}

// TestVerdictColumnCarriesMeaning: the verdict word, not colour, says what
// happened, and an agent-written title claiming [CONFIRMED] cannot move into
// the verdict column.
func TestVerdictColumnCarriesMeaning(t *testing.T) {
	out := render(loadFixture(t, "adversarial"), false)
	var verdictLine string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "UNCONFIRMED") {
			verdictLine = l
		}
	}
	if verdictLine == "" {
		t.Fatalf("no UNCONFIRMED line in:\n%s", out)
	}
	col := verdictColumn(verdictLine)
	if col != "UNCONFIRMED  " {
		t.Errorf("verdict column = %q, want the fixed-width word UNCONFIRMED", col)
	}

	full := render(loadFixture(t, "vulnapp-full"), false)
	for _, w := range []string{"CONFIRMED    ", "UNCONFIRMED  ", "ERROR        ", "NOT EVALUATED"} {
		found := false
		for _, l := range strings.Split(full, "\n") {
			if verdictColumn(l) == w {
				found = true
			}
		}
		if !found {
			t.Errorf("no line with verdict column %q", w)
		}
	}
}

// verdictColumn is the fixed-width word column: after the 7-char elapsed
// time, two spaces, the 8-char stage and two spaces.
func verdictColumn(l string) string {
	const off = 7 + 2 + stageWidth + 2
	if len(l) < off+13 {
		return ""
	}
	return l[off : off+13]
}

func TestBudgetLineRateLimited(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	tick := func(at time.Duration, usd float64) events.Event {
		return events.Event{Time: t0.Add(at), Kind: events.EventBudgetTick, Stage: "attack",
			Usage: &events.Usage{USD: usd, LLMCalls: int64(at / time.Second), BudgetUSD: 2}}
	}
	evs := []events.Event{{Time: t0, Kind: events.EventStageStarted, Stage: "attack"}}
	for i := 1; i <= 300; i++ { // a tick a second for five minutes
		evs = append(evs, tick(time.Duration(i)*time.Second, float64(i)/1000))
	}
	evs = append(evs,
		events.Event{Time: t0.Add(301 * time.Second), Kind: events.EventStageEnded, Stage: "attack", Status: "complete"},
		events.Event{Time: t0.Add(302 * time.Second), Kind: events.EventStageStarted, Stage: "confirm"},
		tick(303*time.Second, 0.5), // a short stage: no line of its own
		events.Event{Time: t0.Add(304 * time.Second), Kind: events.EventStageEnded, Stage: "confirm", Status: "complete"},
	)
	out := render(evs, false)
	var budget []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "budget") {
			budget = append(budget, l)
		}
	}
	if len(budget) != 2 {
		t.Fatalf("budget lines = %d, want one for the attack stage plus the final:\n%s", len(budget), out)
	}
	if !strings.Contains(budget[0], "$0.0600 of $2.00") {
		t.Errorf("stage budget line = %q, want the tick one interval in", budget[0])
	}
	if !strings.Contains(budget[1], "final") || !strings.Contains(budget[1], "$0.5000") {
		t.Errorf("final budget line = %q, want the latest usage", budget[1])
	}
}

func TestNoUsageNoBudgetLine(t *testing.T) {
	out := render([]events.Event{{Kind: events.EventStageStarted, Stage: "sandbox"}}, false)
	if strings.Contains(out, "budget") {
		t.Errorf("no usage was reported, yet: %q", out)
	}
}

func TestUnknownKindsAndVerdicts(t *testing.T) {
	out := render([]events.Event{
		{Kind: "future_kind", Detail: "x"},
		{Kind: events.EventToolCalled, Tool: "read_code"},
	}, false)
	// A tool call is not shown; an unknown kind is not shown either, but
	// counted on the shared note at Close, as the TUI and report.html count it.
	if want := "                   note           1 event(s) of an unknown kind not shown\n"; out != want {
		t.Errorf("got %q, want only the unknown-kind note", out)
	}

	// Only the four exact lowercase values are known. Near misses must not
	// print as a known word, in particular not as CONFIRMED.
	for _, v := range []string{
		"Confirmed", "CONFIRMED", "confirmed ", " confirmed", "confirmed\x1b[0m",
		"\x1b[31mconfirmed", "confirmed\u200b", "Unconfirmed", "Error", "not evaluated",
		"not_evaluated\n", "maybe", "",
	} {
		for _, color := range []bool{false, true} {
			out := render([]events.Event{{Kind: events.EventOracleVerdict, Stage: "confirm", Verdict: v, Class: "xss", Oracle: "browser"}}, color)
			plain := ownSGR.ReplaceAllString(out, "")
			if strings.Count(plain, "\n") != 1 {
				t.Fatalf("%q: want one line, got %q", v, plain)
			}
			if col := verdictColumn(plain); col != "UNKNOWN      " {
				t.Errorf("%q (color=%v): verdict column = %q, want UNKNOWN", v, color, col)
			}
			// The quoted raw value may spell anything; the rest may not.
			outside := plain
			if i := strings.Index(plain, "verdict="); i >= 0 {
				outside = plain[:i]
			}
			for _, known := range []string{"CONFIRMED", "UNCONFIRMED", "ERROR", "NOT EVALUATED"} {
				if strings.Contains(outside, known) {
					t.Errorf("%q (color=%v): output contains the known word %s: %q", v, color, known, plain)
				}
			}
			if !strings.Contains(plain, "verdict=") {
				t.Errorf("%q: the raw value must follow the column: %q", v, plain)
			}
			if color && !strings.Contains(out, "\x1b[90mUNKNOWN") {
				t.Errorf("%q: UNKNOWN must be drawn faint: %q", v, out)
			}
		}
	}
}

// TestFixedColumnsCannotShift: crafted stage, status, class and oracle
// values (long, wide, escape-laden) keep every column where it belongs.
// The stage column is printable ASCII, with one documented exception: the
// "—" (U+2014) of a stage line that names no stage, which matches the TUI
// and report.html. It is one rune wide here; a terminal that draws East
// Asian ambiguous-width runes wide shifts that line by one column.
func TestFixedColumnsCannotShift(t *testing.T) {
	long := strings.Repeat("W", 50)
	evs := []events.Event{
		{Kind: events.EventStageStarted},
		{Kind: events.EventStageStarted, Stage: long},
		{Kind: events.EventStageEnded, Stage: "\x1b[2J日本語の段階", Status: long},
		{Kind: events.EventOracleVerdict, Stage: "confirm", Verdict: "confirmed", Class: long, Oracle: "全角オラクル名前"},
		{Kind: events.EventCandidateSubmitted, Stage: "attack", Class: "\u202exss"},
	}
	out := render(evs, false)
	dashes := 0
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		// elapsed(7) + 2 + stage(8) + 2 + word(13) + 2 + class(10) + 2 + oracle(7)
		r := []rune(l)
		if len(r) < 7+2+8+2+1 {
			t.Fatalf("short line %q", l)
		}
		if string(r[7:9]) != "  " || string(r[17:19]) != "  " {
			t.Errorf("stage column shifted: %q", l)
		}
		if string(r[9:17]) == "—       " {
			dashes++
			// The word column starts at rune 19 ("   0:00  —         started"),
			// so a dash padded one column too wide pushes a space into it.
			if len(r) <= 19 || r[19] == ' ' {
				t.Errorf("word column shifted after the —: %q", l)
			}
			continue // the documented exception
		}
		for _, c := range r[9:17] {
			if c > 0x7e {
				t.Errorf("non-ASCII in the stage column: %q", l)
			}
		}
		if strings.Contains(l, "CONFIRMED") {
			if len(r) != 53 || string(r[32:34]) != "  " || string(r[44:46]) != "  " {
				t.Errorf("class/oracle columns shifted: %q", l)
			}
		}
	}
	if dashes != 1 {
		t.Errorf("%d stage lines show the unnamed stage's —, want 1:\n%s", dashes, out)
	}
}

func TestCloseIdempotentAndFinal(t *testing.T) {
	var buf bytes.Buffer
	r := New(&buf, false)
	r.Handle(events.Event{Kind: events.EventBudgetTick, Usage: &events.Usage{USD: 0.1}})
	r.Close()
	r.Close()
	r.Handle(events.Event{Kind: events.EventStageStarted, Stage: "recon"})
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Errorf("want exactly the final budget line, got %q", buf.String())
	}
}

func TestSubscribedToBus(t *testing.T) {
	var buf bytes.Buffer
	r := New(&buf, false)
	bus := events.NewBus(0)
	sub := bus.Subscribe(r.Handle)
	for _, e := range loadFixture(t, "partial-failed") {
		bus.Emit(e)
	}
	bus.Close()
	select {
	case <-sub.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber did not drain")
	}
	r.Close()
	if !strings.Contains(buf.String(), "failed") || !strings.Contains(buf.String(), "ERROR") {
		t.Errorf("bus output incomplete:\n%s", buf.String())
	}
}

func TestFmtElapsed(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                "0:00",
		-time.Second:     "0:00",
		59 * time.Second: "0:59",
		61 * time.Second: "1:01",
		time.Hour + 2*time.Minute + 3*time.Second: "1:02:03",
	} {
		if got := fmtElapsed(d); got != want {
			t.Errorf("fmtElapsed(%v) = %q, want %q", d, got, want)
		}
	}
}

// A renderer told its stream is incomplete never calls its closing budget
// line final.
func TestIncompleteBudgetIsNotFinal(t *testing.T) {
	var buf bytes.Buffer
	r := New(&buf, false)
	r.Handle(events.Event{Kind: events.EventBudgetTick, Usage: &events.Usage{USD: 0.1}})
	r.Incomplete()
	r.Close()
	if out := buf.String(); strings.Contains(out, "final") || !strings.Contains(out, "last") || !strings.Contains(out, "$0.1000") {
		t.Errorf("budget line for an incomplete stream = %q, want \"last\", never \"final\"", out)
	}
}

// Absurd usage figures print bounded and marked invalid, never as hundreds
// of digits or as a plausible number.
func TestAbsurdUsageIsInvalid(t *testing.T) {
	for _, u := range []events.Usage{
		{USD: -1e308}, {USD: 1e308}, {USD: math.NaN()}, {USD: math.Inf(1)}, {USD: math.Inf(-1)}, {USD: -0.01},
		{USD: 0.5, BudgetUSD: math.NaN()}, {USD: 0.5, BudgetUSD: -2}, {USD: 0.5, BudgetUSD: math.Inf(1)},
		{USD: 0.5, LLMCalls: -1}, {USD: 0.5, PromptTokens: math.MinInt64}, {USD: 0.5, OutputTokens: -7},
	} {
		got := usageText(u)
		if !strings.Contains(got, "invalid") {
			t.Errorf("usageText(%+v) = %q, want it marked invalid", u, got)
		}
		if len(got) > 120 {
			t.Errorf("usageText(%+v) is %d bytes: %q", u, len(got), got)
		}
		for _, bad := range []string{"NaN", "Inf", "-"} {
			if strings.Contains(got, bad) {
				t.Errorf("usageText(%+v) = %q contains %q", u, got, bad)
			}
		}
	}
	if got := usageText(events.Usage{USD: 0.0359, BudgetUSD: 2, LLMCalls: 22, PromptTokens: 161639, OutputTokens: 5973}); got != "$0.0359 of $2.00 (estimated from configured prices)  LLM calls 22  tokens 161639 in, 5973 out" {
		t.Errorf("a sane usage changed format: %q", got)
	}
	// Above zero but under what four decimals show: never "$0.0000".
	if got := usageText(events.Usage{USD: 0.00004, BudgetUSD: 0.25}); !strings.HasPrefix(got, "<$0.0001 of $0.2500 (estimated") {
		t.Errorf("a tiny estimate reads %q", got)
	}
}

// A notice is one line: no time, no stage, the word in the verdict column,
// both parts sanitised; after Close it writes nothing.
func TestNotice(t *testing.T) {
	var buf bytes.Buffer
	r := New(&buf, false)
	r.Notice("tui", "stopped\x1b[2J; see events.jsonl")
	want := strings.Repeat(" ", 7+2+stageWidth+2) + pad("tui", 13) + "  stopped"
	got := buf.String()
	if !strings.HasPrefix(got, want) || strings.ContainsRune(got, 0x1b) || strings.Count(got, "\n") != 1 {
		t.Errorf("notice = %q, want prefix %q, no ESC, one line", got, want)
	}
	if !strings.HasSuffix(got, "; see events.jsonl\n") {
		t.Errorf("notice = %q lost its text", got)
	}
	r.Close()
	buf.Reset()
	r.Notice("tui", "late")
	if buf.Len() != 0 {
		t.Errorf("notice after Close wrote %q", buf.String())
	}
}

// A stage status other than the engine's three words is shown quoted and
// lowercased in the column, so one that imitates a known word cannot pass
// for it, nor one that spells a verdict for that verdict.
func TestUnknownStageStatusIsQuoted(t *testing.T) {
	for status, want := range map[string]string{
		"complete": "complete\n", "partial": "partial\n", "failed": "failed\n",
		"complete\x1b[0m": `"complete\x1~`, "complete ": `"complete "`, "Complete": `"complete"`, "": `""`,
		"CONFIRMED": `"confirmed"`,
	} {
		var buf bytes.Buffer
		r := New(&buf, false)
		r.Handle(events.Event{Kind: events.EventStageEnded, Stage: "recon", Status: status})
		if got := buf.String(); !strings.Contains(got, "  "+want) {
			t.Errorf("status %q: line %q lacks %q", status, got, want)
		}
	}
}
