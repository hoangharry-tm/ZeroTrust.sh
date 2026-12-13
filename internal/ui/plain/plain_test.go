package plain

import (
	"bytes"
	"errors"
	"flag"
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
	for _, name := range []string{"vulnapp-full", "partial-failed", "adversarial", "truncated"} {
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
		{Kind: events.EventOracleVerdict, Stage: "confirm", Verdict: "maybe\x1b[31m"},
	}, false)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("lines = %q, want only the verdict", lines)
	}
	if strings.Contains(out, "CONFIRMED") || !strings.Contains(out, "MAYBE") {
		t.Errorf("an unknown verdict must show as itself, never as a known word: %q", out)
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
