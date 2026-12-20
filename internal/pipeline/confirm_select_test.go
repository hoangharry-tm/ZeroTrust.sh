package pipeline

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
)

// signalOracle is a fake oracle that, like the real ones, decides from the PoC's
// own effect and never from the candidate's class: it confirms only when
// effect(poc) holds (standing in for "the planted canary surfaced", "the
// callback fired"). It records the order of every Confirm in events.
type signalOracle struct {
	kind   core.OracleKind
	effect func(core.PoC) bool
	err    error
	events *[]string
	calls  int
}

func (o *signalOracle) Kind() core.OracleKind { return o.kind }
func (o *signalOracle) Seed(context.Context, core.Harness) ([]core.Canary, error) {
	return nil, nil
}
func (o *signalOracle) Confirm(_ context.Context, _ core.Harness, poc core.PoC) (core.Confirmation, error) {
	o.calls++
	if o.events != nil {
		*o.events = append(*o.events, string(o.kind))
	}
	if o.err != nil {
		return core.Confirmation{}, o.err
	}
	if o.effect != nil && o.effect(poc) {
		return core.Confirmation{
			Verdict:  core.VerdictConfirmed,
			Evidence: []core.Evidence{{Kind: o.kind, Description: "fake " + string(o.kind) + " signal"}},
		}, nil
	}
	return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
}

// readsPlantedFile stands in for the canary surfacing in a response: it is true
// only for the path-traversal PoC, whatever class the candidate is labelled.
func readsPlantedFile(poc core.PoC) bool {
	return len(poc.Requests) > 0 && strings.Contains(poc.Requests[0].URL, "../../etc/zt_canary")
}

// traversalCandidate is a path traversal that reads the seeded canary but was
// recorded under the submitting specialist's class (ssrf), because the agent's
// own label ("Path Traversal") is not canonical.
func traversalCandidate(class core.VulnClass) core.Finding {
	c := candidate(class, "path traversal read of the canary file")
	c.PoC.Requests = []core.HTTPRequest{{Method: "GET", URL: "/read?file=../../etc/zt_canary"}}
	c.PoC.Expect = []string{"seeded-canary-token"}
	return c
}

// TestConfirmEvidenceSelectsCanaryForMislabelledClass is the regression for the
// misroute: an ssrf-labelled candidate whose PoC reads the seeded canary was
// scored unconfirmed because the ssrf module lists only {oob, replay}.
func TestConfirmEvidenceSelectsCanaryForMislabelledClass(t *testing.T) {
	// The precondition that made the bug: the ssrf module never names canary.
	m, ok := agent.DefaultRegistry().Module(core.ClassSSRF)
	if !ok || slices.Contains(m.OracleKinds(), core.OracleCanary) {
		t.Fatalf("test premise broken: ssrf module kinds = %v", m.OracleKinds())
	}

	oob := &signalOracle{kind: core.OracleOOB} // no callback fired
	canary := &signalOracle{kind: core.OracleCanary, effect: readsPlantedFile}
	confirmed, unconfirmed, status, detail := confirmCandidates(
		context.Background(), newFakeHarness(),
		Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleOOB: oob, core.OracleCanary: canary}},
		nil, []core.Finding{traversalCandidate(core.ClassSSRF)},
	)
	if len(confirmed) != 1 || len(unconfirmed) != 0 {
		t.Fatalf("confirmed=%d unconfirmed=%+v, want the candidate confirmed via the canary oracle", len(confirmed), unconfirmed)
	}
	if oob.calls != 1 || canary.calls != 1 {
		t.Errorf("oob calls=%d canary calls=%d, want the class's own oob oracle tried first, then canary", oob.calls, canary.calls)
	}
	ev := confirmed[0].Confirmation.Evidence
	if len(ev) == 0 || ev[0].Kind != core.OracleCanary {
		t.Errorf("evidence = %+v, want the canary oracle's", ev)
	}
	if status != core.StatusComplete || detail != "" {
		t.Errorf("confirm stage = %s %q, want complete", status, detail)
	}
}

// TestConfirmEvidenceSelectionIsFRRSafe: the same extra oracles run on a
// candidate whose PoC carries none of their signals, and none confirms it. A
// benign PoC mislabelled or not, with or without Expect/Victim, stays refuted.
func TestConfirmEvidenceSelectionIsFRRSafe(t *testing.T) {
	benign := candidate(core.ClassSSRF, "benign fetch")
	benign.PoC.Expect = []string{"seeded-canary-token"} // an agent's claim, not a signal
	victim := core.HTTPRequest{Method: "GET", URL: "/page"}
	benign.PoC.Victim = &victim

	oob := &signalOracle{kind: core.OracleOOB}
	canary := &signalOracle{kind: core.OracleCanary, effect: readsPlantedFile}
	browser := &signalOracle{kind: core.OracleBrowser}
	confirmed, unconfirmed, _, _ := confirmCandidates(
		context.Background(), newFakeHarness(),
		Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleOOB: oob, core.OracleCanary: canary, core.OracleBrowser: browser}},
		nil, []core.Finding{benign},
	)
	got, notes := verdictOf(t, confirmed, unconfirmed)
	if got != report.VerdictUnconfirmed {
		t.Fatalf("verdict = %q (notes %q), want unconfirmed: no oracle saw its own signal", got, notes)
	}
	if oob.calls != 1 || canary.calls != 1 || browser.calls != 1 {
		t.Errorf("calls oob=%d canary=%d browser=%d, want each oracle to have run once and refuted", oob.calls, canary.calls, browser.calls)
	}
}

// TestConfirmEvidenceOrderIsDeterministic: the class's own kinds run first in
// module order, then the evidence-selected kinds in the fixed order canary, oob,
// browser, so the oracle set and the winning verdict never depend on map order.
func TestConfirmEvidenceOrderIsDeterministic(t *testing.T) {
	for range 20 {
		var events []string
		mk := func(k core.OracleKind) core.Oracle { return &signalOracle{kind: k, events: &events} }
		cand := candidate(core.ClassSSRF, "ssrf with everything")
		victim := core.HTTPRequest{Method: "GET", URL: "/page"}
		cand.PoC.Victim = &victim
		cand.PoC.Expect = []string{"tok"}
		_, _, _, _ = confirmCandidates(
			context.Background(), newFakeHarness(),
			Oracles{Confirmers: map[core.OracleKind]core.Oracle{
				core.OracleBrowser: mk(core.OracleBrowser), core.OracleOOB: mk(core.OracleOOB), core.OracleCanary: mk(core.OracleCanary),
			}},
			nil, []core.Finding{cand},
		)
		if want := []string{"oob", "canary", "browser"}; !slices.Equal(events, want) {
			t.Fatalf("oracle order = %v, want %v", events, want)
		}
	}
}

// TestConfirmEvidenceSelectionIsAdditive: a candidate its own class's oracle
// confirms is confirmed exactly as before, and no extra oracle runs.
func TestConfirmEvidenceSelectionIsAdditive(t *testing.T) {
	canary := &signalOracle{kind: core.OracleCanary, effect: func(core.PoC) bool { return true }}
	oob := &signalOracle{kind: core.OracleOOB}
	browser := &signalOracle{kind: core.OracleBrowser}
	confirmed, unconfirmed, _, _ := confirmCandidates(
		context.Background(), newFakeHarness(),
		Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: canary, core.OracleOOB: oob, core.OracleBrowser: browser}},
		nil, []core.Finding{candidate(core.ClassAuthz, "idor")}, // authz: {canary, replay}
	)
	if len(confirmed) != 1 || len(unconfirmed) != 0 {
		t.Fatalf("confirmed=%d unconfirmed=%d, want the authz candidate confirmed by its own canary oracle", len(confirmed), len(unconfirmed))
	}
	if oob.calls != 0 || browser.calls != 0 {
		t.Errorf("extra oracles ran after the class's own oracle confirmed: oob=%d browser=%d", oob.calls, browser.calls)
	}
}

// TestConfirmEvidenceSelectionKeepsVerdictSemantics: supplementary oracles never
// turn a candidate no applicable oracle evaluated into a refutation, and an
// infrastructure error from one is not swallowed.
func TestConfirmEvidenceSelectionKeepsVerdictSemantics(t *testing.T) {
	t.Run("not_evaluated stays not_evaluated", func(t *testing.T) {
		// ssrf's own oob oracle is not wired; a canary oracle that ran and saw
		// nothing refutes only the canary hypothesis, not the ssrf one.
		canary := &signalOracle{kind: core.OracleCanary}
		confirmed, unconfirmed, _, _ := confirmCandidates(
			context.Background(), newFakeHarness(),
			Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: canary}},
			nil, []core.Finding{candidate(core.ClassSSRF, "ssrf")},
		)
		got, notes := verdictOf(t, confirmed, unconfirmed)
		if got != report.VerdictNotEvaluated {
			t.Errorf("verdict = %q (notes %q), want not_evaluated", got, notes)
		}
		if canary.calls != 1 {
			t.Errorf("canary calls = %d, want 1", canary.calls)
		}
	})
	t.Run("supplementary infrastructure error is an error verdict", func(t *testing.T) {
		oob := &signalOracle{kind: core.OracleOOB}
		canary := &signalOracle{kind: core.OracleCanary, err: errors.New("plant failed")}
		confirmed, unconfirmed, _, _ := confirmCandidates(
			context.Background(), newFakeHarness(),
			Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleOOB: oob, core.OracleCanary: canary}},
			nil, []core.Finding{candidate(core.ClassSSRF, "ssrf")},
		)
		got, notes := verdictOf(t, confirmed, unconfirmed)
		if got != report.VerdictError {
			t.Errorf("verdict = %q (notes %q), want error", got, notes)
		}
	})
	t.Run("disabled supplementary kind is not run", func(t *testing.T) {
		oob := &signalOracle{kind: core.OracleOOB}
		canary := &signalOracle{kind: core.OracleCanary, effect: readsPlantedFile}
		confirmed, unconfirmed, _, _ := confirmCandidates(
			context.Background(), newFakeHarness(),
			Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleOOB: oob, core.OracleCanary: canary}},
			map[core.OracleKind]string{core.OracleCanary: "off for this run"},
			[]core.Finding{traversalCandidate(core.ClassSSRF)},
		)
		if got, _ := verdictOf(t, confirmed, unconfirmed); got != report.VerdictUnconfirmed {
			t.Errorf("verdict = %q, want unconfirmed", got)
		}
		if canary.calls != 0 {
			t.Errorf("a disabled oracle ran %d time(s)", canary.calls)
		}
	})
}

// TestEvidenceKinds pins which extra kinds a PoC selects and in what order. Each
// gate is no stricter than the oracle's own first check, so this only decides
// whether a Reset is spent, never whether something confirms.
func TestEvidenceKinds(t *testing.T) {
	req := []core.HTTPRequest{{Method: "GET", URL: "/x"}}
	victim := &core.HTTPRequest{Method: "GET", URL: "/v"}
	cases := []struct {
		name   string
		module []core.OracleKind
		poc    core.PoC
		want   []core.OracleKind
	}{
		{"requests only", []core.OracleKind{core.OracleOOB, core.OracleReplay}, core.PoC{Requests: req}, []core.OracleKind{core.OracleCanary}},
		{"no requests", []core.OracleKind{core.OracleOOB, core.OracleReplay}, core.PoC{Victim: victim}, []core.OracleKind{core.OracleBrowser}},
		{"expect adds oob", []core.OracleKind{core.OracleBrowser, core.OracleReplay}, core.PoC{Requests: req, Expect: []string{"t"}}, []core.OracleKind{core.OracleCanary, core.OracleOOB}},
		{"all signals", []core.OracleKind{core.OracleReplay}, core.PoC{Requests: req, Expect: []string{"t"}, Victim: victim}, []core.OracleKind{core.OracleCanary, core.OracleOOB, core.OracleBrowser}},
		{"module kinds not repeated", []core.OracleKind{core.OracleCanary, core.OracleOOB, core.OracleReplay}, core.PoC{Requests: req, Expect: []string{"t"}}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidenceKinds(tc.module, tc.poc); !slices.Equal(got, tc.want) {
				t.Errorf("evidenceKinds = %v, want %v", got, tc.want)
			}
		})
	}
}
