package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/oracle"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/sandbox"
)

// clock returns a monotonically increasing clock so stage start/end times
// differ deterministically.
func clock() func() time.Time {
	var mu sync.Mutex
	t := time.Date(2026, 12, 12, 15, 30, 0, 0, time.UTC)
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t = t.Add(time.Second)
		return t
	}
}

func baseCfg(t *testing.T) Config {
	t.Helper()
	return Config{
		Target:      core.Target{SourceDir: t.TempDir()},
		ContextMode: core.ContextSourceStatic,
		Provider:    "ollama",
		Model:       "m",
		OutputRoot:  t.TempDir(),
		RunID:       "testrun-001",
		now:         clock(),
	}
}

// stageStatus returns the recorded status of a stage in the result manifest.
func stageStatus(t *testing.T, r Result, s core.Stage) core.StageStatus {
	t.Helper()
	for _, st := range r.Manifest.Stages {
		if st.Stage == s {
			return st.Status
		}
	}
	t.Fatalf("stage %s not in manifest", s)
	return ""
}

func TestEngineConfigTraceDir(t *testing.T) {
	// Off by default: no trace dir on the engine config, no path in run.json.
	cfg := baseCfg(t)
	if got := engineConfig(cfg, nil, nil, Oracles{}).TraceDir; got != "" {
		t.Errorf("TraceDir = %q, want empty when --trace is off", got)
	}
	if got := traceRecordPath(cfg); got != "" {
		t.Errorf("traceRecordPath = %q, want empty when --trace is off", got)
	}

	// On: the engine writes under runs/<id>/trace and run.json records the
	// matching relative path.
	cfg.Trace = true
	wantDir := filepath.Join(cfg.OutputRoot, cfg.RunID, "trace")
	if got := engineConfig(cfg, nil, nil, Oracles{}).TraceDir; got != wantDir {
		t.Errorf("TraceDir = %q, want %q", got, wantDir)
	}
	if got := traceRecordPath(cfg); got != "trace/"+agent.TraceFileName {
		t.Errorf("traceRecordPath = %q, want trace/%s", got, agent.TraceFileName)
	}
}

func TestRunHappyPathComplete(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{verdict: core.VerdictConfirmed}}}}},
		attackRes: agent.Result{
			Findings: []core.Finding{candidate(core.ClassInjection, "sqli")},
			Usage:    agent.Usage{LLMCalls: 3, PromptTokens: 100, OutputTokens: 20, USD: 0.01},
		},
		meta: Meta{EntryService: "web", EntryPort: 8000, BaseURL: "http://zt-target:8080"},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if res.Overall != core.StatusComplete {
		t.Fatalf("overall = %s, want complete", res.Overall)
	}
	if res.ExitCode() != 0 {
		t.Errorf("exit = %d, want 0", res.ExitCode())
	}
	if len(res.Confirmed) != 1 {
		t.Fatalf("confirmed = %d, want 1", len(res.Confirmed))
	}
	if res.Confirmed[0].ID != "testrun-001-001" {
		t.Errorf("finding ID = %q, want run-unique", res.Confirmed[0].ID)
	}
	if rt.teardownCalls == 0 {
		t.Error("teardown not called")
	}
	// run dir written.
	if _, err := os.Stat(filepath.Join(res.Dir, "run.json")); err != nil {
		t.Errorf("run.json not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(res.Dir, "findings.sarif")); err != nil {
		t.Errorf("findings.sarif not written: %v", err)
	}
}

func TestRunBootFailure(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{bootErr: errors.New("egress self-test failed")}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith returned error (a failed run is not a Go error): %v", err)
	}
	if res.Overall != core.StatusFailed || res.ExitCode() != 1 {
		t.Errorf("overall=%s exit=%d, want failed/1", res.Overall, res.ExitCode())
	}
	if stageStatus(t, res, core.StageSandbox) != core.StatusFailed {
		t.Error("sandbox stage should be failed")
	}
	for _, s := range []core.Stage{core.StageRecon, core.StageOracle, core.StageAttack, core.StageConfirm} {
		if got := stageStatus(t, res, s); got != core.StatusPending {
			t.Errorf("stage %s = %s, want pending after boot failure", s, got)
		}
	}
	if rt.reconCalls != 0 || rt.attackCalls != 0 {
		t.Error("later stages must not run after boot failure")
	}
	if rt.teardownCalls == 0 {
		t.Error("teardown must run even after boot failure")
	}
	// A failed run still leaves a record.
	if _, err := os.Stat(filepath.Join(res.Dir, "run.json")); err != nil {
		t.Errorf("a failed run should still write run.json: %v", err)
	}
}

func TestRunReconGapPartial(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode, Gaps: []string{"gitleaks skipped"}},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if stageStatus(t, res, core.StageRecon) != core.StatusPartial {
		t.Error("recon with gaps should be partial")
	}
	if res.Overall != core.StatusPartial || res.ExitCode() != 2 {
		t.Errorf("overall=%s exit=%d, want partial/2", res.Overall, res.ExitCode())
	}
	if rt.attackCalls != 1 {
		t.Error("attack should still run after a partial recon")
	}
}

func TestRunNoCanariesOraclePartial(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon: core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{
			Confirmers: map[core.OracleKind]core.Oracle{},
			Partial:    true,
			Notes:      []string{"no canaries configured: canary oracle not wired"},
		},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if stageStatus(t, res, core.StageOracle) != core.StatusPartial {
		t.Error("oracle stage should be partial with no canaries")
	}
	if res.Overall != core.StatusPartial {
		t.Errorf("overall = %s, want partial", res.Overall)
	}
}

func TestRunBudgetStopAttackPartial(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{verdict: core.VerdictConfirmed}}}}},
		attackRes: agent.Result{
			Findings: []core.Finding{candidate(core.ClassInjection, "sqli")},
			Stopped:  "budget",
		},
		attackErr: agent.ErrBudgetExceeded,
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if stageStatus(t, res, core.StageAttack) != core.StatusPartial {
		t.Error("attack should be partial on a budget stop")
	}
	// Confirmation still runs on what was collected.
	if rt.stopAttackerCalls != 1 {
		t.Error("confirm stage must stop the attacker")
	}
	if len(res.Confirmed) != 1 {
		t.Errorf("confirmed = %d; confirmation should still run on collected candidates", len(res.Confirmed))
	}
	if res.Overall != core.StatusPartial || res.ExitCode() != 2 {
		t.Errorf("overall=%s exit=%d, want partial/2", res.Overall, res.ExitCode())
	}
}

// TestRunContentlessResponseStopAttackPartial is the pipeline half of the
// context-exhaustion fix: when the engine reports ErrContentlessResponse (one
// agent ended on a response with no text and no tool call), the attack is a
// soft failure. Confirmation still runs on the candidates collected before the
// contentless turn, the gap the engine recorded surfaces in run.json, and the
// run is partial — never failed, which would discard every candidate.
func TestRunContentlessResponseStopAttackPartial(t *testing.T) {
	cfg := baseCfg(t)
	const gap = "exploit-ssrf-0: the model returned a contentless response (no text, no tool call)"
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{verdict: core.VerdictConfirmed}}}}},
		attackRes: agent.Result{
			Findings: []core.Finding{candidate(core.ClassInjection, "sqli")},
			Stopped:  "contentless_response",
			Gaps:     []string{gap},
		},
		attackErr: agent.ErrContentlessResponse,
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if stageStatus(t, res, core.StageAttack) != core.StatusPartial {
		t.Error("attack should be partial on a contentless-response stop, not failed")
	}
	// Confirmation still runs on what was collected before the contentless turn.
	if rt.stopAttackerCalls != 1 {
		t.Error("confirm stage must stop the attacker and run")
	}
	if len(res.Confirmed) != 1 {
		t.Errorf("confirmed = %d; confirmation should still run on the collected candidate", len(res.Confirmed))
	}
	if res.Overall != core.StatusPartial || res.ExitCode() != 2 {
		t.Errorf("overall=%s exit=%d, want partial/2", res.Overall, res.ExitCode())
	}
	// The gap the engine recorded reaches the run's own output.
	var rec struct {
		AttackGaps []string `json:"attack_gaps"`
	}
	readRunJSON(t, res, &rec)
	found := false
	for _, g := range rec.AttackGaps {
		if strings.Contains(g, "contentless response") {
			found = true
		}
	}
	if !found {
		t.Errorf("run.json attack_gaps = %v, want the contentless-response gap", rec.AttackGaps)
	}
}

func TestRunAttackTimeoutPartial(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon:     core.ContextPack{Mode: cfg.ContextMode},
		oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
		attackErr: context.DeadlineExceeded,
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if stageStatus(t, res, core.StageAttack) != core.StatusPartial {
		t.Error("attack should be partial on timeout")
	}
	if stageStatus(t, res, core.StageConfirm) != core.StatusComplete {
		t.Error("confirm should still run after an attack timeout")
	}
}

// TestRunZeroAttackTrafficIsPartial is the fail-loud guard for a run whose
// attack phase crossed nothing to the target. The signal is the proxied-request
// count at end-of-attack (ground truth), not the candidate count: a clean
// finish with zero proxy traffic means the attacker never acted, so the attack
// stage is downgraded to partial and a gap records why. A finish that sent
// probes stays complete, even with zero findings.
func TestRunZeroAttackTrafficIsPartial(t *testing.T) {
	gapSent := func(gaps []string) bool {
		return slices.ContainsFunc(gaps, func(g string) bool {
			return strings.Contains(g, "zero proxied target requests")
		})
	}

	t.Run("zero traffic downgrades a clean attack and records the gap", func(t *testing.T) {
		cfg := baseCfg(t)
		h := newFakeHarness()
		h.proxyEntries = nil // the attack sent the target nothing
		rt := &fakeRuntime{
			recon:     core.ContextPack{Mode: cfg.ContextMode},
			harness:   h,
			oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
			attackRes: agent.Result{}, // clean finish, no candidates
		}
		res, err := runWith(context.Background(), cfg, rt)
		if err != nil {
			t.Fatalf("runWith: %v", err)
		}
		if got := stageStatus(t, res, core.StageAttack); got != core.StatusPartial {
			t.Errorf("attack stage = %s, want partial on zero traffic", got)
		}
		if res.Overall != core.StatusPartial || res.ExitCode() != 2 {
			t.Errorf("overall=%s exit=%d, want partial/2", res.Overall, res.ExitCode())
		}
		if !strings.Contains(stageDetail(t, res, core.StageAttack), "zero proxied target requests") {
			t.Errorf("attack detail = %q, want the zero-traffic reason", stageDetail(t, res, core.StageAttack))
		}
		var rec struct {
			AttackGaps []string `json:"attack_gaps"`
		}
		readRunJSON(t, res, &rec)
		if !gapSent(rec.AttackGaps) {
			t.Errorf("attack_gaps = %q, want the zero-traffic gap recorded", rec.AttackGaps)
		}
		// Confirmation still runs on a (here empty) candidate set.
		if stageStatus(t, res, core.StageConfirm) != core.StatusComplete {
			t.Error("confirm should still run after a zero-traffic attack")
		}
	})

	t.Run("probes sent keep a clean attack complete with no spurious gap", func(t *testing.T) {
		cfg := baseCfg(t)
		h := newFakeHarness() // defaults to one proxy entry: the attack sent a probe
		rt := &fakeRuntime{
			recon:     core.ContextPack{Mode: cfg.ContextMode},
			harness:   h,
			oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
			attackRes: agent.Result{}, // zero findings, but traffic was sent
		}
		res, err := runWith(context.Background(), cfg, rt)
		if err != nil {
			t.Fatalf("runWith: %v", err)
		}
		if got := stageStatus(t, res, core.StageAttack); got != core.StatusComplete {
			t.Errorf("attack stage = %s, want complete when probes were sent", got)
		}
		var rec struct {
			AttackGaps []string `json:"attack_gaps"`
		}
		readRunJSON(t, res, &rec)
		if gapSent(rec.AttackGaps) {
			t.Errorf("attack_gaps = %q, want no zero-traffic gap when probes were sent", rec.AttackGaps)
		}
	})

	t.Run("a proxy-log read error leaves a clean attack alone", func(t *testing.T) {
		cfg := baseCfg(t)
		h := newFakeHarness()
		h.proxyErr = errors.New("proxy-log snapshot failed") // the end-of-attack read errors
		rt := &fakeRuntime{
			recon:     core.ContextPack{Mode: cfg.ContextMode},
			harness:   h,
			oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
			attackRes: agent.Result{}, // clean finish that would otherwise be complete
		}
		res, err := runWith(context.Background(), cfg, rt)
		if err != nil {
			t.Fatalf("runWith: %v", err)
		}
		// A read error is not evidence of zero traffic: the guard leaves the
		// stage alone rather than fabricate a gap it cannot justify. If the guard
		// dropped its ok check and flagged on a read error, this stays red.
		if got := stageStatus(t, res, core.StageAttack); got != core.StatusComplete {
			t.Errorf("attack stage = %s, want complete when the proxy-log read errors", got)
		}
		if res.Overall != core.StatusComplete || res.ExitCode() != 0 {
			t.Errorf("overall=%s exit=%d, want complete/0", res.Overall, res.ExitCode())
		}
		var rec struct {
			AttackGaps []string `json:"attack_gaps"`
		}
		readRunJSON(t, res, &rec)
		if gapSent(rec.AttackGaps) {
			t.Errorf("attack_gaps = %q, want no zero-traffic gap on a read error", rec.AttackGaps)
		}
	})

	t.Run("an attack that already stopped for a cap is not re-flagged", func(t *testing.T) {
		cfg := baseCfg(t)
		h := newFakeHarness()
		h.proxyEntries = nil // zero traffic, but the attack stopped for budget
		rt := &fakeRuntime{
			recon:     core.ContextPack{Mode: cfg.ContextMode},
			harness:   h,
			oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
			attackRes: agent.Result{Stopped: "budget"},
			attackErr: agent.ErrBudgetExceeded,
		}
		res, err := runWith(context.Background(), cfg, rt)
		if err != nil {
			t.Fatalf("runWith: %v", err)
		}
		if d := stageDetail(t, res, core.StageAttack); d != "budget exceeded" {
			t.Errorf("attack detail = %q, want the budget reason, not the zero-traffic gap", d)
		}
		var rec struct {
			AttackGaps []string `json:"attack_gaps"`
			StopReason string   `json:"stop_reason"`
		}
		readRunJSON(t, res, &rec)
		if gapSent(rec.AttackGaps) || rec.StopReason != "budget" {
			t.Errorf("gaps=%q stop_reason=%q, want a budget stop with no zero-traffic gap", rec.AttackGaps, rec.StopReason)
		}
	})
}

func TestConfirmPicksRightOracle(t *testing.T) {
	cfg := baseCfg(t)
	// injection's oracle kinds are [canary, oob, replay]; canary is unconfirmed,
	// oob confirms, so the oob oracle must be the one that wins.
	canary := &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{verdict: core.VerdictUnconfirmed}}}
	oob := &fakeOracle{kind: core.OracleOOB, steps: []oracleStep{{verdict: core.VerdictConfirmed}}}
	rt := &fakeRuntime{
		recon: core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{
			core.OracleCanary: canary,
			core.OracleOOB:    oob,
		}},
		attackRes: agent.Result{Findings: []core.Finding{candidate(core.ClassInjection, "sqli")}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if canary.calls != 1 {
		t.Errorf("canary oracle calls = %d, want 1 (tried first)", canary.calls)
	}
	if oob.calls != 1 {
		t.Errorf("oob oracle calls = %d, want 1 (confirmed)", oob.calls)
	}
	if len(res.Confirmed) != 1 || res.Confirmed[0].Confirmation.Verdict != core.VerdictConfirmed {
		t.Fatalf("expected one confirmed finding, got %+v", res.Confirmed)
	}
	// The confirming evidence should include the OOB oracle's.
	var sawOOB bool
	for _, e := range res.Confirmed[0].Confirmation.Evidence {
		if e.Kind == core.OracleOOB {
			sawOOB = true
		}
	}
	if !sawOOB {
		t.Error("confirmed finding should carry the OOB oracle's evidence")
	}
}

func TestConfirmRecordsInfraErrorPartial(t *testing.T) {
	cfg := baseCfg(t)
	// Two injection candidates; the canary oracle errors on the first and
	// confirms the second -> one infra error -> confirm partial, one confirmed.
	canary := &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{
		{err: errors.New("exec failed")},
		{verdict: core.VerdictConfirmed},
	}}
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: canary}},
		attackRes: agent.Result{Findings: []core.Finding{
			candidate(core.ClassAuthz, "idor-1"),
			candidate(core.ClassAuthz, "idor-2"),
		}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if got := stageStatus(t, res, core.StageConfirm); got != core.StatusPartial {
		t.Errorf("confirm stage = %s, want partial (one infra error)", got)
	}
	if len(res.Confirmed) != 1 {
		t.Errorf("confirmed = %d, want 1", len(res.Confirmed))
	}
	// The infra error must be recorded, not dropped: find the confirm detail.
	for _, s := range res.Manifest.Stages {
		if s.Stage == core.StageConfirm && !strings.Contains(s.Detail, "infrastructure error") {
			t.Errorf("confirm detail should record the infra error: %q", s.Detail)
		}
	}
}

func TestConfirmAllErroredFailed(t *testing.T) {
	cfg := baseCfg(t)
	canary := &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{err: errors.New("boom")}}}
	rt := &fakeRuntime{
		recon:     core.ContextPack{Mode: cfg.ContextMode},
		oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: canary}},
		attackRes: agent.Result{Findings: []core.Finding{candidate(core.ClassAuthz, "idor")}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if got := stageStatus(t, res, core.StageConfirm); got != core.StatusFailed {
		t.Errorf("confirm stage = %s, want failed (every candidate errored)", got)
	}
	if res.ExitCode() != 1 {
		t.Errorf("exit = %d, want 1", res.ExitCode())
	}
}

func TestConfirmUnconfirmedRecorded(t *testing.T) {
	cfg := baseCfg(t)
	oob := &fakeOracle{kind: core.OracleOOB, steps: []oracleStep{{verdict: core.VerdictUnconfirmed}}}
	rt := &fakeRuntime{
		recon:     core.ContextPack{Mode: cfg.ContextMode},
		oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleOOB: oob}},
		attackRes: agent.Result{Findings: []core.Finding{candidate(core.ClassSSRF, "ssrf")}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if len(res.Confirmed) != 0 {
		t.Errorf("confirmed = %d, want 0", len(res.Confirmed))
	}
	// The unconfirmed candidate with its oracle note must reach run.json.
	b, err := os.ReadFile(filepath.Join(res.Dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "unconfirmed_candidates") || !strings.Contains(string(b), "unconfirmed") {
		t.Error("run.json should record the unconfirmed candidate with its note")
	}
}

func TestRunOutputRootInsideSourceRefused(t *testing.T) {
	src := t.TempDir()
	cfg := baseCfg(t)
	cfg.Target = core.Target{SourceDir: src}
	cfg.OutputRoot = filepath.Join(src, "runs") // inside the source tree
	rt := &fakeRuntime{}
	res, err := runWith(context.Background(), cfg, rt)
	if err == nil {
		t.Fatal("output root inside the source tree must be refused")
	}
	if res.Overall != core.StatusFailed {
		t.Errorf("overall = %s, want failed", res.Overall)
	}
	if rt.bootCalls != 0 {
		t.Error("nothing should boot when the config is refused")
	}
}

func TestRunCancellationTearsDown(t *testing.T) {
	cfg := baseCfg(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelled before the run starts
	rt := &fakeRuntime{recon: core.ContextPack{Mode: cfg.ContextMode}}
	res, err := runWith(ctx, cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if rt.teardownCalls == 0 {
		t.Error("teardown must run on cancellation")
	}
	// Boot saw the cancelled context and failed, so the run is failed.
	if res.Overall != core.StatusFailed {
		t.Errorf("overall = %s, want failed on a cancelled boot", res.Overall)
	}
}

// readRunJSON decodes the run's run.json into v.
func readRunJSON(t *testing.T, res Result, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(res.Dir, "run.json"))
	if err != nil {
		t.Fatalf("read run.json: %v", err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("decode run.json: %v", err)
	}
}

func stageDetail(t *testing.T, r Result, s core.Stage) string {
	t.Helper()
	for _, st := range r.Manifest.Stages {
		if st.Stage == s {
			return st.Detail
		}
	}
	t.Fatalf("stage %s not in manifest", s)
	return ""
}

func TestRunTeardownFailureFailsRun(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon:       core.ContextPack{Mode: cfg.ContextMode},
		oracles:     Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
		teardownErr: errors.New("network zt-x still has endpoints"),
	}
	var runJSONAtTeardown bool
	rt.onTeardown = func(context.Context) {
		_, err := os.Stat(filepath.Join(cfg.OutputRoot, cfg.RunID, "run.json"))
		runJSONAtTeardown = err == nil
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if runJSONAtTeardown {
		t.Error("teardown must run before the report is written")
	}
	if got := stageStatus(t, res, core.StageTeardown); got != core.StatusFailed {
		t.Errorf("teardown stage = %s, want failed", got)
	}
	if res.Overall != core.StatusFailed || res.ExitCode() != 1 {
		t.Errorf("overall=%s exit=%d, want failed/1", res.Overall, res.ExitCode())
	}
	var rec struct {
		Overall  string `json:"overall"`
		Manifest struct {
			Stages []core.StageResult `json:"stages"`
		} `json:"manifest"`
	}
	readRunJSON(t, res, &rec)
	if rec.Overall != string(core.StatusFailed) {
		t.Errorf("run.json overall = %q, want failed", rec.Overall)
	}
	var sawDetail, reportComplete bool
	for _, s := range rec.Manifest.Stages {
		if s.Stage == core.StageTeardown && strings.Contains(s.Detail, "still has endpoints") {
			sawDetail = true
		}
		if s.Stage == core.StageReport && s.Status == core.StatusComplete {
			reportComplete = true
		}
	}
	if !sawDetail {
		t.Error("run.json must carry the teardown failure detail")
	}
	if !reportComplete {
		t.Error("run.json (written last) must show the report stage complete")
	}
}

func TestRunProxySnapshotSurvivesCancel(t *testing.T) {
	cfg := baseCfg(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
	}
	rt.onAttack = func(context.Context, core.ContextPack, Oracles) (agent.Result, error) {
		cancel() // SIGTERM arrives mid-attack
		return agent.Result{}, context.Canceled
	}
	var snapshotLive, snapshotBounded, teardownLive bool
	rt.onProxyLog = func(c context.Context) {
		_, snapshotBounded = c.Deadline()
		snapshotLive = c.Err() == nil
	}
	rt.onTeardown = func(c context.Context) { teardownLive = c.Err() == nil }

	res, err := runWith(ctx, cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if !snapshotLive || !snapshotBounded {
		t.Errorf("proxy snapshot ctx live=%v bounded=%v; want a fresh bounded context after cancel", snapshotLive, snapshotBounded)
	}
	if !teardownLive {
		t.Error("teardown must get a live context after cancel")
	}
	if got := stageStatus(t, res, core.StageTeardown); got != core.StatusComplete {
		t.Errorf("teardown stage = %s, want complete", got)
	}
	// Confirmation cannot run on a cancelled run.
	if rt.stopAttackerCalls != 0 {
		t.Error("a cancelled run must not proceed to stop the attacker and confirm")
	}
	if got := stageStatus(t, res, core.StageConfirm); got != core.StatusFailed {
		t.Errorf("confirm stage = %s, want failed after cancel", got)
	}
}

func TestRunPanicIsRecoveredAndTornDown(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
	}
	rt.onAttack = func(context.Context, core.ContextPack, Oracles) (agent.Result, error) {
		panic("nil map in specialist")
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("runWith err = %v, want a recovered panic error", err)
	}
	if res.Overall != core.StatusFailed || res.ExitCode() != 1 {
		t.Errorf("overall=%s exit=%d, want failed/1", res.Overall, res.ExitCode())
	}
	if rt.teardownCalls != 1 {
		t.Errorf("teardown calls = %d, want 1 after a panic", rt.teardownCalls)
	}
	if got := stageStatus(t, res, core.StageAttack); got != core.StatusFailed {
		t.Errorf("attack stage = %s, want failed", got)
	}
	if !strings.Contains(stageDetail(t, res, core.StageAttack), "nil map") {
		t.Error("the panic value must be recorded on the stage that panicked")
	}
	if _, err := os.Stat(filepath.Join(res.Dir, "run.json")); err != nil {
		t.Errorf("a panicked run should still write run.json: %v", err)
	}
}

// TestRunPanicBeforeTeardownStillRemovesSandbox: a panic in the teardown
// stage before Runtime.Teardown is called (here, in the proxy-log snapshot)
// must still remove the sandbox, exactly once, and a panic inside Teardown
// must not be retried.
func TestRunPanicBeforeTeardownStillRemovesSandbox(t *testing.T) {
	newRT := func(cfg Config) *fakeRuntime {
		return &fakeRuntime{
			recon:   core.ContextPack{Mode: cfg.ContextMode},
			oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
		}
	}
	check := func(t *testing.T, res Result, err error, rt *fakeRuntime, wantDetail ...string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "panic") {
			t.Fatalf("runWith err = %v, want a recovered panic error", err)
		}
		if res.Overall != core.StatusFailed {
			t.Errorf("overall = %s, want failed", res.Overall)
		}
		if rt.teardownCalls != 1 {
			t.Errorf("teardown calls = %d, want exactly 1", rt.teardownCalls)
		}
		if got := stageStatus(t, res, core.StageTeardown); got != core.StatusFailed {
			t.Errorf("teardown stage = %s, want failed", got)
		}
		d := stageDetail(t, res, core.StageTeardown)
		for _, w := range wantDetail {
			if !strings.Contains(d, w) {
				t.Errorf("teardown detail = %q, want it to contain %q", d, w)
			}
		}
		if _, err := os.Stat(filepath.Join(res.Dir, "run.json")); err != nil {
			t.Errorf("run.json should still be written: %v", err)
		}
	}

	t.Run("snapshot panics in the teardown stage", func(t *testing.T) {
		cfg := baseCfg(t)
		rt := newRT(cfg)
		rt.onProxyLog = func(context.Context) { panic("snapshot blew up") }
		res, err := runWith(context.Background(), cfg, rt)
		check(t, res, err, rt, "snapshot blew up", "sandbox removed after the panic")
	})

	t.Run("snapshot panics again while recovering from an attack panic", func(t *testing.T) {
		cfg := baseCfg(t)
		rt := newRT(cfg)
		rt.onAttack = func(context.Context, core.ContextPack, Oracles) (agent.Result, error) {
			panic("attack blew up")
		}
		rt.onProxyLog = func(context.Context) { panic("snapshot blew up") }
		res, err := runWith(context.Background(), cfg, rt)
		check(t, res, err, rt, "snapshot blew up", "sandbox removed after the panic")
		if !strings.Contains(stageDetail(t, res, core.StageAttack), "attack blew up") {
			t.Error("the attack stage must keep its own panic")
		}
	})

	t.Run("removal after the panic fails", func(t *testing.T) {
		cfg := baseCfg(t)
		rt := newRT(cfg)
		rt.onProxyLog = func(context.Context) { panic("snapshot blew up") }
		rt.teardownErr = errors.New("compose down: exit 1")
		res, err := runWith(context.Background(), cfg, rt)
		check(t, res, err, rt, "snapshot blew up", "teardown failed: compose down: exit 1")
	})

	t.Run("a panic inside Teardown is not retried", func(t *testing.T) {
		cfg := baseCfg(t)
		rt := newRT(cfg)
		rt.onTeardown = func(context.Context) { panic("teardown blew up") }
		res, err := runWith(context.Background(), cfg, rt)
		check(t, res, err, rt, "teardown blew up")
	})
}

func TestConfirmUsesOracleHarnessAfterStopAttacker(t *testing.T) {
	cfg := baseCfg(t)
	oh := newFakeHarness()
	rt := &fakeRuntime{
		recon:     core.ContextPack{Mode: cfg.ContextMode},
		harness:   oh,
		attackRes: agent.Result{Findings: []core.Finding{candidate(core.ClassInjection, "a"), candidate(core.ClassInjection, "b")}},
	}
	canary := &fakeOracle{kind: core.OracleCanary, events: &rt.events}
	oob := &fakeOracle{kind: core.OracleOOB, events: &rt.events}
	rt.oracles = Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: canary, core.OracleOOB: oob}}

	if _, err := runWith(context.Background(), cfg, rt); err != nil {
		t.Fatalf("runWith: %v", err)
	}
	stop, firstConfirm := -1, -1
	for i, e := range rt.events {
		if e == "stop" && stop < 0 {
			stop = i
		}
		if strings.HasPrefix(e, "confirm:") && firstConfirm < 0 {
			firstConfirm = i
		}
	}
	if stop < 0 || firstConfirm < 0 || stop > firstConfirm {
		t.Fatalf("events = %v; StopAttacker must precede the first Confirm", rt.events)
	}
	for _, o := range []*fakeOracle{canary, oob} {
		if len(o.harnesses) == 0 {
			t.Fatalf("%s oracle never confirmed", o.kind)
		}
		for _, h := range o.harnesses {
			if h != core.Harness(oh) {
				t.Errorf("%s oracle got harness %T, want the runtime's oracle harness", o.kind, h)
			}
		}
	}
}

func TestStopAttackerFailureFailsConfirmAndListsCandidates(t *testing.T) {
	cfg := baseCfg(t)
	canary := &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{verdict: core.VerdictConfirmed}}}
	rt := &fakeRuntime{
		recon:     core.ContextPack{Mode: cfg.ContextMode},
		oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: canary}},
		attackRes: agent.Result{Findings: []core.Finding{candidate(core.ClassInjection, "sqli")}},
		stopErr:   errors.New("zt-attacker still running"),
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if canary.calls != 0 {
		t.Error("nothing may be confirmed when the attacker could not be stopped")
	}
	if got := stageStatus(t, res, core.StageConfirm); got != core.StatusFailed {
		t.Errorf("confirm stage = %s, want failed", got)
	}
	if res.ExitCode() != 1 || len(res.Confirmed) != 0 {
		t.Errorf("exit=%d confirmed=%d, want 1/0", res.ExitCode(), len(res.Confirmed))
	}
	var rec struct {
		CandidateCount int `json:"candidate_count"`
		Unconfirmed    []struct {
			ID      string   `json:"id"`
			Verdict string   `json:"verdict"`
			Notes   []string `json:"notes"`
		} `json:"unconfirmed_candidates"`
	}
	readRunJSON(t, res, &rec)
	if rec.CandidateCount != 1 || len(rec.Unconfirmed) != 1 || rec.Unconfirmed[0].ID != "testrun-001-001" {
		t.Fatalf("candidates not listed: %+v", rec)
	}
	if rec.Unconfirmed[0].Verdict != "error" {
		t.Errorf("verdict = %q, want error: confirmation never ran", rec.Unconfirmed[0].Verdict)
	}
	if !strings.Contains(strings.Join(rec.Unconfirmed[0].Notes, " "), "stop attacker failed") {
		t.Errorf("unconfirmed note should give the reason: %v", rec.Unconfirmed[0].Notes)
	}
}

// TestConfirmResetFailureIsAnErrorVerdict: the replay oracle resets the
// sandbox before each confirmation. When that Reset fails, the candidate's
// verdict is error (no verdict reached), not unconfirmed; the next candidate
// gets a fresh Reset and is judged normally.
func TestConfirmResetFailureIsAnErrorVerdict(t *testing.T) {
	cfg := baseCfg(t)
	h := newFakeHarness()
	h.resetErrs = []error{fmt.Errorf("recreate zt-oracle: %w", sandbox.ErrOracleNotReady)}
	inner := &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{verdict: core.VerdictUnconfirmed}}}
	replay, err := oracle.NewReplayOracle(inner)
	if err != nil {
		t.Fatal(err)
	}
	// The injection module also lists OOB; wire it (never confirming) so the
	// second candidate is fully evaluated.
	oob := &fakeOracle{kind: core.OracleOOB, steps: []oracleStep{{verdict: core.VerdictUnconfirmed}}}
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		harness: h,
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: replay, core.OracleOOB: oob}},
		attackRes: agent.Result{Findings: []core.Finding{
			candidate(core.ClassInjection, "first"), candidate(core.ClassInjection, "second"),
		}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if got := stageStatus(t, res, core.StageConfirm); got != core.StatusPartial {
		t.Errorf("confirm stage = %s, want partial (one candidate hit an infrastructure error)", got)
	}
	var rec struct {
		Unconfirmed []struct {
			ID      string   `json:"id"`
			Verdict string   `json:"verdict"`
			Notes   []string `json:"notes"`
		} `json:"unconfirmed_candidates"`
	}
	readRunJSON(t, res, &rec)
	if len(rec.Unconfirmed) != 2 {
		t.Fatalf("unconfirmed = %+v, want both candidates", rec.Unconfirmed)
	}
	if u := rec.Unconfirmed[0]; u.Verdict != "error" || !strings.Contains(strings.Join(u.Notes, " "), "not ready") {
		t.Errorf("first candidate = %+v, want verdict error with the reset failure", u)
	}
	if u := rec.Unconfirmed[1]; u.Verdict != "unconfirmed" {
		t.Errorf("second candidate = %+v, want unconfirmed after a successful reset", u)
	}
}

func TestStopAttackerOOBSinkDownConfirmsWithoutOOB(t *testing.T) {
	cfg := baseCfg(t)
	oob := &fakeOracle{kind: core.OracleOOB, steps: []oracleStep{{verdict: core.VerdictConfirmed}}}
	// The canary oracle sees its signal only in the injection candidate's PoC
	// (as the real one would: it never confirms a plain request). The SSRF
	// candidate is also offered to it, as an evidence-selected oracle, and must
	// stay unconfirmed.
	canary := &signalOracle{kind: core.OracleCanary, effect: func(poc core.PoC) bool {
		return len(poc.Requests) > 0 && poc.Requests[0].URL == "/sqli"
	}}
	sqli := candidate(core.ClassInjection, "sqli") // canary, then oob
	sqli.PoC.Requests[0].URL = "/sqli"
	rt := &fakeRuntime{
		recon: core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{
			core.OracleOOB:    oob,
			core.OracleCanary: canary,
		}},
		attackRes: agent.Result{Findings: []core.Finding{
			candidate(core.ClassSSRF, "ssrf"), // oob only
			sqli,
		}},
		stopErr: fmt.Errorf("sandbox: zt-oob exited: %w", sandbox.ErrOOBSinkDown),
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if oob.calls != 0 {
		t.Error("the OOB oracle must not be asked once its sink is down")
	}
	if len(res.Confirmed) != 1 || res.Confirmed[0].Class != core.ClassInjection {
		t.Fatalf("confirmed = %+v, want only the canary-confirmed injection", res.Confirmed)
	}
	if got := stageStatus(t, res, core.StageConfirm); got != core.StatusPartial {
		t.Errorf("confirm stage = %s, want partial", got)
	}
	if !strings.Contains(stageDetail(t, res, core.StageConfirm), "OOB oracle disabled") {
		t.Errorf("confirm detail = %q", stageDetail(t, res, core.StageConfirm))
	}
	var rec struct {
		Unconfirmed []struct {
			Verdict string   `json:"verdict"`
			Notes   []string `json:"notes"`
		} `json:"unconfirmed_candidates"`
	}
	readRunJSON(t, res, &rec)
	if len(rec.Unconfirmed) != 1 || !strings.Contains(strings.Join(rec.Unconfirmed[0].Notes, " "), "oob oracle disabled") {
		t.Fatalf("the SSRF candidate should say the OOB oracle was disabled: %+v", rec.Unconfirmed)
	}
	if v := rec.Unconfirmed[0].Verdict; v != "not_evaluated" {
		t.Errorf("SSRF verdict = %q, want not_evaluated: no oracle ran", v)
	}
}

// TestConfirmRefutationSurvivesSkippedKind: a refutation by an oracle that
// actually ran stays "unconfirmed" even when another listed oracle kind was
// never wired; not_evaluated is reserved for when no applicable oracle ran at
// all. Both candidates here are refuted by the OOB oracle that ran, so both are
// unconfirmed; the injection candidate also records that its canary oracle was
// never wired (this is the OOB-refutation regression, driven end to end).
func TestConfirmRefutationSurvivesSkippedKind(t *testing.T) {
	cfg := baseCfg(t)
	// Only OOB is wired: the SSRF candidate (OOB only) is fully evaluated,
	// the injection candidate (canary, then OOB) is missing its canary oracle
	// but is still refuted by the OOB oracle that did run.
	oob := &fakeOracle{kind: core.OracleOOB, steps: []oracleStep{{verdict: core.VerdictUnconfirmed}}}
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleOOB: oob}},
		attackRes: agent.Result{Findings: []core.Finding{
			candidate(core.ClassSSRF, "ssrf"),
			candidate(core.ClassInjection, "sqli"),
		}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	var rec struct {
		Unconfirmed []struct {
			Class   string   `json:"class"`
			Verdict string   `json:"verdict"`
			Notes   []string `json:"notes"`
		} `json:"unconfirmed_candidates"`
	}
	readRunJSON(t, res, &rec)
	want := map[string]string{"ssrf": "unconfirmed", "injection": "unconfirmed"}
	if len(rec.Unconfirmed) != 2 {
		t.Fatalf("unconfirmed = %+v, want 2", rec.Unconfirmed)
	}
	for _, u := range rec.Unconfirmed {
		if u.Verdict != want[u.Class] {
			t.Errorf("%s verdict = %q, want %q (notes %q)", u.Class, u.Verdict, want[u.Class], u.Notes)
		}
	}
	if n := strings.Join(rec.Unconfirmed[1].Notes, " "); !strings.Contains(n, "canary oracle not wired") {
		t.Errorf("injection notes = %q, want the not-wired reason recorded alongside the refutation", n)
	}
}

// TestConfirmCandidatesVerdictResolution is the focused, Docker-free table test
// for the confirm stage's verdict resolution. not_evaluated is reserved for the
// case where no applicable oracle ran at all: a refutation by an oracle that did
// run stays unconfirmed even when another listed oracle kind was skipped.
func TestConfirmCandidatesVerdictResolution(t *testing.T) {
	const injection = core.ClassInjection // oracle kinds [canary, oob, replay]
	const ssrf = core.ClassSSRF           // oracle kinds [oob, replay]

	cases := []struct {
		name      string
		class     core.VulnClass
		oracles   map[core.OracleKind]core.Oracle
		want      string   // confirmed | unconfirmed | error | not_evaluated
		wantNotes []string // substrings that must all appear in the candidate's notes
	}{
		{
			// (a) OOB-refutation regression: the OOB oracle ran and refuted, while the
			// canary oracle was never wired. The skipped canary must not downgrade
			// the real refutation to not_evaluated.
			name:      "oracle ran and refuted while another listed kind is unwired",
			class:     injection,
			oracles:   map[core.OracleKind]core.Oracle{core.OracleOOB: &fakeOracle{kind: core.OracleOOB, steps: []oracleStep{{verdict: core.VerdictUnconfirmed}}}},
			want:      report.VerdictUnconfirmed,
			wantNotes: []string{"canary oracle not wired", "oob oracle: unconfirmed"},
		},
		{
			// (b) No applicable oracle ran at all: not_evaluated, not a refutation.
			name:      "no applicable oracle ran",
			class:     ssrf,
			oracles:   map[core.OracleKind]core.Oracle{},
			want:      report.VerdictNotEvaluated,
			wantNotes: []string{"oob oracle not wired"},
		},
		{
			// (c) A wired oracle failed with an infrastructure error: error.
			name:    "oracle infrastructure error",
			class:   injection,
			oracles: map[core.OracleKind]core.Oracle{core.OracleCanary: &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{err: errors.New("exec failed")}}}},
			want:    report.VerdictError,
		},
		{
			// (d) A wired oracle confirmed: confirmed.
			name:    "oracle confirmed",
			class:   injection,
			oracles: map[core.OracleKind]core.Oracle{core.OracleCanary: &fakeOracle{kind: core.OracleCanary, steps: []oracleStep{{verdict: core.VerdictConfirmed}}}},
			want:    string(core.VerdictConfirmed),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cand := candidate(tc.class, tc.name)
			confirmed, unconfirmed, _, _ := confirmCandidates(
				context.Background(), newFakeHarness(),
				Oracles{Confirmers: tc.oracles}, nil, []core.Finding{cand},
			)
			got, notes := verdictOf(t, confirmed, unconfirmed)
			if got != tc.want {
				t.Fatalf("verdict = %q, want %q (notes %q)", got, tc.want, notes)
			}
			joined := strings.Join(notes, " | ")
			for _, substr := range tc.wantNotes {
				if !strings.Contains(joined, substr) {
					t.Errorf("notes %q missing %q", joined, substr)
				}
			}
		})
	}
}

// verdictOf collapses confirmCandidates' two result lists into the single
// verdict string of the one candidate they describe, plus that candidate's
// notes. It fails the test unless the lists hold exactly one candidate between
// them.
func verdictOf(t *testing.T, confirmed []core.Finding, unconfirmed []report.Unconfirmed) (string, []string) {
	t.Helper()
	if n := len(confirmed) + len(unconfirmed); n != 1 {
		t.Fatalf("want exactly one candidate result, got %d confirmed + %d unconfirmed", len(confirmed), len(unconfirmed))
	}
	if len(confirmed) == 1 {
		return string(confirmed[0].Confirmation.Verdict), nil
	}
	return unconfirmed[0].Verdict, unconfirmed[0].Notes
}

// panicOracle panics on Confirm.
type panicOracle struct{ kind core.OracleKind }

func (o panicOracle) Kind() core.OracleKind                                     { return o.kind }
func (o panicOracle) Seed(context.Context, core.Harness) ([]core.Canary, error) { return nil, nil }
func (o panicOracle) Confirm(context.Context, core.Harness, core.PoC) (core.Confirmation, error) {
	panic("oracle blew up")
}

// TestConfirmPanicKeepsCandidateList: a panic inside confirmation must not
// lose the candidates; each is listed with verdict error.
func TestConfirmPanicKeepsCandidateList(t *testing.T) {
	cfg := baseCfg(t)
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: cfg.ContextMode},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleOOB: panicOracle{kind: core.OracleOOB}}},
		attackRes: agent.Result{Findings: []core.Finding{
			candidate(core.ClassSSRF, "a"), candidate(core.ClassSSRF, "b"),
		}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("runWith err = %v, want a recovered panic", err)
	}
	var rec struct {
		Unconfirmed []struct {
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
		} `json:"unconfirmed_candidates"`
	}
	readRunJSON(t, res, &rec)
	if len(rec.Unconfirmed) != 2 {
		t.Fatalf("unconfirmed = %+v, want both candidates kept after the panic", rec.Unconfirmed)
	}
	for _, u := range rec.Unconfirmed {
		if u.Verdict != "error" {
			t.Errorf("%s verdict = %q, want error", u.ID, u.Verdict)
		}
	}
}

// TestRunWritesUnderTheCheckedOutputRoot: an output root with ".." that the
// kernel and filepath.Join resolve differently is refused when its cleaned
// form is in the tree, and otherwise written under exactly that cleaned form.
func TestRunWritesUnderTheCheckedOutputRoot(t *testing.T) {
	sep := string(filepath.Separator)

	t.Run("cleaned root inside the tree is refused", func(t *testing.T) {
		parent := t.TempDir()
		src := filepath.Join(parent, "tgt")
		outside := filepath.Join(parent, "outside")
		for _, d := range []string{src, outside} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		cfg := baseCfg(t)
		cfg.Target.SourceDir = src
		cfg.OutputRoot = outside + sep + "missing" + sep + ".." + sep + ".." + sep + "tgt" + sep + "runs"
		rt := &fakeRuntime{}
		if _, err := runWith(context.Background(), cfg, rt); err == nil {
			t.Fatal("runWith accepted an output root that cleans into the source tree")
		}
		if rt.bootCalls != 0 {
			t.Error("nothing may run before the output root is refused")
		}
		if _, err := os.Stat(filepath.Join(src, "runs")); !os.IsNotExist(err) {
			t.Errorf("output was written into the source tree (stat err %v)", err)
		}
	})

	t.Run("accepted root is written exactly where it was checked", func(t *testing.T) {
		src := t.TempDir()
		if err := os.Mkdir(filepath.Join(src, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.Symlink(filepath.Join(src, "sub"), filepath.Join(outside, "link")); err != nil {
			t.Fatal(err)
		}
		cfg := baseCfg(t)
		cfg.Target.SourceDir = src
		cfg.OutputRoot = filepath.Join(outside, "link") + sep + ".." + sep + "runs"
		rt := &fakeRuntime{
			recon:   core.ContextPack{Mode: cfg.ContextMode},
			oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
		}
		res, err := runWith(context.Background(), cfg, rt)
		if err != nil {
			t.Fatalf("runWith: %v", err)
		}
		if want := filepath.Join(outside, "runs", cfg.RunID); res.Dir != want {
			t.Errorf("run dir = %q, want %q", res.Dir, want)
		}
		if _, err := os.Stat(filepath.Join(outside, "runs", cfg.RunID, "run.json")); err != nil {
			t.Errorf("run.json not under the checked root: %v", err)
		}
		if _, err := os.Stat(filepath.Join(src, "runs")); !os.IsNotExist(err) {
			t.Errorf("output was written into the source tree (stat err %v)", err)
		}
	})
}

func TestRunOutputRootSymlinkIntoSourceRefused(t *testing.T) {
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "results"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "out")
	if err := os.Symlink(filepath.Join(src, "results"), link); err != nil {
		t.Fatal(err)
	}
	cfg := baseCfg(t)
	cfg.Target = core.Target{SourceDir: src}
	for name, root := range map[string]string{
		"symlink itself":       link,
		"missing under a link": filepath.Join(link, "a", "b"),
	} {
		t.Run(name, func(t *testing.T) {
			cfg.OutputRoot = root
			rt := &fakeRuntime{}
			if _, err := runWith(context.Background(), cfg, rt); err == nil {
				t.Fatal("an output root that resolves into the source tree must be refused")
			}
			if rt.bootCalls != 0 {
				t.Error("nothing should boot when the config is refused")
			}
		})
	}

	// A symlinked source dir with the output root reached through its real path.
	realSrc := t.TempDir()
	srcLink := filepath.Join(t.TempDir(), "src")
	if err := os.Symlink(realSrc, srcLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CheckTarget(srcLink, filepath.Join(realSrc, "runs")); err == nil {
		t.Error("a source given through a symlink must still contain its real subdirectories")
	}
	if _, _, err := CheckTarget(srcLink, t.TempDir()); err != nil {
		t.Errorf("an output root outside the source must be accepted: %v", err)
	}
}

func TestPrepareEnforcesPricing(t *testing.T) {
	price := agent.ModelPrice{InputPerMTok: 3, OutputPerMTok: 15}
	cases := []struct {
		name     string
		provider string
		maxUSD   float64
		price    agent.ModelPrice
		ok       bool
	}{
		{"ollama free", "ollama", 0, agent.ModelPrice{}, true},
		{"ollama with prices", "ollama", 0, price, false},
		{"openai full", "openai", 2, price, true},
		{"openai no budget", "openai", 0, price, false},
		{"openai no prices", "openai", 2, agent.ModelPrice{}, false},
		{"openai one price", "openai", 2, agent.ModelPrice{InputPerMTok: 3}, false},
		{"negative", "openai", 2, agent.ModelPrice{InputPerMTok: -1, OutputPerMTok: 1}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := baseCfg(t)
			cfg.Provider = c.provider
			cfg.Budget.MaxUSD = c.maxUSD
			cfg.Price = c.price
			_, err := cfg.prepare()
			if (err == nil) != c.ok {
				t.Errorf("prepare err = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

// TestPrepareRejectsNonFinitePricing is the safety-critical guard: a non-finite
// budget or price (NaN or ±Inf) silently defeats the USD cap, because every
// comparison with NaN is false and a NaN price yields a NaN spend. Each such
// value must be rejected by Config validation with a clear error, while a
// normal finite config still validates.
func TestPrepareRejectsNonFinitePricing(t *testing.T) {
	nan, posInf, negInf := math.NaN(), math.Inf(1), math.Inf(-1)

	good := func() Config {
		cfg := baseCfg(t)
		cfg.Provider = "openai"
		cfg.Budget.MaxUSD = 2
		cfg.Price = agent.ModelPrice{InputPerMTok: 3, OutputPerMTok: 15}
		return cfg
	}

	// Control: the finite baseline validates.
	if _, err := good().prepare(); err != nil {
		t.Fatalf("finite config: prepare err = %v, want nil", err)
	}

	cases := []struct {
		name string
		set  func(*Config)
	}{
		{"budget NaN", func(c *Config) { c.Budget.MaxUSD = nan }},
		{"budget +Inf", func(c *Config) { c.Budget.MaxUSD = posInf }},
		{"budget -Inf", func(c *Config) { c.Budget.MaxUSD = negInf }},
		{"input price NaN", func(c *Config) { c.Price.InputPerMTok = nan }},
		{"input price +Inf", func(c *Config) { c.Price.InputPerMTok = posInf }},
		{"input price -Inf", func(c *Config) { c.Price.InputPerMTok = negInf }},
		{"output price NaN", func(c *Config) { c.Price.OutputPerMTok = nan }},
		{"output price +Inf", func(c *Config) { c.Price.OutputPerMTok = posInf }},
		{"output price -Inf", func(c *Config) { c.Price.OutputPerMTok = negInf }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := good()
			c.set(&cfg)
			err := cfg.checkPricing()
			if err == nil {
				t.Fatalf("checkPricing err = nil, want a non-finite value rejected")
			}
			if !strings.Contains(err.Error(), "finite") {
				t.Errorf("checkPricing err = %q, want it to mention \"finite\"", err)
			}
		})
	}
}

// TestRunBudgetCapStopsRealEngine drives the real agent engine and budget
// plugin through the pipeline with a fake model that reports token usage: the
// operator's prices must make the USD cap fire.
func TestRunBudgetCapStopsRealEngine(t *testing.T) {
	cfg := baseCfg(t)
	cfg.Provider = "openai"
	cfg.ContextMode = core.ContextBlackbox
	cfg.Budget = agent.BudgetConfig{MaxUSD: 0.1}
	cfg.Price = agent.ModelPrice{InputPerMTok: 1000, OutputPerMTok: 1000} // 0.2 USD per call below
	// Backstop: if the prices stopped reaching the budget, the call cap would
	// end the loop (and fail the assertions) instead of hanging the test.
	cfg.MaxLLMCalls = 5
	loop := agent.NewFakeModel("looping",
		agent.FakeStep{Calls: []agent.FakeCall{{Name: "submit_plan", Args: map[string]any{
			"items": []any{map[string]any{"class": "ssrf", "path": "/x"}},
		}}}, PromptTokens: 100, OutputTokens: 100},
	).RepeatLast(true)
	cfg.LLM = loop

	sb := newFakeHarness()
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: core.ContextBlackbox},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
	}
	rt.onAttack = func(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error) {
		return attackWith(ctx, cfg, cfg.LLM, sb, o, pack)
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if got := stageStatus(t, res, core.StageAttack); got != core.StatusPartial {
		t.Errorf("attack stage = %s, want partial (budget stop)", got)
	}
	if d := stageDetail(t, res, core.StageAttack); d != "budget exceeded" {
		t.Errorf("attack detail = %q, want budget exceeded", d)
	}
	if calls := loop.Calls(); calls != 1 {
		t.Errorf("model calls = %d, want 1 before the cap refused the next", calls)
	}
	var rec struct {
		StopReason string `json:"stop_reason"`
		Usage      struct {
			USD float64 `json:"usd"`
		} `json:"usage"`
		Settings struct {
			BudgetUSD          float64 `json:"budget_usd"`
			PriceInputPerMTok  float64 `json:"price_input_per_mtok"`
			PriceOutputPerMTok float64 `json:"price_output_per_mtok"`
		} `json:"settings"`
	}
	readRunJSON(t, res, &rec)
	if rec.StopReason != "budget" || rec.Usage.USD < 0.1 {
		t.Errorf("stop_reason=%q usd=%v, want budget and >= 0.1", rec.StopReason, rec.Usage.USD)
	}
	if rec.Settings.BudgetUSD != 0.1 || rec.Settings.PriceInputPerMTok != 1000 || rec.Settings.PriceOutputPerMTok != 1000 {
		t.Errorf("settings = %+v, want the budget and prices used", rec.Settings)
	}
}

// TestRunRunCallBudgetStopsRealEngine drives the real agent engine and budget
// plugin through the pipeline with an unpriced (ollama) model that reports no
// token usage: the run-global LLM-call cap (--max-run-calls) must stop the run
// at exactly the configured number of completed calls, as a partial attack with
// the run_call_budget stop reason, and record the cap in run.json settings. The
// USD cap could never fire here (no prices), which is exactly why the call cap
// is the model-neutral exploration budget.
func TestRunRunCallBudgetStopsRealEngine(t *testing.T) {
	cfg := baseCfg(t) // provider ollama: unpriced, no USD cap
	cfg.ContextMode = core.ContextBlackbox
	cfg.Budget = agent.BudgetConfig{MaxRunCalls: 3}
	// An unregistered class keeps every plan rejected, so submit_plan never ends
	// the planner invocation; the model keeps being called until the run-global
	// call cap stops it. No PromptTokens/OutputTokens: the usage is all zero.
	loop := agent.NewFakeModel("looping",
		agent.FakeStep{Calls: []agent.FakeCall{{Name: "submit_plan", Args: map[string]any{
			"items": []any{map[string]any{"class": "none", "path": "/x"}},
		}}}},
	).RepeatLast(true)
	cfg.LLM = loop

	sb := newFakeHarness()
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: core.ContextBlackbox},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
	}
	rt.onAttack = func(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error) {
		return attackWith(ctx, cfg, cfg.LLM, sb, o, pack)
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if got := stageStatus(t, res, core.StageAttack); got != core.StatusPartial {
		t.Errorf("attack stage = %s, want partial (run-call budget stop)", got)
	}
	if d := stageDetail(t, res, core.StageAttack); d != "run LLM-call budget exceeded" {
		t.Errorf("attack detail = %q, want run LLM-call budget exceeded", d)
	}
	if calls := loop.Calls(); calls != 3 {
		t.Errorf("model calls = %d, want exactly 3 before the cap refused the next", calls)
	}
	var rec struct {
		StopReason string `json:"stop_reason"`
		Usage      struct {
			LLMCalls int `json:"llm_calls"`
		} `json:"usage"`
		Settings struct {
			MaxRunCalls int `json:"max_run_calls"`
		} `json:"settings"`
	}
	readRunJSON(t, res, &rec)
	if rec.StopReason != "run_call_budget" {
		t.Errorf("stop_reason = %q, want run_call_budget", rec.StopReason)
	}
	if rec.Usage.LLMCalls != 3 {
		t.Errorf("usage llm_calls = %d, want 3", rec.Usage.LLMCalls)
	}
	if rec.Settings.MaxRunCalls != 3 {
		t.Errorf("settings.max_run_calls = %d, want 3", rec.Settings.MaxRunCalls)
	}
}

// TestRunStopsWhenPricedUsageIsUnreported drives the real engine with a
// priced model whose responses carry no token counts: the USD cap cannot be
// enforced, so the attack stops as partial with a gap saying why.
func TestRunStopsWhenPricedUsageIsUnreported(t *testing.T) {
	cfg := baseCfg(t)
	cfg.Provider = "openai"
	cfg.ContextMode = core.ContextBlackbox
	cfg.Budget = agent.BudgetConfig{MaxUSD: 5}
	cfg.Price = agent.ModelPrice{InputPerMTok: 3, OutputPerMTok: 15}
	cfg.MaxLLMCalls = 5 // backstop, as in TestRunBudgetCapStopsRealEngine
	loop := agent.NewFakeModel("looping",
		agent.FakeStep{Calls: []agent.FakeCall{{Name: "submit_plan", Args: map[string]any{
			"items": []any{map[string]any{"class": "ssrf", "path": "/x"}},
		}}}}, // no PromptTokens/OutputTokens: the usage is all zero
	).RepeatLast(true)
	cfg.LLM = loop

	sb := newFakeHarness()
	rt := &fakeRuntime{
		recon:   core.ContextPack{Mode: core.ContextBlackbox},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
	}
	rt.onAttack = func(ctx context.Context, pack core.ContextPack, o Oracles) (agent.Result, error) {
		return attackWith(ctx, cfg, cfg.LLM, sb, o, pack)
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	if got := stageStatus(t, res, core.StageAttack); got != core.StatusPartial {
		t.Errorf("attack stage = %s, want partial", got)
	}
	if d := stageDetail(t, res, core.StageAttack); !strings.Contains(d, "USD cap cannot be enforced") {
		t.Errorf("attack detail = %q, want it to say the USD cap cannot be enforced", d)
	}
	if calls := loop.Calls(); calls != 1 {
		t.Errorf("model calls = %d, want 1 before the next call was refused", calls)
	}
	var rec struct {
		StopReason string   `json:"stop_reason"`
		AttackGaps []string `json:"attack_gaps"`
	}
	readRunJSON(t, res, &rec)
	if rec.StopReason != "usage_unreported" {
		t.Errorf("stop_reason = %q, want usage_unreported", rec.StopReason)
	}
	if !slices.ContainsFunc(rec.AttackGaps, func(g string) bool { return strings.Contains(g, "USD cap cannot be enforced") }) {
		t.Errorf("attack_gaps = %q, want the unenforceable-cap gap", rec.AttackGaps)
	}
}

func TestRunRecordsSettingsAndAttackGaps(t *testing.T) {
	cfg := baseCfg(t)
	cfg.HarnessSpecPath = "/specs/zerotrust.yaml"
	cfg.MaxLLMCalls = 40
	cfg.AttackTimeout = 10 * time.Minute
	rt := &fakeRuntime{
		recon:     core.ContextPack{Mode: cfg.ContextMode},
		oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
		attackRes: agent.Result{Gaps: []string{"no specialist for class xxe"}},
	}
	res, err := runWith(context.Background(), cfg, rt)
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	var rec struct {
		AttackGaps []string `json:"attack_gaps"`
		Settings   struct {
			TargetDir     string `json:"target_dir"`
			HarnessSpec   string `json:"harness_spec"`
			MaxLLMCalls   int    `json:"max_llm_calls"`
			AttackTimeout string `json:"attack_timeout"`
		} `json:"settings"`
	}
	readRunJSON(t, res, &rec)
	if len(rec.AttackGaps) != 1 {
		t.Errorf("attack_gaps = %v", rec.AttackGaps)
	}
	if rec.Settings.TargetDir == "" || rec.Settings.HarnessSpec != "/specs/zerotrust.yaml" ||
		rec.Settings.MaxLLMCalls != 40 || rec.Settings.AttackTimeout != "10m0s" {
		t.Errorf("settings = %+v", rec.Settings)
	}
}

// TestRunArtifactsAgreeOnVerdict checks that report.md, findings.sarif and
// run.json state the same verdict. The first two are written while the
// report stage is still in progress, so they must not count it as pending.
func TestRunArtifactsAgreeOnVerdict(t *testing.T) {
	cases := []struct {
		name    string
		gaps    []string
		overall core.StageStatus
	}{
		{"complete", nil, core.StatusComplete},
		{"partial", []string{"gitleaks skipped"}, core.StatusPartial},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := baseCfg(t)
			rt := &fakeRuntime{
				recon:   core.ContextPack{Mode: cfg.ContextMode, Gaps: c.gaps},
				oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
			}
			res, err := runWith(context.Background(), cfg, rt)
			if err != nil {
				t.Fatalf("runWith: %v", err)
			}
			if res.Overall != c.overall {
				t.Fatalf("overall = %s, want %s", res.Overall, c.overall)
			}

			var rec struct {
				Overall string `json:"overall"`
			}
			readRunJSON(t, res, &rec)
			if rec.Overall != string(c.overall) {
				t.Errorf("run.json overall = %q, want %q", rec.Overall, c.overall)
			}

			md, err := os.ReadFile(filepath.Join(res.Dir, "report.md"))
			if err != nil {
				t.Fatal(err)
			}
			if want := "- Overall status: **" + string(c.overall) + "**"; !strings.Contains(string(md), want) {
				t.Errorf("report.md does not say %q:\n%s", want, md)
			}

			b, err := os.ReadFile(filepath.Join(res.Dir, "findings.sarif"))
			if err != nil {
				t.Fatal(err)
			}
			var sarif struct {
				Runs []struct {
					Invocations []struct {
						ExecutionSuccessful bool `json:"executionSuccessful"`
					} `json:"invocations"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(b, &sarif); err != nil {
				t.Fatal(err)
			}
			if got := sarif.Runs[0].Invocations[0].ExecutionSuccessful; got != (c.overall == core.StatusComplete) {
				t.Errorf("SARIF executionSuccessful = %v on a %s run", got, c.overall)
			}
		})
	}
}
