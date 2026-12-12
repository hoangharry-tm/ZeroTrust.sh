package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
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
