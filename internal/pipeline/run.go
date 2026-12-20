package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	adkagent "google.golang.org/adk/v2/agent"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/sandbox"
)

// runState is one run in progress: the manifest, the report input being
// filled in as stages finish, and enough bookkeeping to attribute a panic to
// a stage and to tear down exactly once.
type runState struct {
	cfg      Config
	rt       Runtime
	log      *slog.Logger
	now      func() time.Time
	manifest *core.RunManifest
	in       report.Input
	outDir   string
	events   *core.Emitter // observe-only; never read by a stage decision
	// verdictsEmitted is set once the confirm stage's oracle_verdict events
	// are out, so recovery from a confirm-stage panic emits them only once.
	verdictsEmitted bool

	oracles Oracles
	attack  agent.Result
	stage   core.Stage // the stage in progress, for panic attribution
	// tornDown is set immediately before Runtime.Teardown is called, so a
	// panic before that point (in the proxy-log snapshot, say) still leaves
	// the sandbox to be removed during recovery.
	tornDown bool
}

// runWith drives the stage sequence against rt. It is the testable core: a fake
// runtime lets a unit test exercise every status transition, the exit status
// and teardown without Docker.
//
// The order is fixed: sandbox, recon, oracle, attack, confirm (each may stop
// the sequence early), then teardown and report, which always run. Teardown
// comes before the report so its outcome is in the run's own record; the
// report writes run.json last, so run.json's manifest is final. A panic in any
// stage is recovered into a failed stage and a failed run (still torn down,
// still recorded where possible), never a crash that orphans containers.
func runWith(ctx context.Context, cfg Config, rt Runtime) (res Result, err error) {
	cfg, err = cfg.prepare()
	if err != nil {
		return Result{Overall: core.StatusFailed}, err
	}
	s := newRunState(cfg, rt)
	defer cfg.emitter.Close()
	defer func() {
		if p := recover(); p != nil {
			res, err = s.recoverPanic(ctx, p)
		}
	}()

	s.stages(ctx)
	s.teardown(ctx)
	return s.writeReport(ctx)
}

func newRunState(cfg Config, rt Runtime) *runState {
	manifest := core.NewRunManifest(cfg.RunID, cfg.now())
	manifest.ContextMode = cfg.ContextMode
	manifest.Provider = cfg.Provider
	manifest.Model = cfg.Model
	targetDir, err := filepath.Abs(cfg.Target.SourceDir)
	if err != nil {
		targetDir = cfg.Target.SourceDir
	}
	return &runState{
		cfg:      cfg,
		rt:       rt,
		log:      cfg.Logger,
		now:      cfg.now,
		manifest: manifest,
		events:   cfg.emitter,
		outDir:   filepath.Join(cfg.OutputRoot, cfg.RunID),
		in: report.Input{
			RunID:            cfg.RunID,
			ZeroTrustVersion: zerotrustVersion(),
			Manifest:         manifest,
			DockerVersion:    cfg.DockerVersion,
			ComposeVersion:   cfg.ComposeVersion,
			Scanners:         cfg.toolInfoMap(),
			Provider:         cfg.Provider,
			Model:            cfg.Model,
			ContextMode:      cfg.ContextMode,
			TraceEnabled:     cfg.Trace,
			TracePath:        traceRecordPath(cfg),
			Settings: report.Settings{
				TargetDir:          targetDir,
				ComposeFile:        cfg.Target.ComposeFile,
				HarnessSpec:        cfg.HarnessSpecPath,
				BudgetUSD:          cfg.Budget.MaxUSD,
				PriceInputPerMTok:  cfg.Price.InputPerMTok,
				PriceOutputPerMTok: cfg.Price.OutputPerMTok,
				MaxLLMCalls:        effectiveMaxLLMCalls(cfg),
				MaxRunCalls:        cfg.Budget.MaxRunCalls,
				AttackTimeout:      cfg.AttackTimeout.String(),
			},
		},
	}
}

// effectiveMaxLLMCalls is the per-invocation call cap the engine will use.
func effectiveMaxLLMCalls(cfg Config) int {
	if cfg.MaxLLMCalls != 0 {
		return cfg.MaxLLMCalls
	}
	return cfg.Budget.MaxLLMCalls
}

func (s *runState) start(stage core.Stage) {
	s.stage = stage
	s.manifest.StartStage(stage, s.now())
	s.events.Emit(core.Event{Kind: core.EventStageStarted, Stage: string(stage)})
}

func (s *runState) end(stage core.Stage, status core.StageStatus, detail string) {
	s.manifest.EndStage(stage, status, detail, s.now())
	s.events.Emit(core.Event{Kind: core.EventStageEnded, Stage: string(stage), Status: string(status), Detail: detail})
}

// emitNotes publishes each note as an event of kind (gap or warning) for
// stage, after the stage has recorded it.
func (s *runState) emitNotes(kind core.EventKind, stage core.Stage, notes []string) {
	for _, n := range notes {
		s.events.Emit(core.Event{Kind: kind, Stage: string(stage), Detail: n})
	}
}

// emitVerdicts publishes one oracle_verdict per candidate from the settled
// confirmed and unconfirmed lists. For a confirmed candidate Oracle is the
// confirming kind (its first non-replay evidence); for any other it is left
// empty and Detail carries the per-oracle notes.
func (s *runState) emitVerdicts() {
	s.verdictsEmitted = true
	for _, f := range s.in.Confirmed {
		ev := core.Event{Kind: core.EventOracleVerdict, Stage: string(core.StageConfirm), CandidateID: f.ID,
			Class: string(f.Class), Title: f.Title, Verdict: string(core.VerdictConfirmed)}
		for _, e := range f.Confirmation.Evidence {
			if e.Kind != core.OracleReplay {
				ev.Oracle = string(e.Kind)
				break
			}
		}
		s.events.Emit(ev)
	}
	for _, u := range s.in.Unconfirmed {
		s.events.Emit(core.Event{Kind: core.EventOracleVerdict, Stage: string(core.StageConfirm), CandidateID: u.ID,
			Class: string(u.Class), Title: u.Title, Verdict: u.Verdict, Detail: joinNotes(u.Notes)})
	}
}

// writeEvents writes events.jsonl from the run's event record. It is
// observational output: a failure is logged and never changes the run's
// status or run.json.
func (s *runState) writeEvents(ctx context.Context) {
	if err := report.WriteEvents(s.outDir, s.events.Events()); err != nil {
		s.log.ErrorContext(ctx, "pipeline: write events.jsonl", "err", err)
	}
}

// stages runs sandbox through confirm, returning early when a stage fails in a
// way that makes the rest meaningless.
func (s *runState) stages(ctx context.Context) {
	rt := s.rt

	// Stage: sandbox.
	s.start(core.StageSandbox)
	if err := rt.Boot(ctx); err != nil {
		s.end(core.StageSandbox, core.StatusFailed, "boot failed: "+err.Error())
		s.log.ErrorContext(ctx, "pipeline: sandbox boot failed", "err", err)
		return
	}
	s.end(core.StageSandbox, core.StatusComplete, "")
	meta := rt.Meta()
	s.in.EntryService, s.in.EntryPort = meta.EntryService, meta.EntryPort
	s.in.SafetyChanges = meta.SafetyChanges
	s.in.CapGrants = meta.CapGrants

	// Stage: recon.
	s.start(core.StageRecon)
	pack, err := rt.Recon(ctx)
	if err != nil {
		s.end(core.StageRecon, core.StatusFailed, "recon failed: "+err.Error())
		s.log.ErrorContext(ctx, "pipeline: recon failed", "err", err)
		return
	}
	s.in.ReconGaps = pack.Gaps
	s.emitNotes(core.EventGap, core.StageRecon, pack.Gaps)
	if len(pack.Gaps) > 0 {
		s.end(core.StageRecon, core.StatusPartial, fmt.Sprintf("%d gap(s)", len(pack.Gaps)))
	} else {
		s.end(core.StageRecon, core.StatusComplete, "")
	}

	// Stage: oracle.
	s.start(core.StageOracle)
	o, err := rt.SeedOracles(ctx)
	if err != nil {
		s.end(core.StageOracle, core.StatusFailed, "oracle seeding failed: "+err.Error())
		s.log.ErrorContext(ctx, "pipeline: oracle seeding failed", "err", err)
		return
	}
	s.oracles = o
	s.in.OracleNotes = o.Notes
	s.emitNotes(core.EventWarning, core.StageOracle, o.Notes)
	if o.Partial {
		s.end(core.StageOracle, core.StatusPartial, oracleDetail(o.Notes))
	} else {
		s.end(core.StageOracle, core.StatusComplete, "")
	}

	// Stage: attack.
	s.start(core.StageAttack)
	actx, cancel := context.WithTimeout(ctx, s.cfg.AttackTimeout)
	res, aerr := rt.Attack(actx, pack, o)
	cancel()
	s.attack = res
	s.in.Usage = toTokenUsage(res.Usage)
	s.in.AttackGaps = res.Gaps
	status, detail, reason := classifyAttack(aerr, res)
	s.in.StopReason = reason
	// Fail loud when a clean attack sent the target nothing at all. The signal
	// is the proxied-request count — ground truth for what crossed to the
	// target — taken here, at end-of-attack, before StopAttacker and the
	// confirmation replays add their own traffic (so the teardown snapshot
	// would mask this). A clean target honestly yields zero candidates, but a
	// real attack still sends probes: zero traffic means the attacker never
	// acted, which is a gap, not a success. Only a clean finish is downgraded;
	// a cap/timeout stop already carries its own partial status and reason.
	if status == core.StatusComplete && reason == "" {
		if n, ok := s.attackProxyCount(ctx); ok && n == 0 {
			status = core.StatusPartial
			detail = joinNotes(nonEmpty(detail, gapZeroAttackTraffic))
			s.in.AttackGaps = append(s.in.AttackGaps, gapZeroAttackTraffic)
		}
	}
	// One gap event per attack gap that run.json records, including the
	// zero-traffic gap appended above (s.in.AttackGaps, not res.Gaps).
	s.emitNotes(core.EventGap, core.StageAttack, s.in.AttackGaps)
	s.end(core.StageAttack, status, detail)

	// Stage: confirm (always runs on what was collected).
	s.confirm(ctx)
}

// gapZeroAttackTraffic is the attack-stage gap recorded when the attack phase
// crossed zero requests to the target: the attacker produced no traffic at all,
// which is a failure to act, not an honest clean result.
const gapZeroAttackTraffic = "zero proxied target requests during the attack phase"

// attackProxyCount reads the number of requests the logging proxy recorded, as
// ground truth for how much traffic the attack phase sent the target. It must
// be called at end-of-attack, before StopAttacker and the confirmation replays
// add their own traffic. The bool is false when the count cannot be read (no
// harness, or the snapshot failed): the caller then leaves the stage status
// alone rather than fabricate a gap it cannot justify.
func (s *runState) attackProxyCount(ctx context.Context) (int, bool) {
	h := s.rt.Harness()
	if h == nil {
		return 0, false
	}
	entries, err := h.ProxyLog(ctx)
	if err != nil {
		s.log.DebugContext(ctx, "pipeline: attack-phase proxy-log snapshot failed", "err", err)
		return 0, false
	}
	return len(entries), true
}

// confirm ends the agent's influence, then confirms every candidate through
// the oracle harness. Candidates get their run-unique IDs first, so even a
// confirmation that cannot run lists them, as unconfirmed with the reason.
func (s *runState) confirm(ctx context.Context) {
	s.start(core.StageConfirm)
	candidates := assignIDs(s.cfg.RunID, s.attack.Findings)
	s.in.CandidateCount = len(candidates)

	if err := ctx.Err(); err != nil {
		reason := "run cancelled before confirmation"
		s.in.Unconfirmed = allUnconfirmed(candidates, "not confirmed: "+reason)
		s.emitVerdicts()
		s.end(core.StageConfirm, core.StatusFailed, reason)
		return
	}

	oracles, disabled := s.oracles, map[core.OracleKind]string(nil)
	var degraded string
	switch serr := s.rt.StopAttacker(ctx); {
	case serr == nil:
	case errors.Is(serr, sandbox.ErrOOBSinkDown):
		// The attacker is stopped and the browser reset; only the OOB sink is
		// gone, so confirm everything else and say what was skipped.
		oracles = withoutConfirmer(oracles, core.OracleOOB)
		disabled = map[core.OracleKind]string{core.OracleOOB: "the OOB sink went down when the attacker was stopped"}
		degraded = "OOB oracle disabled: " + serr.Error()
		s.log.WarnContext(ctx, "pipeline: confirming without the OOB oracle", "err", serr)
		s.emitNotes(core.EventWarning, core.StageConfirm, []string{degraded})
	default:
		// The agent's influence may not have ended: confirming now could
		// credit the agent's leftover activity to a replayed PoC.
		reason := "stop attacker failed: " + serr.Error()
		s.in.Unconfirmed = allUnconfirmed(candidates, "not confirmed: "+reason)
		s.emitVerdicts()
		s.end(core.StageConfirm, core.StatusFailed, reason)
		s.log.ErrorContext(ctx, "pipeline: stop attacker failed", "err", serr)
		return
	}

	// Pre-fill the list so a panic inside confirmation still records every
	// candidate (with verdict error) instead of losing them.
	s.in.Unconfirmed = allUnconfirmed(candidates, "not confirmed: confirmation did not finish")
	confirmed, unconfirmed, status, detail := confirmCandidates(ctx, s.rt.Harness(), oracles, disabled, candidates)
	s.in.Confirmed, s.in.Unconfirmed = confirmed, unconfirmed
	if degraded != "" {
		if status == core.StatusComplete {
			status = core.StatusPartial
		}
		detail = joinNotes(nonEmpty(degraded, detail))
	}
	s.emitVerdicts()
	s.end(core.StageConfirm, status, detail)
}

// teardown takes the final proxy-log snapshot and removes everything the
// sandbox created, recording the outcome as the teardown stage. Both steps run
// on fresh, bounded contexts detached from ctx, so they happen even after a
// cancel. A failed teardown fails the run: containers may have been left
// behind.
func (s *runState) teardown(ctx context.Context) {
	s.start(core.StageTeardown)
	s.snapshotProxyLog(ctx)
	if err := s.removeSandbox(ctx); err != nil {
		s.end(core.StageTeardown, core.StatusFailed, "teardown failed: "+err.Error())
		s.log.ErrorContext(ctx, "pipeline: teardown failed", "err", err)
		return
	}
	s.end(core.StageTeardown, core.StatusComplete, "")
}

// snapshotProxyLog takes the final proxy-log snapshot on a fresh, bounded
// context detached from ctx.
func (s *runState) snapshotProxyLog(ctx context.Context) {
	pctx, pcancel := context.WithTimeout(context.WithoutCancel(ctx), proxySnapshotTimeout)
	defer pcancel()
	if path, err := s.rt.ProxyLogPath(pctx); err == nil {
		s.in.ProxyLogPath = path
	} else {
		// No snapshot (the sandbox never booted, or it is already gone) only
		// means no proxy.jsonl in the output.
		s.log.DebugContext(ctx, "pipeline: final proxy-log snapshot failed", "err", err)
	}
}

// removeSandbox calls Runtime.Teardown on a fresh, bounded context detached
// from ctx. tornDown is set just before the call: from then on recovery must
// not call Teardown again, and until then it must.
func (s *runState) removeSandbox(ctx context.Context) error {
	tctx, tcancel := context.WithTimeout(context.WithoutCancel(ctx), teardownTimeout)
	defer tcancel()
	s.tornDown = true
	return s.rt.Teardown(tctx)
}

// writeReport writes the run's output. The report stage is marked complete
// only after every other artifact is on disk, and run.json is written last,
// so a run.json on disk always carries the final manifest. If the artifacts
// cannot be written, run.json is still attempted so the failure is recorded.
func (s *runState) writeReport(ctx context.Context) (Result, error) {
	s.start(core.StageReport)
	if err := report.WriteArtifacts(s.outDir, s.in); err != nil {
		s.end(core.StageReport, core.StatusFailed, "write report: "+err.Error())
		s.manifest.Ended = s.now()
		s.writeEvents(ctx)
		if jerr := report.WriteRunJSON(s.outDir, s.in); jerr != nil {
			s.log.ErrorContext(ctx, "pipeline: write run.json after a report failure", "err", jerr)
		}
		return s.result(core.StatusFailed), fmt.Errorf("pipeline: write run output: %w", err)
	}
	s.end(core.StageReport, core.StatusComplete, "")
	s.manifest.Ended = s.now()
	s.writeEvents(ctx)
	if err := report.WriteRunJSON(s.outDir, s.in); err != nil {
		return s.result(core.StatusFailed), fmt.Errorf("pipeline: write run.json: %w", err)
	}
	return s.result(s.manifest.Overall()), nil
}

// recoverPanic turns a panic into a failed stage and a failed run: the stage
// that panicked is marked failed, the sandbox is torn down if Teardown was not
// yet called, and the report is written if the panic did not come from writing
// it. Each of those steps is itself guarded, so a second panic cannot escape.
//
// A panic inside the teardown stage before Teardown was called (in the
// proxy-log snapshot) skips straight to removing the sandbox, as does a panic
// in the snapshot of the teardown run here: retrying the step that panicked
// would only panic again and leave the containers behind.
func (s *runState) recoverPanic(ctx context.Context, p any) (Result, error) {
	stage := s.stage
	s.log.ErrorContext(ctx, "pipeline: panic", "stage", stage, "panic", p, "stack", string(debug.Stack()))
	if stage == core.StageConfirm && !s.verdictsEmitted {
		// run.json lists the candidates confirmation had recorded (the
		// pre-filled "did not finish" errors); publish the same verdicts.
		s.guard(ctx, "verdict events", s.emitVerdicts)
	}
	s.end(stage, core.StatusFailed, fmt.Sprintf("panic: %v", p))
	var teardownPanic any
	if stage == core.StageTeardown {
		teardownPanic = p
	} else if !s.tornDown {
		teardownPanic = s.guard(ctx, "teardown", func() { s.teardown(ctx) })
	}
	switch {
	case !s.tornDown:
		s.guard(ctx, "sandbox removal", func() { s.removeAfterPanic(ctx, teardownPanic) })
	case teardownPanic != nil && stage != core.StageTeardown:
		// Teardown itself panicked during recovery: not retried.
		s.end(core.StageTeardown, core.StatusFailed, fmt.Sprintf("panic: %v", teardownPanic))
	}
	if stage != core.StageReport {
		s.guard(ctx, "report", func() { _, _ = s.writeReport(ctx) })
	}
	return s.result(core.StatusFailed), fmt.Errorf("pipeline: panic during %s stage: %v", stage, p)
}

// removeAfterPanic removes the sandbox after the teardown stage panicked
// before calling Teardown, and records the stage as failed with both the
// panic and the removal outcome.
func (s *runState) removeAfterPanic(ctx context.Context, p any) {
	detail := fmt.Sprintf("panic: %v", p)
	if err := s.removeSandbox(ctx); err != nil {
		detail += "; teardown failed: " + err.Error()
		s.log.ErrorContext(ctx, "pipeline: teardown after a panic failed", "err", err)
	} else {
		detail += "; sandbox removed after the panic"
	}
	s.end(core.StageTeardown, core.StatusFailed, detail)
}

// guard runs f, logging rather than propagating a panic from it, and returns
// the recovered panic value (nil if f returned normally).
func (s *runState) guard(ctx context.Context, what string, f func()) (recovered any) {
	defer func() {
		if p := recover(); p != nil {
			s.log.ErrorContext(ctx, "pipeline: panic while recovering", "step", what, "panic", p)
			recovered = p
		}
	}()
	f()
	return nil
}

// result builds the Result; overall is passed in because a failed write fails
// the run whatever the manifest says.
func (s *runState) result(overall core.StageStatus) Result {
	return Result{
		RunID:          s.cfg.RunID,
		Dir:            s.outDir,
		Manifest:       s.manifest,
		Overall:        overall,
		Confirmed:      s.in.Confirmed,
		CandidateCount: len(s.attack.Findings),
	}
}

// classifyAttack turns the engine's run-ending error into an attack-stage
// status. A clean finish is complete; a USD-budget stop, a run-global LLM-call
// budget stop, a per-invocation call-cap stop, a priced model that reported no
// usage (the USD cap cannot be enforced), a contentless model response that
// stopped one agent, or the attack timeout is partial (confirmation still runs
// on what was collected); any other error is failed.
func classifyAttack(err error, res agent.Result) (core.StageStatus, string, string) {
	if err == nil {
		return core.StatusComplete, "", res.Stopped
	}
	switch {
	case errors.Is(err, agent.ErrBudgetExceeded):
		return core.StatusPartial, "budget exceeded", "budget"
	case errors.Is(err, agent.ErrRunCallBudgetExceeded):
		return core.StatusPartial, "run LLM-call budget exceeded", "run_call_budget"
	case errors.Is(err, adkagent.ErrLLMCallsLimitExceeded):
		return core.StatusPartial, "LLM call cap reached", "max_llm_calls"
	case errors.Is(err, agent.ErrUsageUnreported):
		return core.StatusPartial, "USD cap cannot be enforced: the model reported no token usage", "usage_unreported"
	case errors.Is(err, agent.ErrContentlessResponse):
		return core.StatusPartial, "an agent ended on a contentless model response (likely context-window exhaustion); the affected agent was stopped and collected candidates kept", "contentless_response"
	case errors.Is(err, context.DeadlineExceeded):
		return core.StatusPartial, "attack wall-clock timeout", "attack_timeout"
	case errors.Is(err, context.Canceled):
		return core.StatusPartial, "attack cancelled", "cancelled"
	default:
		return core.StatusFailed, "attack failed: " + err.Error(), res.Stopped
	}
}

// assignIDs gives each candidate its run-unique ID (<run-id>-NNN), in
// submission order.
func assignIDs(runID string, candidates []core.Finding) []core.Finding {
	out := make([]core.Finding, len(candidates))
	for i, c := range candidates {
		c.ID = core.CandidateID(runID, i+1)
		out[i] = c
	}
	return out
}

// allUnconfirmed lists every candidate as unconfirmed with one note, for a
// confirmation that could not run.
func allUnconfirmed(candidates []core.Finding, note string) []report.Unconfirmed {
	out := make([]report.Unconfirmed, 0, len(candidates))
	for _, c := range candidates {
		out = append(out, report.Unconfirmed{ID: c.ID, Class: c.Class, Title: c.Title, Verdict: report.VerdictError, Notes: []string{note}})
	}
	return out
}

// withoutConfirmer returns o with the confirmer of one kind removed.
func withoutConfirmer(o Oracles, kind core.OracleKind) Oracles {
	confirmers := make(map[core.OracleKind]core.Oracle, len(o.Confirmers))
	for k, v := range o.Confirmers {
		if k != kind {
			confirmers[k] = v
		}
	}
	o.Confirmers = confirmers
	return o
}

// confirmCandidates tries to confirm each candidate (already carrying its
// run-unique ID). For each it walks its class's module oracle kinds in order,
// skips replay and any kind not wired, then the evidence-selected kinds its PoC
// could carry the signal for (see evidenceKinds), and asks each wired
// (replay-wrapped) oracle in turn; the first confirmation wins. Every
// Confirm goes through harness, the oracle harness. disabled names kinds
// switched off for this run, with the reason, so their notes say why rather
// than "not wired". An infrastructure error on one candidate makes the stage
// partial and is recorded; if every candidate errored, the stage failed.
func confirmCandidates(ctx context.Context, harness core.Harness, oracles Oracles, disabled map[core.OracleKind]string, candidates []core.Finding) ([]core.Finding, []report.Unconfirmed, core.StageStatus, string) {
	registry := agent.DefaultRegistry()

	var (
		confirmed   []core.Finding
		unconfirmed []report.Unconfirmed
		errCount    int
	)
	for _, cand := range candidates {
		notes, conf, sawErr, ran := confirmOne(ctx, registry, harness, oracles, disabled, cand)
		if sawErr {
			errCount++
		}
		if conf != nil {
			cand.Confirmation = *conf
			confirmed = append(confirmed, cand)
			continue
		}
		verdict := report.VerdictUnconfirmed
		switch {
		case sawErr:
			// An oracle or the sandbox failed (a Reset, or the oracle path
			// refusing with ErrOracleNotReady after one): no verdict was reached.
			verdict = report.VerdictError
		case ran == 0:
			// No applicable oracle actually ran (every listed kind was disabled,
			// not wired, or the class has no module or confirming oracle); the
			// notes say why. A refutation by an oracle that did run stays
			// unconfirmed even when another listed kind was skipped.
			verdict = report.VerdictNotEvaluated
		}
		unconfirmed = append(unconfirmed, report.Unconfirmed{
			ID:      cand.ID,
			Class:   cand.Class,
			Title:   cand.Title,
			Verdict: verdict,
			Notes:   notes,
		})
	}

	status := core.StatusComplete
	detail := ""
	switch {
	case len(candidates) > 0 && len(confirmed) == 0 && errCount == len(candidates):
		status, detail = core.StatusFailed, fmt.Sprintf("every candidate (%d) hit an infrastructure error during confirmation", len(candidates))
	case errCount > 0:
		status, detail = core.StatusPartial, fmt.Sprintf("%d candidate(s) hit an infrastructure error during confirmation", errCount)
	}
	return confirmed, unconfirmed, status, detail
}

// confirmOne tries to confirm a single candidate. It returns the per-oracle
// notes, the confirming confirmation (nil if none confirmed), whether any
// oracle returned an infrastructure error, and how many applicable oracles
// actually ran. ran == 0 means none could run (every listed kind was disabled,
// not wired, or the class has no module or confirming oracle), which is the
// only case that is not_evaluated rather than a refutation.
//
// The oracles tried are the class module's own kinds, in module order, followed
// by the evidence-selected kinds (see evidenceKinds). Only the module's own
// kinds count toward ran and are reported as not wired or disabled; an
// evidence-selected oracle can add a confirmation or an infrastructure error,
// but running or skipping one never turns a not_evaluated candidate into a
// refuted one, and never changes what the class's own oracles would report.
func confirmOne(ctx context.Context, registry *agent.Registry, harness core.Harness, oracles Oracles, disabled map[core.OracleKind]string, cand core.Finding) (notes []string, conf *core.Confirmation, sawErr bool, ran int) {
	module, ok := registry.Module(cand.Class)
	if !ok {
		return []string{fmt.Sprintf("no specialist module for class %s", cand.Class)}, nil, false, 0
	}
	moduleKinds := module.OracleKinds()
	skipped := false
	for _, kind := range moduleKinds {
		if kind == core.OracleReplay {
			continue // replay is the wrapper, not a selectable confirmer
		}
		if why, off := disabled[kind]; off {
			notes = append(notes, fmt.Sprintf("%s oracle disabled: %s", kind, why))
			skipped = true
			continue
		}
		or, wired := oracles.Confirmers[kind]
		if !wired {
			notes = append(notes, fmt.Sprintf("%s oracle not wired", kind))
			skipped = true
			continue
		}
		c, err := confirmWith(ctx, harness, or, cand.PoC)
		ran++
		if err != nil {
			sawErr = true
			notes = append(notes, fmt.Sprintf("%s oracle error: %v", kind, err))
			continue
		}
		if c.Verdict == core.VerdictConfirmed {
			return notes, &c, sawErr, ran
		}
		notes = append(notes, fmt.Sprintf("%s oracle: unconfirmed", kind))
	}
	if ran == 0 && !skipped {
		notes = append(notes, fmt.Sprintf("class %s has no confirming oracle", cand.Class))
	}

	// The class label is the agent's (or its specialist's) claim and can be
	// wrong: a path traversal found by the SSRF specialist reads the canary but
	// is tagged ssrf, whose module never runs the canary oracle. Offer the PoC
	// to every other wired oracle whose signal it could carry.
	for _, kind := range evidenceKinds(moduleKinds, cand.PoC) {
		if _, off := disabled[kind]; off {
			continue
		}
		or, wired := oracles.Confirmers[kind]
		if !wired {
			continue
		}
		c, err := confirmWith(ctx, harness, or, cand.PoC)
		if err != nil {
			sawErr = true
			notes = append(notes, fmt.Sprintf("%s oracle (evidence-selected) error: %v", kind, err))
			continue
		}
		if c.Verdict == core.VerdictConfirmed {
			return notes, &c, sawErr, ran
		}
		notes = append(notes, fmt.Sprintf("%s oracle (evidence-selected): unconfirmed", kind))
	}
	return notes, nil, sawErr, ran
}

// confirmWith runs one oracle's Confirm under the per-oracle confirm timeout.
func confirmWith(ctx context.Context, harness core.Harness, or core.Oracle, poc core.PoC) (core.Confirmation, error) {
	cctx, cancel := context.WithTimeout(ctx, confirmTimeout)
	defer cancel()
	return or.Confirm(cctx, harness, poc)
}

// evidenceKinds returns the oracle kinds, beyond the class module's own, that a
// PoC could carry the signal for, in a fixed order (canary, oob, browser) so the
// per-candidate oracle set and the winning verdict are deterministic. Replay is
// never listed: it wraps every confirmer.
//
// Each gate is no stricter than the check the oracle makes first thing in its
// own Confirm, so a skipped oracle is one that would have returned unconfirmed
// before firing anything, and the selection only decides whether a Reset is
// spent on it. The gates are not evidence of an exploit. Confirmation is
// decided by the oracle's own signal (a confirm-time canary, a confirm-time OOB
// callback, script run in the victim browser), never by the class label or by
// poc.Expect.
func evidenceKinds(moduleKinds []core.OracleKind, poc core.PoC) []core.OracleKind {
	has := func(k core.OracleKind) bool { return slices.Contains(moduleKinds, k) }
	var out []core.OracleKind
	if len(poc.Requests) > 0 && !has(core.OracleCanary) {
		out = append(out, core.OracleCanary)
	}
	if len(poc.Requests) > 0 && len(poc.Expect) > 0 && !has(core.OracleOOB) {
		out = append(out, core.OracleOOB)
	}
	if poc.Victim != nil && !has(core.OracleBrowser) {
		out = append(out, core.OracleBrowser)
	}
	return out
}

// oracleDetail joins the oracle-stage notes into a one-line detail.
func oracleDetail(notes []string) string {
	if len(notes) == 0 {
		return "degraded"
	}
	return joinNotes(notes)
}

func joinNotes(notes []string) string { return strings.Join(notes, "; ") }

// nonEmpty returns the non-empty strings among ss, in order.
func nonEmpty(ss ...string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// toTokenUsage maps the agent engine's usage into the report's token usage.
func toTokenUsage(u agent.Usage) report.TokenUsage {
	return report.TokenUsage{
		PromptTokens: u.PromptTokens,
		OutputTokens: u.OutputTokens,
		TotalTokens:  u.PromptTokens + u.OutputTokens,
		USD:          u.USD,
		LLMCalls:     u.LLMCalls,
	}
}
