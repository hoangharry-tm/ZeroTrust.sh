package pipeline

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	adkagent "google.golang.org/adk/v2/agent"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
)

// runWith drives the stage sequence against rt. It is the testable core: a fake
// runtime lets a unit test exercise every status transition, the exit status
// and teardown without Docker.
func runWith(ctx context.Context, cfg Config, rt Runtime) (Result, error) {
	cfg, err := cfg.prepare()
	if err != nil {
		return Result{Overall: core.StatusFailed}, err
	}
	log := cfg.Logger
	now := cfg.now
	manifest := core.NewRunManifest(cfg.RunID, now())
	manifest.ContextMode = cfg.ContextMode
	manifest.Provider = cfg.Provider
	manifest.Model = cfg.Model
	outDir := filepath.Join(cfg.OutputRoot, cfg.RunID)

	// Everything the report needs, filled in as the stages run.
	in := report.Input{
		RunID:            cfg.RunID,
		ZeroTrustVersion: zerotrustVersion(),
		Manifest:         manifest,
		DockerVersion:    cfg.DockerVersion,
		ComposeVersion:   cfg.ComposeVersion,
		Scanners:         cfg.toolInfoMap(),
		Provider:         cfg.Provider,
		Model:            cfg.Model,
		ContextMode:      cfg.ContextMode,
	}

	// Teardown always runs, on a fresh context so it fires even on cancel, and
	// takes a final proxy-log snapshot first so an aborted run still captures it
	// in the state dir before the containers go away.
	defer func() {
		tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), teardownTimeout)
		defer cancel()
		if _, perr := rt.ProxyLogPath(tctx); perr != nil {
			log.DebugContext(ctx, "pipeline: final proxy-log snapshot failed", "err", perr)
		}
		if terr := rt.Teardown(tctx); terr != nil {
			log.WarnContext(ctx, "pipeline: teardown failed", "err", terr)
		}
	}()

	var (
		pack        core.ContextPack
		oracles     Oracles
		attack      agent.Result
		stopReason  string
		confirmed   []core.Finding
		unconfirmed []report.Unconfirmed
	)

	stages := func() (stop bool) {
		// Stage: sandbox.
		manifest.StartStage(core.StageSandbox, now())
		if err := rt.Boot(ctx); err != nil {
			manifest.EndStage(core.StageSandbox, core.StatusFailed, "boot failed: "+err.Error(), now())
			log.ErrorContext(ctx, "pipeline: sandbox boot failed", "err", err)
			return true
		}
		manifest.EndStage(core.StageSandbox, core.StatusComplete, "", now())
		meta := rt.Meta()
		in.EntryService, in.EntryPort = meta.EntryService, meta.EntryPort
		in.SafetyChanges = meta.SafetyChanges

		// Stage: recon.
		manifest.StartStage(core.StageRecon, now())
		p, rerr := rt.Recon(ctx)
		if rerr != nil {
			manifest.EndStage(core.StageRecon, core.StatusFailed, "recon failed: "+rerr.Error(), now())
			log.ErrorContext(ctx, "pipeline: recon failed", "err", rerr)
			return true
		}
		pack = p
		in.ReconGaps = pack.Gaps
		if len(pack.Gaps) > 0 {
			manifest.EndStage(core.StageRecon, core.StatusPartial, fmt.Sprintf("%d gap(s)", len(pack.Gaps)), now())
		} else {
			manifest.EndStage(core.StageRecon, core.StatusComplete, "", now())
		}

		// Stage: oracle.
		manifest.StartStage(core.StageOracle, now())
		o, oerr := rt.SeedOracles(ctx)
		if oerr != nil {
			manifest.EndStage(core.StageOracle, core.StatusFailed, "oracle seeding failed: "+oerr.Error(), now())
			log.ErrorContext(ctx, "pipeline: oracle seeding failed", "err", oerr)
			return true
		}
		oracles = o
		in.OracleNotes = oracles.Notes
		if oracles.Partial {
			manifest.EndStage(core.StageOracle, core.StatusPartial, oracleDetail(oracles.Notes), now())
		} else {
			manifest.EndStage(core.StageOracle, core.StatusComplete, "", now())
		}

		// Stage: attack.
		manifest.StartStage(core.StageAttack, now())
		actx, cancel := context.WithTimeout(ctx, cfg.AttackTimeout)
		res, aerr := rt.Attack(actx, pack, oracles)
		cancel()
		attack = res
		status, detail, reason := classifyAttack(aerr, res)
		stopReason = reason
		in.StopReason = reason
		manifest.EndStage(core.StageAttack, status, detail, now())

		// Stage: confirm (always runs on what was collected).
		manifest.StartStage(core.StageConfirm, now())
		if serr := rt.StopAttacker(ctx); serr != nil {
			manifest.EndStage(core.StageConfirm, core.StatusFailed, "stop attacker failed: "+serr.Error(), now())
			log.ErrorContext(ctx, "pipeline: stop attacker failed", "err", serr)
			return true
		}
		cf, unc, cstatus, cdetail := confirmCandidates(ctx, cfg, rt, oracles, attack.Findings)
		confirmed, unconfirmed = cf, unc
		manifest.EndStage(core.StageConfirm, cstatus, cdetail, now())
		return false
	}
	stages()

	// Assemble the report inputs from whatever the stages produced.
	in.Usage = toTokenUsage(attack.Usage)
	in.CandidateCount = len(attack.Findings)
	in.Confirmed = confirmed
	in.Unconfirmed = unconfirmed
	if stopReason != "" {
		in.StopReason = stopReason
	}

	// Capture the proxy log before the report stage, while the sandbox is still
	// up, so report.Write can copy it into the run directory. A missing log
	// (the sandbox never booted) just means no proxy.jsonl in the output.
	if path, perr := rt.ProxyLogPath(ctx); perr == nil {
		in.ProxyLogPath = path
	} else {
		log.DebugContext(ctx, "pipeline: proxy-log snapshot for report failed", "err", perr)
	}

	// Stage: report. Marked complete before the write (the manifest it records
	// cannot yet know the write succeeded); a write failure fails the run.
	manifest.StartStage(core.StageReport, now())
	manifest.EndStage(core.StageReport, core.StatusComplete, "", now())
	manifest.Ended = now()
	reportErr := report.Write(outDir, in)

	result := Result{
		RunID:          cfg.RunID,
		Dir:            outDir,
		Manifest:       manifest,
		Overall:        manifest.Overall(),
		Confirmed:      confirmed,
		CandidateCount: len(attack.Findings),
	}
	if reportErr != nil {
		result.Overall = core.StatusFailed
		return result, fmt.Errorf("pipeline: write run output: %w", reportErr)
	}
	return result, nil
}

// classifyAttack turns the engine's run-ending error into an attack-stage
// status. A clean finish is complete; a budget stop, a call-cap stop or the
// attack timeout is partial (confirmation still runs on what was collected);
// any other error is failed.
func classifyAttack(err error, res agent.Result) (core.StageStatus, string, string) {
	if err == nil {
		return core.StatusComplete, "", res.Stopped
	}
	switch {
	case errors.Is(err, agent.ErrBudgetExceeded):
		return core.StatusPartial, "budget exceeded", "budget"
	case errors.Is(err, adkagent.ErrLLMCallsLimitExceeded):
		return core.StatusPartial, "LLM call cap reached", "max_llm_calls"
	case errors.Is(err, context.DeadlineExceeded):
		return core.StatusPartial, "attack wall-clock timeout", "attack_timeout"
	case errors.Is(err, context.Canceled):
		return core.StatusPartial, "attack cancelled", "cancelled"
	default:
		return core.StatusFailed, "attack failed: " + err.Error(), res.Stopped
	}
}

// confirmCandidates assigns each candidate a run-unique ID and tries to confirm
// it. For each candidate it walks its class's module oracle kinds in order,
// skips replay and any kind not wired, and asks the first wired (replay-wrapped)
// oracle that confirms. The first confirmation wins. An infrastructure error on
// one candidate makes the stage partial and is recorded; if every candidate
// errored, the stage failed.
func confirmCandidates(ctx context.Context, cfg Config, rt Runtime, oracles Oracles, candidates []core.Finding) ([]core.Finding, []report.Unconfirmed, core.StageStatus, string) {
	registry := agent.DefaultRegistry()
	harness := rt.Harness()

	var (
		confirmed   []core.Finding
		unconfirmed []report.Unconfirmed
		errCount    int
	)
	for i, cand := range candidates {
		cand.ID = fmt.Sprintf("%s-%03d", cfg.RunID, i+1)
		notes, conf, sawErr := confirmOne(ctx, registry, harness, oracles, cand)
		if sawErr {
			errCount++
		}
		if conf != nil {
			cand.Confirmation = *conf
			confirmed = append(confirmed, cand)
			continue
		}
		unconfirmed = append(unconfirmed, report.Unconfirmed{
			ID:    cand.ID,
			Class: cand.Class,
			Title: cand.Title,
			Notes: notes,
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
// notes, the confirming confirmation (nil if none confirmed), and whether any
// oracle returned an infrastructure error.
func confirmOne(ctx context.Context, registry *agent.Registry, harness core.Harness, oracles Oracles, cand core.Finding) ([]string, *core.Confirmation, bool) {
	module, ok := registry.Module(cand.Class)
	if !ok {
		return []string{fmt.Sprintf("no specialist module for class %s", cand.Class)}, nil, false
	}
	var (
		notes  []string
		sawErr bool
	)
	for _, kind := range module.OracleKinds() {
		if kind == core.OracleReplay {
			continue // replay is the wrapper, not a selectable confirmer
		}
		or, wired := oracles.Confirmers[kind]
		if !wired {
			notes = append(notes, fmt.Sprintf("%s oracle not wired", kind))
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, confirmTimeout)
		conf, err := or.Confirm(cctx, harness, cand.PoC)
		cancel()
		if err != nil {
			sawErr = true
			notes = append(notes, fmt.Sprintf("%s oracle error: %v", kind, err))
			continue
		}
		if conf.Verdict == core.VerdictConfirmed {
			return notes, &conf, sawErr
		}
		notes = append(notes, fmt.Sprintf("%s oracle: unconfirmed", kind))
	}
	return notes, nil, sawErr
}

// oracleDetail joins the oracle-stage notes into a one-line detail.
func oracleDetail(notes []string) string {
	if len(notes) == 0 {
		return "degraded"
	}
	return joinNotes(notes)
}

func joinNotes(notes []string) string {
	out := ""
	for i, n := range notes {
		if i > 0 {
			out += "; "
		}
		out += n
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
