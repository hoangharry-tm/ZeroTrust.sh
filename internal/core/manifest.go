package core

import "time"

// Stage names a pipeline stage whose outcome is recorded in the RunManifest.
// The order here is the execution order and the display order.
type Stage string

// The pipeline stages, in execution order.
const (
	StageSandbox  Stage = "sandbox"  // boot + egress self-test
	StageRecon    Stage = "recon"    // static context pack
	StageOracle   Stage = "oracle"   // seed canaries / listeners
	StageAttack   Stage = "attack"   // agent team
	StageConfirm  Stage = "confirm"  // oracle replay of every candidate finding
	StageTeardown Stage = "teardown" // remove every container, network and volume
	StageReport   Stage = "report"   // SARIF/Markdown/run.json
)

// stageOrder is the canonical stage order. Teardown precedes the report so a
// failed teardown is recorded in the run's own output rather than lost after
// it was written.
var stageOrder = []Stage{StageSandbox, StageRecon, StageOracle, StageAttack, StageConfirm, StageTeardown, StageReport}

// StageStatus is the outcome of a stage. The three terminal values are the
// project's "fail loudly" contract: a run that silently skipped a stage must
// not look like success, so every stage ends Complete, Partial or Failed, and
// the overall run reflects the worst of them.
type StageStatus string

const (
	// StatusPending is the initial, not-yet-run state. A manifest that still
	// has pending stages at the end describes an aborted run.
	StatusPending StageStatus = "pending"

	// StatusComplete means the stage did everything it was asked to.
	StatusComplete StageStatus = "complete"

	// StatusPartial means the stage produced usable output but something was
	// skipped or degraded (e.g. one scanner missing). The run can continue but
	// the result is caveated.
	StatusPartial StageStatus = "partial"

	// StatusFailed means the stage did not produce usable output. The run is a
	// failure even if later stages somehow ran.
	StatusFailed StageStatus = "failed"
)

// StageResult records one stage's outcome.
type StageResult struct {
	Stage   Stage       `json:"stage"`
	Status  StageStatus `json:"status"`
	Detail  string      `json:"detail,omitempty"` // why it was partial/failed
	Started time.Time   `json:"started,omitzero"` // omitzero: an unset time must not serialise as year 1
	Ended   time.Time   `json:"ended,omitzero"`
}

// RunManifest records a run's identity and the per-stage status that makes
// partial/failed runs visible. It is serialised into run.json. Construct it
// with NewRunManifest so every stage starts Pending.
//
// A RunManifest is not safe for concurrent mutation: the single orchestrator
// goroutine owns it and calls SetStage as each stage finishes.
type RunManifest struct {
	RunID       string        `json:"run_id"`
	Started     time.Time     `json:"started"`
	Ended       time.Time     `json:"ended,omitzero"`
	ContextMode ContextMode   `json:"context_mode"`
	Model       string        `json:"model,omitempty"`
	Provider    string        `json:"provider,omitempty"`
	Stages      []StageResult `json:"stages"`
}

// NewRunManifest returns a manifest with every known stage set to Pending, so
// an unreached stage is distinguishable from a completed one.
func NewRunManifest(runID string, started time.Time) *RunManifest {
	stages := make([]StageResult, len(stageOrder))
	for i, s := range stageOrder {
		stages[i] = StageResult{Stage: s, Status: StatusPending}
	}
	return &RunManifest{RunID: runID, Started: started, Stages: stages}
}

// SetStage records the outcome of a stage. It updates the existing entry (set
// up by NewRunManifest) or appends one for a stage not in the canonical list.
func (m *RunManifest) SetStage(stage Stage, status StageStatus, detail string) {
	for i := range m.Stages {
		if m.Stages[i].Stage == stage {
			m.Stages[i].Status = status
			m.Stages[i].Detail = detail
			return
		}
	}
	m.Stages = append(m.Stages, StageResult{Stage: stage, Status: status, Detail: detail})
}

// StartStage records when a stage began, leaving its status Pending. The time
// is passed in (rather than read from the clock) so a run's timings come from
// one source and tests stay deterministic.
func (m *RunManifest) StartStage(stage Stage, at time.Time) {
	for i := range m.Stages {
		if m.Stages[i].Stage == stage {
			m.Stages[i].Started = at
			return
		}
	}
	m.Stages = append(m.Stages, StageResult{Stage: stage, Status: StatusPending, Started: at})
}

// EndStage records a stage's final status, detail and end time in one call. It
// preserves any Started time set by StartStage.
func (m *RunManifest) EndStage(stage Stage, status StageStatus, detail string, at time.Time) {
	for i := range m.Stages {
		if m.Stages[i].Stage == stage {
			m.Stages[i].Status = status
			m.Stages[i].Detail = detail
			m.Stages[i].Ended = at
			return
		}
	}
	m.Stages = append(m.Stages, StageResult{Stage: stage, Status: status, Detail: detail, Ended: at})
}

// Overall collapses the per-stage statuses into one run verdict, worst wins:
//   - Failed if any stage failed;
//   - else Partial if any stage is partial or still pending (a pending stage at
//     the end means the run was aborted before reaching it — never success);
//   - else Complete.
//
// A manifest with no stages is Failed: a run that recorded nothing did not
// succeed.
func (m *RunManifest) Overall() StageStatus {
	if len(m.Stages) == 0 {
		return StatusFailed
	}
	sawPartial := false
	for _, s := range m.Stages {
		switch s.Status {
		case StatusFailed:
			return StatusFailed
		case StatusPartial, StatusPending:
			sawPartial = true
		case StatusComplete:
			// counts toward success
		default:
			// An unknown/typo status must never read as success.
			return StatusFailed
		}
	}
	if sawPartial {
		return StatusPartial
	}
	return StatusComplete
}

// Succeeded reports whether the run fully completed every stage.
func (m *RunManifest) Succeeded() bool { return m.Overall() == StatusComplete }
