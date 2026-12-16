// Package report writes a run's output tree, runs/<id>/: the machine-readable
// run.json manifest, a SARIF 2.1.0 file of the confirmed findings, a
// human-readable report.md, the sandbox proxy log, and one PoC file per
// confirmed finding.
//
// The database-is-the-product stance of v1 is gone here: a v2 run's record is
// this directory. Everything the reporter writes is derived from values the
// pipeline hands it; the reporter owns the file formats and nothing else. Only
// oracle-confirmed findings reach findings.sarif and pocs/ — a candidate the
// oracles could not confirm is recorded in run.json with its notes, never as a
// reported vulnerability.
package report

import (
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TokenUsage is this run's LLM accounting, mirrored from the agent engine's
// Usage but kept here so report does not depend on internal/agent.
type TokenUsage struct {
	PromptTokens int64   `json:"prompt_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	TotalTokens  int64   `json:"total_tokens"`
	USD          float64 `json:"usd"`
	LLMCalls     int     `json:"llm_calls"`
}

// ToolInfo is one resolved external tool: the path the run used and its version.
type ToolInfo struct {
	Path    string `json:"path,omitempty"`
	Version string `json:"version,omitempty"`
}

// Unconfirmed is a candidate finding the oracles did not confirm, with the
// per-oracle notes that explain why. It is recorded in run.json so a reviewer
// can see what was tried and dropped, not silently discarded.
type Unconfirmed struct {
	ID    string         `json:"id"`
	Class core.VulnClass `json:"class"`
	Title string         `json:"title,omitempty"`
	// Verdict is VerdictUnconfirmed when at least one applicable oracle ran and
	// none confirmed (a refutation), even if another listed oracle kind was
	// skipped; VerdictError when confirmation could not be completed (an oracle
	// or the sandbox failed, e.g. a Reset, or confirmation never ran or did not
	// finish); VerdictNotEvaluated only when no applicable oracle ran at all,
	// because every one was disabled, not wired, or the class has no module or
	// confirming oracle (the notes say why). Neither error nor not_evaluated is
	// evidence that the candidate is a false positive.
	Verdict string   `json:"verdict"`
	Notes   []string `json:"notes,omitempty"`
}

// Per-candidate verdicts of an Unconfirmed entry.
const (
	VerdictUnconfirmed  = "unconfirmed"
	VerdictError        = "error"
	VerdictNotEvaluated = "not_evaluated"
)

// Settings records how the run was configured, so a run.json can be read (and
// re-run) without the command line that produced it. Prices are the caller's
// input (USD per million tokens); zero for a local model.
type Settings struct {
	TargetDir          string  `json:"target_dir,omitempty"`
	ComposeFile        string  `json:"compose_file,omitempty"`
	HarnessSpec        string  `json:"harness_spec,omitempty"` // "" when the run had none
	BudgetUSD          float64 `json:"budget_usd"`
	PriceInputPerMTok  float64 `json:"price_input_per_mtok"`
	PriceOutputPerMTok float64 `json:"price_output_per_mtok"`
	MaxLLMCalls        int     `json:"max_llm_calls"`
	// MaxRunCalls is the run-global cap on the total number of LLM calls across
	// the whole run; 0 means no call cap (unlimited). It sits beside BudgetUSD as
	// the run's other exploration budget.
	MaxRunCalls   int    `json:"max_run_calls"`
	AttackTimeout string `json:"attack_timeout,omitempty"` // Go duration, e.g. "30m0s"
}

// Input is everything the reporter needs to write runs/<id>/. The pipeline
// assembles it from the manifest, the preflight versions, the agent usage and
// the confirmed/unconfirmed findings.
type Input struct {
	RunID            string
	ZeroTrustVersion string

	// Manifest carries the per-stage status and timings. Required.
	Manifest *core.RunManifest

	// Environment (from preflight).
	DockerVersion  string
	ComposeVersion string
	Scanners       map[string]ToolInfo // tool name -> path + version

	Provider    string
	Model       string
	ContextMode core.ContextMode
	Settings    Settings

	Usage      TokenUsage
	StopReason string // "budget" | "run_call_budget" | "max_llm_calls" | "attack_timeout" | ""

	ReconGaps     []string
	OracleNotes   []string
	AttackGaps    []string // tools the agent engine could not wire (e.g. no OOB listener)
	SafetyChanges []string // settings the compose safety rewrite removed
	CapGrants     []string // per-service capability opt-ins the rewrite applied (weakened hardening)

	EntryService string
	EntryPort    int

	// Confirmed holds the findings an oracle confirmed (the only ones reported).
	Confirmed []core.Finding
	// Unconfirmed records the candidates that were not confirmed, with notes.
	Unconfirmed []Unconfirmed
	// CandidateCount is the total number of candidate findings the agents
	// submitted (confirmed + unconfirmed), for the run record.
	CandidateCount int

	// ProxyLogPath is the sandbox state-dir path of proxy.jsonl to copy into the
	// run directory. Empty when no proxy log was captured.
	ProxyLogPath string

	// TraceEnabled records whether the run captured the raw LLM transcript
	// (--trace). TracePath is the run-dir-relative path it was written to (e.g.
	// "trace/llm.jsonl"), set only when tracing was on. Both go into run.json so
	// a run is self-describing.
	TraceEnabled bool
	TracePath    string
}

// confirmedCount is the number of confirmed findings.
func (in Input) confirmedCount() int { return len(in.Confirmed) }

// artifactVerdict is the run verdict that report.md and findings.sarif show,
// and whether it leaves out the report stage. Both files are written as part
// of the report stage, while it is still pending, and RunManifest.Overall
// counts a pending stage as partial, so a fully complete run would otherwise
// read "partial" in its own report. The in-progress report stage is therefore
// left out; every other stage counts, pending ones included (an aborted run is
// never complete). run.json, written after the report stage ends, carries the
// manifest's own Overall.
func (in Input) artifactVerdict() (verdict core.StageStatus, reportExcluded bool) {
	m := in.Manifest
	stages := make([]core.StageResult, 0, len(m.Stages))
	for _, s := range m.Stages {
		if s.Stage == core.StageReport && s.Status == core.StatusPending {
			reportExcluded = true
			continue
		}
		stages = append(stages, s)
	}
	return (&core.RunManifest{Stages: stages}).Overall(), reportExcluded
}
