package report

import "github.com/hoangharry-tm/ZeroTrust.sh/internal/core"

// runRecord is the shape of run.json. It is the run's machine-readable record:
// the manifest (stage statuses and timings) plus everything the pipeline knows
// about how the run was configured and what it produced.
type runRecord struct {
	RunID            string            `json:"run_id"`
	ZeroTrustVersion string            `json:"zerotrust_version,omitempty"`
	Overall          core.StageStatus  `json:"overall"`
	Manifest         *core.RunManifest `json:"manifest"`
	Environment      environment       `json:"environment"`
	Provider         string            `json:"provider,omitempty"`
	Model            string            `json:"model,omitempty"`
	ContextMode      core.ContextMode  `json:"context_mode"`
	Settings         Settings          `json:"settings"`
	Trace            traceInfo         `json:"trace"`
	Usage            TokenUsage        `json:"usage"`
	StopReason       string            `json:"stop_reason,omitempty"`
	Entry            entryRecord       `json:"entry"`
	ReconGaps        []string          `json:"recon_gaps,omitempty"`
	OracleNotes      []string          `json:"oracle_notes,omitempty"`
	AttackGaps       []string          `json:"attack_gaps,omitempty"`
	SafetyChanges    []string          `json:"safety_rewrite_changes,omitempty"`
	CapabilityOptIns []string          `json:"capability_opt_ins,omitempty"`
	CandidateCount   int               `json:"candidate_count"`
	ConfirmedCount   int               `json:"confirmed_count"`
	Confirmed        []confirmedRecord `json:"confirmed,omitempty"`
	Unconfirmed      []Unconfirmed     `json:"unconfirmed_candidates,omitempty"`
}

// traceInfo records whether the run captured the raw LLM transcript and where.
// Enabled is always emitted so a reader can see tracing was off; Path is set
// only when it was on.
type traceInfo struct {
	Enabled bool   `json:"enabled"`
	Path    string `json:"path,omitempty"`
}

// environment records the external toolchain the run resolved through preflight.
type environment struct {
	DockerVersion  string              `json:"docker_version,omitempty"`
	ComposeVersion string              `json:"compose_version,omitempty"`
	Scanners       map[string]ToolInfo `json:"scanners,omitempty"`
}

type entryRecord struct {
	Service string `json:"service,omitempty"`
	Port    int    `json:"port,omitempty"`
}

// confirmedRecord is a confirmed finding's summary in run.json (the full PoC and
// evidence live in pocs/<id>.json).
type confirmedRecord struct {
	ID         string         `json:"id"`
	Class      core.VulnClass `json:"class"`
	Title      string         `json:"title,omitempty"`
	Severity   core.Severity  `json:"severity,omitempty"`
	CWE        string         `json:"cwe,omitempty"`
	Route      string         `json:"route,omitempty"`
	File       string         `json:"file,omitempty"`
	Line       int            `json:"line,omitempty"`
	Specialist string         `json:"specialist,omitempty"`
	PoCPath    string         `json:"poc_path"`
}

// buildRunJSON assembles the run record from the pipeline's Input.
func buildRunJSON(in Input) runRecord {
	rec := runRecord{
		RunID:            in.RunID,
		ZeroTrustVersion: in.ZeroTrustVersion,
		Manifest:         in.Manifest,
		Overall:          in.Manifest.Overall(),
		Environment: environment{
			DockerVersion:  in.DockerVersion,
			ComposeVersion: in.ComposeVersion,
			Scanners:       in.Scanners,
		},
		Provider:         in.Provider,
		Model:            in.Model,
		ContextMode:      in.ContextMode,
		Settings:         in.Settings,
		Trace:            traceInfo{Enabled: in.TraceEnabled, Path: in.TracePath},
		Usage:            in.Usage,
		StopReason:       in.StopReason,
		Entry:            entryRecord{Service: in.EntryService, Port: in.EntryPort},
		ReconGaps:        in.ReconGaps,
		OracleNotes:      in.OracleNotes,
		AttackGaps:       in.AttackGaps,
		SafetyChanges:    in.SafetyChanges,
		CapabilityOptIns: in.CapGrants,
		CandidateCount:   in.CandidateCount,
		ConfirmedCount:   in.confirmedCount(),
		Unconfirmed:      in.Unconfirmed,
	}
	for _, f := range in.Confirmed {
		rec.Confirmed = append(rec.Confirmed, confirmedRecord{
			ID:         f.ID,
			Class:      f.Class,
			Title:      f.Title,
			Severity:   f.Severity,
			CWE:        f.CWE,
			Route:      f.Location.Route,
			File:       f.Location.File,
			Line:       f.Location.Line,
			Specialist: f.Specialist,
			PoCPath:    pocPath(f.ID),
		})
	}
	return rec
}
