package core

import "context"

// Experience is one human-readable, versioned playbook distilled from a single
// harness-confirmed exploit: the signals that were observed, the payload
// sequence that worked, and the oracle that fired. The design rule (Phase 6) is
// that only confirmed exploits ever become experiences, so the agent can never
// reinforce its own hallucinations.
type Experience struct {
	ID        string     `json:"id"`
	Version   int        `json:"version"`
	Class     VulnClass  `json:"class"`
	Signals   string     `json:"signals"`    // what to look for
	Payload   PoC        `json:"payload"`    // the sequence that worked
	OracleRef OracleKind `json:"oracle_ref"` // which oracle confirmed it
}

// ExperienceQuery selects relevant experiences before an attack.
type ExperienceQuery struct {
	Class VulnClass
	// Hints are free-text signals about the current target used to rank
	// experiences; implementations may ignore them.
	Hints []string
}

// ExperienceStore is the reserved hook for verified-experience learning
// (Phase 6). The planner/specialists Retrieve before attacking and the
// validator Records after a confirmed exploit. It is defined now so the agent
// and oracle slices can depend on the shape; v1 wires the no-op implementation
// only, and the main ablation always runs with learning disabled to avoid
// train/test leakage.
type ExperienceStore interface {
	// Retrieve returns experiences relevant to the query, best-ranked first.
	Retrieve(ctx context.Context, q ExperienceQuery) ([]Experience, error)

	// Record persists an experience distilled from a confirmed exploit.
	Record(ctx context.Context, exp Experience) error
}

// NoopExperienceStore is the v1 implementation: it stores nothing and returns
// nothing. It lets every call site use an ExperienceStore unconditionally
// without a nil check, and guarantees learning is genuinely off (not merely
// unused) in the main experiment.
type NoopExperienceStore struct{}

// Retrieve always returns no experiences.
func (NoopExperienceStore) Retrieve(context.Context, ExperienceQuery) ([]Experience, error) {
	return nil, nil
}

// Record discards the experience and reports success.
func (NoopExperienceStore) Record(context.Context, Experience) error { return nil }

// Compile-time check that the no-op satisfies the interface.
var _ ExperienceStore = NoopExperienceStore{}
