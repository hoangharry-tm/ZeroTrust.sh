package core

// SpecialistModule is a pluggable attack domain. Every attack class is a module
// = {agent prompt/skills, typed tool set, oracle kinds, benchmark tag}, and the
// planner drives one module per class it decides to attack. Making this an
// interface (not a config struct) is the extensibility contract: a new domain
// (network testing, reverse engineering) is added later as a new module with
// its own oracle and benchmark, without touching the planner — a domain only
// "counts" once it ships both.
//
// A module describes itself; it does not run the attack. The agent slice
// consumes these descriptors to build the per-class exploit agent, binding the
// named Tools and wiring the OracleKinds. This keeps the agent runtime generic
// and the per-class knowledge in the module.
type SpecialistModule interface {
	// Class is the vulnerability class this module attacks. Unique per module.
	Class() VulnClass

	// SystemPrompt is the base instruction for this class's exploit agent. It
	// is trusted author-written text (not model- or target-derived), so it is
	// the one place class knowledge is injected.
	SystemPrompt() string

	// Skills names reusable playbook fragments (from the reserved
	// ExperienceStore, Phase 6) the agent may be primed with. Empty in v1.
	Skills() []string

	// Tools lists the names of the typed tools this module's agent is allowed
	// to call (e.g. "http_request", "run_tool", "xss_check", "submit_finding").
	// The agent runtime resolves names to implementations; a module can only
	// use tools the runtime offers.
	Tools() []string

	// OracleKinds lists the confirmation mechanisms this class relies on, so
	// the pipeline seeds and wires the matching oracles.
	OracleKinds() []OracleKind

	// BenchmarkTag is the stable label used to attribute findings and to select
	// this module's tasks in the benchmark suite.
	BenchmarkTag() string
}
