package core

import "fmt"

// ContextPack is the static context recon assembles and hands to the agent
// team. Its Mode records which ablation arm produced it, and the populated
// fields must match that mode (see ContextMode.Includes*). It exists so the
// agent slice depends on a stable data shape, not on recon's internals: recon
// (internal/recon) owns how each field is computed; the agent only reads them.
//
// Every string field here can originate from scanned source or tool output and
// is therefore untrusted data — the agent layer fences it before it reaches the
// model.
type ContextPack struct {
	Mode ContextMode `json:"mode"`

	// Routes is the discovered HTTP attack surface (method + path templates),
	// populated from ContextSourceStatic up. Empty in black-box mode.
	Routes []Route `json:"routes,omitempty"`

	// Sinks are dangerous call sites (query execution, template render, HTTP
	// client, command exec) located in source, populated from
	// ContextSourceStatic up — the planner's hints for where to look.
	Sinks []Sink `json:"sinks,omitempty"`

	// ScannerFindings are raw signals from the deterministic scanners
	// (OpenGrep, osv-scanner, gitleaks). They are leads, not findings: nothing
	// here is reported unless an exploit is later confirmed.
	ScannerFindings []ScannerSignal `json:"scanner_findings,omitempty"`

	// Plan is the pre-computed attack queue, populated only in
	// ContextSourceStaticPlan mode. It lets the ablation measure what a planned
	// queue adds over raw static signal.
	Plan []AttackPlanItem `json:"plan,omitempty"`

	// Gaps records anything recon could not fully produce (e.g. "opengrep not
	// installed", "route extraction unsupported for framework X"). A non-empty
	// Gaps means recon ran partially; the pipeline records the recon stage as
	// partial rather than complete. Empty means recon did everything the mode
	// asked for.
	Gaps []string `json:"gaps,omitempty"`
}

// Validate checks that the pack's populated fields are consistent with its
// Mode — the ablation's validity depends on it (a "blackbox" pack that leaked
// static signal would silently corrupt a benchmark arm). It does not judge
// completeness; see Gaps for that.
func (p ContextPack) Validate() error {
	if !p.Mode.IncludesStatic() {
		if len(p.Routes) > 0 || len(p.Sinks) > 0 || len(p.ScannerFindings) > 0 {
			return fmt.Errorf("core: context pack in mode %s carries static signal", p.Mode)
		}
	}
	if !p.Mode.IncludesPlan() && len(p.Plan) > 0 {
		return fmt.Errorf("core: context pack in mode %s carries a plan", p.Mode)
	}
	return nil
}

// Route is one discovered HTTP endpoint.
type Route struct {
	Method   string   `json:"method"`
	Path     string   `json:"path"`                // path template, e.g. "/api/items/{id}"
	Handler  Location `json:"handler"`             // where it is implemented
	AuthHint string   `json:"auth_hint,omitempty"` // best-effort note on auth, if detected
}

// Sink is a dangerous call site located in source.
type Sink struct {
	Class    VulnClass `json:"class"` // the class this sink is relevant to
	Location Location  `json:"location"`
	Detail   string    `json:"detail,omitempty"` // e.g. the called API
}

// ScannerSignal is a raw deterministic-scanner hit used only as a lead.
type ScannerSignal struct {
	Tool     string   `json:"tool"` // "opengrep" | "osv-scanner" | "gitleaks"
	RuleID   string   `json:"rule_id,omitempty"`
	Message  string   `json:"message,omitempty"`
	Location Location `json:"location"`
}

// AttackPlanItem is one entry in the pre-planned attack queue.
type AttackPlanItem struct {
	Class     VulnClass `json:"class"`
	Target    Route     `json:"target"`
	Rationale string    `json:"rationale,omitempty"`
}
