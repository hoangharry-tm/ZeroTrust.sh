package core

import (
	"fmt"
	"strings"
)

// VulnClass is a web vulnerability class ZeroTrust.sh has a specialist for.
// v1 ships exactly these five; a class only counts as "supported" once it has
// both a SpecialistModule and a deterministic Oracle, so the set is closed for
// v1 and parsing is strict.
type VulnClass string

// The closed set of web vulnerability classes v1 supports.
const (
	ClassInjection VulnClass = "injection" // SQL/NoSQL/command/etc.
	ClassXSS       VulnClass = "xss"
	ClassSSRF      VulnClass = "ssrf"
	ClassAuthz     VulnClass = "authz" // broken access control / IDOR
	ClassSSTI      VulnClass = "ssti"
)

// vulnClasses is the closed v1 set, in a stable order for help text.
var vulnClasses = []VulnClass{ClassInjection, ClassXSS, ClassSSRF, ClassAuthz, ClassSSTI}

// VulnClasses returns the supported classes in a stable order.
func VulnClasses() []VulnClass { return append([]VulnClass(nil), vulnClasses...) }

// ParseVulnClass parses a canonical class identifier, strictly.
func ParseVulnClass(s string) (VulnClass, error) {
	norm := VulnClass(strings.ToLower(strings.TrimSpace(s)))
	for _, c := range vulnClasses {
		if c == norm {
			return c, nil
		}
	}
	names := make([]string, len(vulnClasses))
	for i, c := range vulnClasses {
		names[i] = string(c)
	}
	return "", fmt.Errorf("core: unknown vulnerability class %q (want one of %s)", s, strings.Join(names, ", "))
}

// Severity is a coarse impact band. It is set by the specialist and is advisory
// only: it never gates whether a confirmed finding is reported. We keep it
// coarse on purpose — v2 commits to no numeric scoring (no CVSS/SSVC) until a
// benchmark justifies one.
type Severity string

// Severity bands, least to most severe.
const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Location points at where in the target a finding lives. Any field may be
// empty: a black-box finding has a Route but no File, while a source-informed
// one may have both.
type Location struct {
	File  string `json:"file,omitempty"`  // source path, relative to Target.SourceDir
	Line  int    `json:"line,omitempty"`  // 1-based; 0 means unknown
	Route string `json:"route,omitempty"` // e.g. "POST /api/items/{id}"
}

// PoC is a replayable proof of concept: an ordered sequence of HTTP requests
// that an Oracle can fire against a freshly reset target to reproduce the
// exploit. It is the unit of evidence — a Finding without a PoC the oracle could
// confirm is never reported.
type PoC struct {
	// Requests is the ordered request sequence. Order matters: later requests
	// may depend on state or tokens established by earlier ones. URLs are
	// resolved relative to Sandbox.BaseURL so the PoC replays after a Reset.
	Requests []HTTPRequest `json:"requests"`

	// Victim is the page a victim browser should load for a stored/reflected
	// XSS confirmation (after Requests have planted the payload). Nil for
	// classes that need no browser.
	Victim *HTTPRequest `json:"victim,omitempty"`

	// Expect lists the concrete signals an oracle should look for — typically
	// the canary token(s) that must surface. It lets the oracle confirm against
	// unforgeable per-run values rather than the LLM's own say-so.
	Expect []string `json:"expect,omitempty"`

	// Notes is a short human-readable description of what the sequence does and
	// what a successful exploit looks like. Untrusted if authored by the LLM;
	// for display, not for control flow.
	Notes string `json:"notes,omitempty"`
}

// Finding is one reported vulnerability. By the time a Finding leaves the
// pipeline it carries a Confirmation from an Oracle — the project reports only
// findings whose exploit a deterministic check confirmed.
type Finding struct {
	ID           string       `json:"id"` // run-unique; assigned by the pipeline
	Class        VulnClass    `json:"class"`
	Title        string       `json:"title"`
	Severity     Severity     `json:"severity"`
	CWE          string       `json:"cwe,omitempty"` // e.g. "CWE-89"
	Location     Location     `json:"location"`
	PoC          PoC          `json:"poc"`
	Confirmation Confirmation `json:"confirmation"`

	// Specialist is the benchmark tag of the SpecialistModule that produced the
	// finding, for attribution in run.json and the scorer.
	Specialist string `json:"specialist,omitempty"`
}

// Confirmed reports whether the finding's oracle confirmed the exploit.
func (f Finding) Confirmed() bool { return f.Confirmation.Verdict == VerdictConfirmed }

// CandidateID is the run-unique ID of the n-th candidate (1-based, in
// submission order) a run's agents submitted: <run-id>-NNN. The pipeline
// assigns it before confirmation; the agent layer uses the same rule so its
// candidate_submitted events carry the ID the oracle_verdict events will.
func CandidateID(runID string, n int) string { return fmt.Sprintf("%s-%03d", runID, n) }
