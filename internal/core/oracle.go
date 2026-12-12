package core

import (
	"context"
	"time"
)

// Verdict is an oracle's deterministic judgement on a PoC. There is no
// "probably" — the whole point of the oracle layer is that a Go check, not the
// LLM, decides. Anything the oracle cannot positively confirm is Unconfirmed and
// is not reported.
type Verdict string

// The possible oracle verdicts.
const (
	// VerdictConfirmed means the oracle positively observed the exploit: a
	// canary surfaced, an out-of-band callback fired, the victim browser ran
	// injected script, or a replay reproduced the effect.
	VerdictConfirmed Verdict = "confirmed"

	// VerdictUnconfirmed means the oracle did not observe the exploit. It makes
	// no claim about whether the app is safe — only that this PoC was not
	// proven. Unconfirmed findings are dropped, not downgraded.
	VerdictUnconfirmed Verdict = "unconfirmed"
)

// OracleKind names a confirmation mechanism. A SpecialistModule declares which
// kinds it needs; the pipeline wires the matching oracle implementations.
type OracleKind string

// The confirmation mechanisms v1 implements.
const (
	// OracleCanary confirms via a per-run random secret (a flag, DB row, or
	// admin object) seeded before the attack and observed in a response.
	OracleCanary OracleKind = "canary"

	// OracleOOB confirms via an out-of-band callback to a listener the agent
	// could only reach by making the target do so (e.g. blind SSRF/injection).
	OracleOOB OracleKind = "oob"

	// OracleBrowser confirms via a headless victim browser that actually
	// executed injected script (reflected/stored XSS).
	OracleBrowser OracleKind = "browser"

	// OracleReplay confirms by replaying the PoC against a freshly reset target
	// and observing the same effect — guards against state-dependent flukes.
	OracleReplay OracleKind = "replay"
)

// Canary is a per-run random secret planted in the target so that observing it
// in an exploit's output is unforgeable proof the exploit reached real data.
// Values are generated fresh per run so a payload cannot hard-code them.
type Canary struct {
	Kind  OracleKind `json:"kind"`
	Token string     `json:"token"`           // the random secret to look for
	Where string     `json:"where,omitempty"` // human note on where it was seeded
}

// Evidence is one piece of proof backing a Confirmation. Keeping evidence
// structured (not a prose blob) lets the reporter render it and a reviewer audit
// it without trusting the agent's narration.
type Evidence struct {
	Kind        OracleKind    `json:"kind"`
	Description string        `json:"description"`
	Request     *HTTPRequest  `json:"request,omitempty"`
	Response    *HTTPResponse `json:"response,omitempty"`
	// ProxyLogRef is the ID of the ProxyLogEntry that proves this evidence
	// (ground truth for out-of-band interactions). Empty if not proxy-backed.
	ProxyLogRef string `json:"proxy_log_ref,omitempty"`
}

// Confirmation is an oracle's result for one PoC: the verdict plus the evidence
// behind it.
type Confirmation struct {
	Verdict  Verdict    `json:"verdict"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// Oracle is a deterministic confirmer for one class of exploit. It is the
// project's core trust boundary: it never takes the agent's word, only what it
// can observe itself. An Oracle seeds its canaries before the attack and judges
// a PoC after.
//
// Ownership and ordering: the pipeline (not the agent's submit_finding tool)
// calls Confirm, and does so serially after the attack stage — because Confirm
// may call Reset, which would wreck a concurrently-running exploit agent's
// state. Seed and Confirm act through a Harness (not a plain Sandbox) because
// seeding and some checks must reach inside target service containers, a
// privilege the agent never gets.
type Oracle interface {
	// Kind identifies the confirmation mechanism this oracle implements.
	Kind() OracleKind

	// Seed plants whatever this oracle needs before the attack begins. It
	// returns the canaries it planted so the planner can hint the agent at what
	// to exfiltrate. Seed must be idempotent with tokens fixed when the oracle
	// is constructed, because the pipeline re-runs it after every Reset.
	Seed(ctx context.Context, h Harness) ([]Canary, error)

	// Confirm fires the PoC and reports whether it observed the exploit. It is
	// responsible for running against a clean target (via Harness.Reset) when
	// its mechanism requires determinism. A returned error is an
	// infrastructure failure, distinct from an Unconfirmed verdict.
	Confirm(ctx context.Context, h Harness, poc PoC) (Confirmation, error)
}

// OOBHit is one callback observed by an out-of-band listener.
type OOBHit struct {
	Token    string    `json:"token"`
	Time     time.Time `json:"time"`
	Protocol string    `json:"protocol"` // "http" | "dns"
	Detail   string    `json:"detail,omitempty"`
}

// OOBListener issues per-attack out-of-band tokens and reports callbacks to
// them. It backs the agent's oob_token/oob_poll tools and the OracleOOB oracle,
// so the agent slice depends on this interface rather than importing the oracle
// implementation. Implementations must only report callbacks the target itself
// made (never attacker-forged ones).
type OOBListener interface {
	NewToken(ctx context.Context) (Canary, error)
	Hits(ctx context.Context, token string) ([]OOBHit, error)
}

// BrowserResult is the outcome of loading a page in the victim browser.
type BrowserResult struct {
	// ScriptExecuted reports that attacker-injected script actually ran.
	ScriptExecuted bool `json:"script_executed"`
	// CanaryObserved reports that the browser saw the per-run canary (e.g. the
	// script exfiltrated it), the unforgeable XSS signal.
	CanaryObserved bool   `json:"canary_observed"`
	Detail         string `json:"detail,omitempty"`
}

// VictimBrowser loads a page as a victim would and reports whether injected
// script executed. It backs the agent's xss_check tool and the OracleBrowser
// oracle. The visited request is resolved relative to Sandbox.BaseURL.
type VictimBrowser interface {
	Visit(ctx context.Context, req HTTPRequest) (BrowserResult, error)
}
