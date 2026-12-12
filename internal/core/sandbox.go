package core

import (
	"context"
	"time"
)

// Sandbox is the isolated environment the target runs in and the only place the
// agent may act. The implementation (internal/sandbox) loads and safety-rewrites
// the compose file, runs it on three internal Docker networks (attack, target
// and oracle) bridged only by a Go logging proxy, and gives the agent a separate
// attacker container to run tools from. The interface is deliberately small so
// the agent and oracle slices can drive a fake: they never see Docker, only this
// surface.
//
// Why the HTTP surface lives here: on Docker Desktop a host process cannot reach
// an `internal: true` network, so the agent cannot talk to the target directly —
// requests must be routed from the attacker side through the logging proxy. Send
// is therefore the one way to reach the target, and it guarantees every request
// is recorded in ProxyLog.
//
// Concurrency: Exec and Send must be safe for concurrent use by multiple exploit
// agents. Boot, Reset and Teardown are exclusive — the caller must not run them
// while any Exec/Send is in flight (see Oracle for why Reset is serialised).
//
// Invariants the real implementation must uphold (the agent/oracle slices rely
// on them but cannot enforce them): no internet egress, no host access, no
// docker.sock mounted into any container, and LLM credentials never enter the
// sandbox. A Sandbox attacks only an app it booted itself.
type Sandbox interface {
	// Boot resolves and starts the target from its compose file and brings up
	// the attacker container. It returns an error (and must leave nothing
	// running) if the egress self-test shows the sandbox can reach the host or
	// the internet. Calling Boot twice without Teardown is an error.
	Boot(ctx context.Context) error

	// BaseURL is the target app's HTTP entrypoint (scheme://host:port) as seen
	// from the attacker network. A PoC's HTTPRequest.URL is resolved relative
	// to it, so a PoC captured before a Reset still replays after one. Valid
	// only between Boot and Teardown.
	BaseURL() string

	// Send routes one HTTP request from the attacker side to the target through
	// the logging proxy and returns the response. Every call is recorded in
	// ProxyLog. This is the agent's http_request tool and the oracle's replay
	// primitive; neither should open its own connection to the target.
	Send(ctx context.Context, req HTTPRequest) (HTTPResponse, error)

	// Exec runs a command inside the attacker container (curl, sqlmap, the
	// headless browser, etc.) — never inside a target container. It is the
	// agent's hands. Returns the captured result; a non-zero exit code is
	// reported in ExecResult, not as a Go error (only infrastructure failures
	// are Go errors). Safe for concurrent use.
	Exec(ctx context.Context, req ExecRequest) (ExecResult, error)

	// Reset returns the target to a clean, just-booted state (fresh containers
	// and volumes) without tearing down the networks or attacker container, so
	// the oracle can replay a PoC against an untouched target. This is what
	// makes confirmation deterministic across retries. Because Reset discards
	// seeded state, the pipeline re-runs every Oracle's Seed afterwards.
	// Exclusive: must not run concurrently with Exec/Send.
	Reset(ctx context.Context) error

	// Teardown stops and removes every container, network and volume this
	// sandbox created. It must be safe to call after a failed Boot and must be
	// idempotent.
	Teardown(ctx context.Context) error

	// ProxyLog returns a point-in-time snapshot of the traffic the logging
	// proxy recorded between the attack and target networks — the ground truth
	// for what actually crossed. Oracles cite entries by ID in Evidence.
	ProxyLog(ctx context.Context) ([]ProxyLogEntry, error)
}

// Harness is the privileged superset of Sandbox handed only to oracles, never
// to the agent. Oracles need to reach inside a target service container to plant
// canaries (a DB row, flag file, admin object); the agent must not, so that
// capability is kept off the Sandbox the agent sees.
type Harness interface {
	Sandbox

	// ExecService runs a command inside a named target compose service (not the
	// attacker container). Used by Oracle.Seed to plant canaries and by
	// confirmation checks that must inspect server-side state. The service name
	// matches a service in the target's compose file.
	ExecService(ctx context.Context, service string, req ExecRequest) (ExecResult, error)
}

// ExecRequest is a single command to run in a container. Argv is passed without
// a shell by default so payloads are not re-interpreted; set Shell only for the
// raw-shell tool reserved for strong models, in which case Argv must hold
// exactly one element (the shell line).
type ExecRequest struct {
	Argv    []string          // program and arguments; not shell-interpreted
	Env     map[string]string // extra environment for this command
	Stdin   []byte            // optional standard input
	Shell   bool              // run Argv[0] through /bin/sh -c (reserved)
	WorkDir string            // working directory inside the container
	Timeout time.Duration     // 0 means the implementation's default
}

// ExecResult is the captured outcome of an ExecRequest. Stdout/Stderr are
// untrusted tool output and must be fenced as data before reaching the LLM.
type ExecResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
	// TimedOut reports that the command was killed for exceeding its deadline
	// rather than exiting on its own.
	TimedOut bool
	// Truncated reports that Stdout/Stderr were capped at the implementation's
	// output limit, so an exploit cannot flood the agent's context.
	Truncated bool
}

// ProxyLogEntry is one request/response pair the logging proxy observed between
// the attack and target networks. It is the shared evidence record so the oracle
// slice never has to parse the sandbox's private log format. Evidence.ProxyLogRef
// holds an entry's ID.
type ProxyLogEntry struct {
	ID       string        `json:"id"`
	Time     time.Time     `json:"time"`
	Src      string        `json:"src"` // originating network/container
	Dst      string        `json:"dst"` // destination service
	Request  HTTPRequest   `json:"request"`
	Response *HTTPResponse `json:"response,omitempty"` // nil if the target never answered
}
