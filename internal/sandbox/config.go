package sandbox

import (
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Limits caps the resources of one container. A zero field takes the default.
// A target's own lower limit is kept; a higher one is clamped down.
type Limits struct {
	MemoryBytes int64 // memory cap (swap is held to the same value)
	Pids        int64 // process/thread cap, the fork-bomb guard
}

// Default limits. They are sized for a typical web app and its database, not
// measured; raise the target and attacker limits through Config when a target
// needs more. The harness limits (proxy, OOB sink, victim browser) are fixed.
var (
	defaultTargetLimits   = Limits{MemoryBytes: 2 << 30, Pids: 1024}
	defaultAttackerLimits = Limits{MemoryBytes: 2 << 30, Pids: 1024}
	proxyLimits           = Limits{MemoryBytes: 256 << 20, Pids: 128} // also the OOB sink
	oracleLimits          = Limits{MemoryBytes: 1 << 30, Pids: 512}   // headless Chrome + exec'd helpers
)

const (
	defaultBootTimeout = 10 * time.Minute // includes first-time image builds
	defaultReadyWait   = 2 * time.Minute  // target accepting connections after start
	defaultExecTimeout = 2 * time.Minute
	defaultOutputLimit = 1 << 20 // per stream
)

// Config configures a Sandbox. Only Target and RunID are required.
type Config struct {
	// Target is the app to boot. It is resolved (made absolute and
	// existence-checked) at Boot.
	Target core.Target

	// RunID names the run. The compose project is "run-<RunID>", which
	// namespaces every container, network and volume the sandbox creates.
	RunID string

	// StateDir receives the rewritten compose file, the image build context
	// and the proxy log snapshot (proxy.jsonl). Empty means a new temporary
	// directory. It is not deleted on Teardown, so the proxy log survives the
	// run as evidence.
	StateDir string

	// EntryService and EntryPort name the target's HTTP entrypoint (compose
	// service and container port). If EntryService is empty, the single
	// service that publishes ports is used; if EntryPort is zero, that
	// service's first published (else exposed) container port is used.
	EntryService string
	EntryPort    int

	// TargetLimits and AttackerLimits cap each target container and the
	// attacker container.
	TargetLimits   Limits
	AttackerLimits Limits

	// AddCaps opts individual target services (or jobs) into a relaxed
	// hardening, keyed by compose service/job name. For a named service it
	// re-grants the listed Linux capabilities after cap_drop: ALL and relaxes
	// no-new-privileges, which stock images whose entrypoint starts as root and
	// drops to a service user (chown data dirs, setgid/setuid) need. It is the
	// only knob that weakens a target's hardening, it is per-service and
	// off by default, and every capability must be in the safeAddCaps
	// allowlist (dangerous caps such as NET_ADMIN or SYS_ADMIN are refused). A
	// service with no entry here keeps cap_drop: ALL and no-new-privileges.
	// Opting a service in never touches any other protection: its internal
	// networks (no egress), suppressed ports, stripped host/socket mounts,
	// memory/pids limits and the rest all stay enforced. See rewrite and
	// safeAddCaps.
	AddCaps map[string][]string

	// BootTimeout bounds Boot, including image builds. ExecTimeout is the
	// default per-command timeout for Exec/ExecService. OutputLimit caps each
	// of stdout/stderr returned by Exec.
	BootTimeout time.Duration
	ExecTimeout time.Duration
	OutputLimit int

	// Logger receives lifecycle events and the list of settings the safety
	// rewrite removed. Nil discards them.
	Logger *slog.Logger
}

var runIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,48}$`)

func (c Config) withDefaults() (Config, error) {
	if !runIDPattern.MatchString(c.RunID) {
		return c, fmt.Errorf("sandbox: run ID %q must match %s", c.RunID, runIDPattern)
	}
	if c.EntryPort < 0 || c.EntryPort > 65535 {
		return c, fmt.Errorf("sandbox: entry port %d out of range", c.EntryPort)
	}
	c.TargetLimits = fillLimits(c.TargetLimits, defaultTargetLimits)
	c.AttackerLimits = fillLimits(c.AttackerLimits, defaultAttackerLimits)
	if c.BootTimeout <= 0 {
		c.BootTimeout = defaultBootTimeout
	}
	if c.ExecTimeout <= 0 {
		c.ExecTimeout = defaultExecTimeout
	}
	if c.OutputLimit <= 0 {
		c.OutputLimit = defaultOutputLimit
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	return c, nil
}

func fillLimits(l, def Limits) Limits {
	if l.MemoryBytes <= 0 {
		l.MemoryBytes = def.MemoryBytes
	}
	if l.Pids <= 0 {
		l.Pids = def.Pids
	}
	return l
}
