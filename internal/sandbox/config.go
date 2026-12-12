package sandbox

// Limits caps the resources of one container. A zero field takes the default.
// A target's own lower limit is kept; a higher one is clamped down.
type Limits struct {
	MemoryBytes int64 // memory cap (swap is held to the same value)
	Pids        int64 // process/thread cap, the fork-bomb guard
}

// Default limits. They are sized for a typical web app and its database, not
// measured; raise them through Config when a target needs more.
var (
	defaultTargetLimits   = Limits{MemoryBytes: 2 << 30, Pids: 1024}
	defaultAttackerLimits = Limits{MemoryBytes: 2 << 30, Pids: 1024}
	proxyLimits           = Limits{MemoryBytes: 256 << 20, Pids: 128}
)
