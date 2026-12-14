package runfs

import (
	"regexp"
	"slices"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// The engine's own names for what a run directory reports. A view shows one
// of these as it is, and may uppercase or style it; any other name came from
// the run directory alone and is shown as sanitize.QuotedName, never
// uppercased, so it cannot pass for a verdict word such as CONFIRMED.
var (
	// EngineStages are core's pipeline stages, in order (a test holds them
	// to core.NewRunManifest).
	EngineStages = []string{"sandbox", "recon", "oracle", "attack", "confirm", "teardown", "report"}

	// EngineStatuses are core's stage statuses (a test holds them to core's
	// constants).
	EngineStatuses = []string{"pending", "complete", "partial", "failed"}

	// EngineScanners are the pinned scanners run.json's environment names
	// (a test holds them to tools/tools.lock).
	EngineScanners = []string{"opengrep", "ast-grep", "osv-scanner", "gitleaks"}
)

// StageName is a stage name as every view shows it: an engine stage as it
// is, anything else sanitize.QuotedName.
func StageName(s string) string { return name(EngineStages, s) }

// StatusName is a stage status as every view shows it: an engine status as
// it is, anything else sanitize.QuotedName.
func StatusName(s string) string { return name(EngineStatuses, s) }

// ScannerName is a scanner name as every view shows it: an engine scanner as
// it is, anything else sanitize.QuotedName.
func ScannerName(s string) string { return name(EngineScanners, s) }

// IsEngineStage reports whether s is one of EngineStages, exactly.
func IsEngineStage(s string) bool { return slices.Contains(EngineStages, s) }

func name(known []string, s string) string {
	// An absent name stays empty, so a view shows its own placeholder.
	if s == "" || slices.Contains(known, s) {
		return s
	}
	return sanitize.QuotedName(s)
}

// BlankRunID is shown, faint, for a run_id whose sanitised form is blank (a
// run_id of only colour codes or dropped characters is valid but would
// show nothing).
const BlankRunID = "(blank run id)"

// RunIDText is a run_id as every view shows it: sanitised to one line of at
// most 512 bytes, or BlankRunID when that leaves nothing visible.
func RunIDText(raw string) string {
	s := sanitize.LineLimit(raw, 512)
	if strings.TrimSpace(s) == "" {
		return BlankRunID
	}
	return s
}

// CapGrant is one entry of run.json's capability_opt_ins: a per-service
// capability grant from the harness spec, which relaxes the default
// hardening (cap_drop: ALL, no-new-privileges) for that service. Every
// view shows each one. Kind, Name and Caps are parsed from the engine's
// wording and are empty when Text does not follow it; Text is the entry as
// recorded. All are raw.
type CapGrant struct {
	Kind, Name, Caps, Text string
}

// capGrantRe is the engine's wording (the sandbox rewriter's grant).
var capGrantRe = regexp.MustCompile(`^(service|job) (.+?): granted cap_add \[([^\]]*)\]`)

// CapGrants parses run.json's capability_opt_ins.
func CapGrants(entries []string) []CapGrant {
	out := make([]CapGrant, 0, len(entries))
	for _, e := range entries {
		g := CapGrant{Text: e}
		if m := capGrantRe.FindStringSubmatch(e); m != nil {
			g.Kind, g.Name, g.Caps = m[1], m[2], m[3]
		}
		out = append(out, g)
	}
	return out
}
