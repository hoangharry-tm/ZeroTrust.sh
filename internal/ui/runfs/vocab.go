package runfs

import (
	"slices"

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
	if slices.Contains(known, s) {
		return s
	}
	return sanitize.QuotedName(s)
}
