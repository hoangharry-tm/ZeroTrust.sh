package runfs

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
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

// IsEngineStatus reports whether s is one of EngineStatuses, exactly.
func IsEngineStatus(s string) bool { return slices.Contains(EngineStatuses, s) }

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

// MaxGrants caps the capability grants a view shows; the rest are counted
// on one MoreGrantsNote. Grants have their own list in every view, so they
// never take the place of a shared note.
const MaxGrants = 100

// MaxGrantBytes caps one grant's Text, which every view shows on one line.
const MaxGrantBytes = MaxNoteBytes

// CapGrant is one entry of run.json's capability_opt_ins: a per-service
// capability grant from the harness spec, which relaxes the default
// hardening (cap_drop: ALL, no-new-privileges) for that service. Kind, Name
// and Caps are parsed from the engine's wording and are empty when the
// entry does not follow it; they are raw. Text is the entry as recorded,
// sanitised to one line of at most MaxGrantBytes.
type CapGrant struct {
	Kind, Name, Caps, Text string
}

// capGrantRe is the engine's wording (the sandbox rewriter's grant).
var capGrantRe = regexp.MustCompile(`^(service|job) (.+?): granted cap_add \[([^\]]*)\]`)

// CapGrants parses the first MaxGrants entries of run.json's
// capability_opt_ins and counts the rest.
func CapGrants(entries []string) (shown []CapGrant, more int) {
	if len(entries) > MaxGrants {
		entries, more = entries[:MaxGrants], len(entries)-MaxGrants
	}
	shown = make([]CapGrant, 0, len(entries))
	for _, e := range entries {
		g := CapGrant{Text: sanitize.LineLimit(e, MaxGrantBytes)}
		if m := capGrantRe.FindStringSubmatch(e); m != nil {
			g.Kind, g.Name, g.Caps = m[1], m[2], m[3]
		}
		shown = append(shown, g)
	}
	return shown, more
}

// MoreGrantsNote is the note every view shows after the first MaxGrants
// capability grants.
func MoreGrantsNote(more int) string {
	return "+" + strconv.Itoa(more) + " more capability grant(s) not shown"
}

// UnknownKindsNote is the note every view shows for events of a kind the
// contract does not define (a newer engine may add some): their count.
func UnknownKindsNote(n int) string {
	return strconv.Itoa(n) + " event(s) of an unknown kind not shown"
}

// NoExchangeText is what every view shows where a candidate's request and
// response would be, for a candidate that is not confirmed. Only a
// confirmed finding's PoC and oracle exchange are written (pocs/), and a
// proxy.jsonl entry names no candidate, so no view matches one to a
// candidate by route: a misattributed exchange would be worse than none.
const NoExchangeText = "No request or response is recorded for a candidate that is not confirmed. The run writes a PoC and its oracle exchange (pocs/) for confirmed findings only, and proxy.jsonl does not say which candidate an exchange belongs to."

// NoResponseText is what every view shows on the response side of an
// evidence item that has a request and no response, when its oracle's
// evidence is something other than a response: for oob, the callback the
// out-of-band sink recorded; for browser, the payload the victim browser
// ran. For any other kind it is "", and each view says no response is
// recorded. The words are fixed; the oracle's description, which says what
// it recorded, is shown beside them as untrusted text.
func NoResponseText(kind core.OracleKind) string {
	switch kind {
	case core.OracleOOB:
		return "Not a response: after this request the target called the out-of-band sink, which recorded the callback. That record is the evidence."
	case core.OracleBrowser:
		return "Not a response: the victim browser sent this request and ran the payload in the page it got back. That run is the evidence."
	}
	return ""
}
