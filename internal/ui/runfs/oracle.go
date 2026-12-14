package runfs

import (
	"encoding/json"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// NoOracle says why ConfirmingOracle named no oracle. Each view words it
// as its own field allows; the zero value means one was named.
type NoOracle int

// The cases of NoOracle.
const (
	OracleNamed    NoOracle = iota // an oracle was named
	NotConfirmed                   // the verdict shown is not confirmed
	NoVerdictEvent                 // confirmed, with no pocs kind and no verdict event
	EventNamedNone                 // confirmed, with no pocs kind, and the verdict event named no confirming oracle
)

// VerdictEvent is what ConfirmingOracle needs of a candidate's verdict
// event: the last one events.jsonl holds for it, as report.html reads it.
type VerdictEvent struct {
	Verdict string // raw
	Oracle  string // raw
}

// ConfirmingOracle is the oracle every view shows under "proven by" for a
// candidate: the one that confirmed the exploit, and nothing else. confirmed
// is whether the verdict shown is confirmed: run.json's decision whenever a
// view has read run.json, so no event alone can make an oracle appear for
// an ID run.json does not confirm. The oracle is, in order:
//
//   - pocKind: the kind of the first evidence item, not a replay, of the
//     candidate's pocs file (PoCOracleKind), which the engine writes for a
//     confirmed finding from the oracle's own result;
//   - else ev's oracle, when ev is the candidate's verdict event, itself
//     confirmed: the engine names an oracle on a confirmed verdict event
//     only. One an event names beside another verdict is never shown: it
//     would read as the oracle that decided a refutation, or pair one
//     source's oracle with another's verdict.
//
// The result is raw: each view sanitises it as it shows any field. With no
// oracle it is "" and why says which case it is; every view shows "—".
func ConfirmingOracle(confirmed bool, pocKind string, ev *VerdictEvent) (oracle string, why NoOracle) {
	switch {
	case !confirmed:
		return "", NotConfirmed
	case pocKind != "":
		return pocKind, OracleNamed
	case ev == nil:
		return "", NoVerdictEvent
	case ev.Verdict == string(core.VerdictConfirmed) && ev.Oracle != "":
		return ev.Oracle, OracleNamed
	}
	return "", EventNamedNone
}

// PoCOracleKind is the confirming oracle a finding's pocs file names: the
// kind of its first evidence item that is not a replay, among the first
// MaxEvidenceItems, or "".
func PoCOracleKind(ev []core.Evidence) string {
	if i := PoCOracleEvidence(ev); i >= 0 {
		return string(ev[i].Kind)
	}
	return ""
}

// PoCOracleEvidence is the index of the evidence item PoCOracleKind names,
// the oracle's own result, or -1 when there is none.
func PoCOracleEvidence(ev []core.Evidence) int {
	for i, e := range ev {
		if i >= MaxEvidenceItems {
			break
		}
		if e.Kind != core.OracleReplay && e.Kind != "" {
			return i
		}
	}
	return -1
}

// ConfirmingDetail is what every view shows of why a confirmed finding was
// confirmed (the TUI's DETAIL, report.html's "Why"): the description of
// the evidence item whose kind is shown as the confirming oracle
// (PoCOracleEvidence), which the oracle wrote; else, when there is no such
// item or it has no description, eventDetail, the candidate's verdict
// event's detail. ev is the pocs file's evidence, nil without one. The
// result is raw, untrusted text: each view sanitises it.
func ConfirmingDetail(ev []core.Evidence, eventDetail string) string {
	if i := PoCOracleEvidence(ev); i >= 0 && ev[i].Description != "" {
		return ev[i].Description
	}
	return eventDetail
}

// ReadPoCKinds reads dir (a run's pocs/) through ReadPoCs, within budget,
// and returns PoCOracleKind for each finding ID, the first file per ID, as
// the TUI and report.html keep it. It is for a view that shows no evidence
// (plain): a file it cannot decode, or one with no finding ID, is skipped,
// and ReadPoCs's notes go to note.
func ReadPoCKinds(dir string, budget int64, note func(string)) (map[string]string, error) {
	kinds := map[string]string{}
	seen := map[string]bool{}
	err := ReadPoCs(dir, budget, func(_ string, b []byte) {
		var f core.Finding
		if json.Unmarshal(b, &f) != nil || f.ID == "" || seen[f.ID] {
			return
		}
		seen[f.ID] = true
		if k := PoCOracleKind(f.Confirmation.Evidence); k != "" {
			kinds[f.ID] = k
		}
	}, note)
	return kinds, err
}

// ReadPoCRoutes is ReadPoCKinds for PoCRoute: each finding's first PoC
// request's method and path, raw, the first file per ID, for a view that
// shows no evidence (plain) but groups candidates on the route every view
// shows (CandidateGroupID). A finding whose PoC has no request has none.
func ReadPoCRoutes(dir string, budget int64, note func(string)) (map[string][2]string, error) {
	routes := map[string][2]string{}
	seen := map[string]bool{}
	err := ReadPoCs(dir, budget, func(_ string, b []byte) {
		var f core.Finding
		if json.Unmarshal(b, &f) != nil || f.ID == "" || seen[f.ID] {
			return
		}
		seen[f.ID] = true
		if m, p := PoCRoute(f); p != "" {
			routes[f.ID] = [2]string{m, p}
		}
	}, note)
	return routes, err
}
