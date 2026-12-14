package runfs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func TestConfirmingOracle(t *testing.T) {
	ev := func(v, o string) *VerdictEvent { return &VerdictEvent{Verdict: v, Oracle: o} }
	for _, tc := range []struct {
		name      string
		confirmed bool
		kind      string
		ev        *VerdictEvent
		want      string
		why       NoOracle
	}{
		{"not confirmed, all named", false, "oob", ev("confirmed", "canary"), "", NotConfirmed},
		{"pocs kind first", true, "oob", ev("confirmed", "canary"), "oob", OracleNamed},
		{"confirmed event", true, "", ev("confirmed", "canary"), "canary", OracleNamed},
		{"event not confirmed", true, "", ev("unconfirmed", "canary"), "", EventNamedNone},
		{"event case differs", true, "", ev("Confirmed", "canary"), "", EventNamedNone},
		{"event names none", true, "", ev("confirmed", ""), "", EventNamedNone},
		{"no event", true, "", nil, "", NoVerdictEvent},
	} {
		if got, why := ConfirmingOracle(tc.confirmed, tc.kind, tc.ev); got != tc.want || why != tc.why {
			t.Errorf("%s: (%q, %d), want (%q, %d)", tc.name, got, why, tc.want, tc.why)
		}
	}
}

func TestPoCOracleKind(t *testing.T) {
	ev := func(kinds ...core.OracleKind) []core.Evidence {
		var out []core.Evidence
		for _, k := range kinds {
			out = append(out, core.Evidence{Kind: k})
		}
		return out
	}
	many := ev()
	for range MaxEvidenceItems {
		many = append(many, core.Evidence{Kind: core.OracleReplay})
	}
	many = append(many, core.Evidence{Kind: core.OracleOOB})
	for _, tc := range []struct {
		name string
		ev   []core.Evidence
		want string
	}{
		{"none", nil, ""},
		{"replay only", ev(core.OracleReplay), ""},
		{"after a replay", ev(core.OracleReplay, core.OracleCanary), "canary"},
		{"an unnamed kind is skipped", ev("", core.OracleOOB), "oob"},
		{"the first", ev(core.OracleBrowser, core.OracleOOB), "browser"},
		{"past the cap", many, ""},
	} {
		if got := PoCOracleKind(tc.ev); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestConfirmingDetail: the description of the item PoCOracleKind names,
// never a replay's or an earlier unnamed item's; the verdict event's detail
// only without one.
func TestConfirmingDetail(t *testing.T) {
	item := func(k core.OracleKind, d string) core.Evidence { return core.Evidence{Kind: k, Description: d} }
	many := []core.Evidence{}
	for range MaxEvidenceItems {
		many = append(many, item(core.OracleReplay, "replayed"))
	}
	many = append(many, item(core.OracleOOB, "past the cap"))
	for _, tc := range []struct {
		name string
		ev   []core.Evidence
		want string
	}{
		{"no pocs file", nil, "event"},
		{"the oracle's item", []core.Evidence{item(core.OracleReplay, "replayed"), item("", "unnamed"), item(core.OracleOOB, "sink record 1"), item(core.OracleCanary, "later")}, "sink record 1"},
		{"no description", []core.Evidence{item(core.OracleCanary, "")}, "event"},
		{"replay only", []core.Evidence{item(core.OracleReplay, "replayed")}, "event"},
		{"past the cap", many, "event"},
	} {
		if got := ConfirmingDetail(tc.ev, "event"); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if i := PoCOracleEvidence(tc.ev); (i >= 0) != (PoCOracleKind(tc.ev) != "") {
			t.Errorf("%s: index %d disagrees with the kind", tc.name, i)
		}
	}
}

// TestReadPoCKinds: one kind per finding ID, from the first file in name
// order, as the TUI and report.html keep one file per ID; an undecodable
// file and one with no ID are skipped.
func TestReadPoCKinds(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, f core.Finding) {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fin := func(id string, k core.OracleKind) core.Finding {
		return core.Finding{ID: id, Confirmation: core.Confirmation{Evidence: []core.Evidence{{Kind: k}}}}
	}
	write("a.json", fin("x", core.OracleOOB))
	write("b.json", fin("x", core.OracleBrowser))
	write("c.json", fin("", core.OracleCanary))
	write("d.json", fin("y", core.OracleReplay))
	if err := os.WriteFile(filepath.Join(dir, "e.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPoCKinds(dir, MaxPoCTotalBytes, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["x"] != "oob" {
		t.Errorf("kinds %v, want only x: oob", got)
	}
	if _, err := ReadPoCKinds(filepath.Join(dir, "none"), MaxPoCTotalBytes, func(string) {}); !os.IsNotExist(err) {
		t.Errorf("a missing pocs/: error %v", err)
	}
}
