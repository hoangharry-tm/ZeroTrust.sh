package core

import "testing"

func TestParseVulnClass(t *testing.T) {
	for _, c := range VulnClasses() {
		got, err := ParseVulnClass(string(c))
		if err != nil || got != c {
			t.Errorf("ParseVulnClass(%q) = %v, %v", c, got, err)
		}
	}
	if _, err := ParseVulnClass("  XSS "); err != nil {
		t.Errorf("ParseVulnClass trims/folds: %v", err)
	}
	if _, err := ParseVulnClass("rce"); err == nil {
		t.Error("ParseVulnClass(\"rce\"): want error for unsupported class")
	}
}

func TestFindingConfirmed(t *testing.T) {
	confirmed := Finding{Confirmation: Confirmation{Verdict: VerdictConfirmed}}
	if !confirmed.Confirmed() {
		t.Error("confirmed finding reports not confirmed")
	}
	unconfirmed := Finding{Confirmation: Confirmation{Verdict: VerdictUnconfirmed}}
	if unconfirmed.Confirmed() {
		t.Error("unconfirmed finding reports confirmed")
	}
	// Zero-value verdict must not read as confirmed (fail safe).
	if (Finding{}).Confirmed() {
		t.Error("zero-value finding reports confirmed")
	}
}

func TestNoopExperienceStore(t *testing.T) {
	var s ExperienceStore = NoopExperienceStore{}
	got, err := s.Retrieve(t.Context(), ExperienceQuery{Class: ClassXSS})
	if err != nil || got != nil {
		t.Errorf("Retrieve = %v, %v; want nil, nil", got, err)
	}
	if err := s.Record(t.Context(), Experience{ID: "x"}); err != nil {
		t.Errorf("Record = %v; want nil", err)
	}
}
