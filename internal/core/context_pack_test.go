package core

import "testing"

func TestContextPackValidate(t *testing.T) {
	t.Run("blackbox with no signal is valid", func(t *testing.T) {
		if err := (ContextPack{Mode: ContextBlackbox}).Validate(); err != nil {
			t.Errorf("want valid, got %v", err)
		}
	})

	t.Run("blackbox carrying static signal is invalid", func(t *testing.T) {
		p := ContextPack{Mode: ContextBlackbox, Routes: []Route{{Method: "GET", Path: "/"}}}
		if err := p.Validate(); err == nil {
			t.Error("blackbox pack with routes must be rejected (ablation integrity)")
		}
	})

	t.Run("source+static may carry routes/sinks but not a plan", func(t *testing.T) {
		ok := ContextPack{Mode: ContextSourceStatic, Sinks: []Sink{{Class: ClassInjection}}}
		if err := ok.Validate(); err != nil {
			t.Errorf("want valid, got %v", err)
		}
		bad := ContextPack{Mode: ContextSourceStatic, Plan: []AttackPlanItem{{Class: ClassXSS}}}
		if err := bad.Validate(); err == nil {
			t.Error("source+static pack with a plan must be rejected")
		}
	})

	t.Run("source+static+plan may carry a plan", func(t *testing.T) {
		p := ContextPack{Mode: ContextSourceStaticPlan, Plan: []AttackPlanItem{{Class: ClassXSS}}}
		if err := p.Validate(); err != nil {
			t.Errorf("want valid, got %v", err)
		}
	})
}
