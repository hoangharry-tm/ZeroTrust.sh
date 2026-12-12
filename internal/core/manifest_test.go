package core

import (
	"testing"
	"time"
)

func TestNewRunManifestStartsPending(t *testing.T) {
	m := NewRunManifest("run-1", time.Unix(0, 0))
	if len(m.Stages) != len(stageOrder) {
		t.Fatalf("got %d stages, want %d", len(m.Stages), len(stageOrder))
	}
	for _, s := range m.Stages {
		if s.Status != StatusPending {
			t.Errorf("stage %s started %s, want pending", s.Stage, s.Status)
		}
	}
	// A fresh manifest is not a success and not complete.
	if m.Succeeded() {
		t.Error("fresh manifest reports Succeeded")
	}
	if m.Overall() != StatusPartial {
		t.Errorf("fresh manifest Overall() = %s, want partial (all pending)", m.Overall())
	}
}

func TestManifestOverall(t *testing.T) {
	all := func(s StageStatus) *RunManifest {
		m := NewRunManifest("r", time.Unix(0, 0))
		for _, st := range stageOrder {
			m.SetStage(st, s, "")
		}
		return m
	}

	t.Run("all complete", func(t *testing.T) {
		m := all(StatusComplete)
		if m.Overall() != StatusComplete {
			t.Errorf("Overall() = %s, want complete", m.Overall())
		}
		if !m.Succeeded() {
			t.Error("want Succeeded")
		}
	})

	t.Run("any failed wins", func(t *testing.T) {
		m := all(StatusComplete)
		m.SetStage(StageAttack, StatusFailed, "boom")
		if m.Overall() != StatusFailed {
			t.Errorf("Overall() = %s, want failed", m.Overall())
		}
	})

	t.Run("failed beats partial", func(t *testing.T) {
		m := all(StatusComplete)
		m.SetStage(StageRecon, StatusPartial, "one scanner missing")
		m.SetStage(StageAttack, StatusFailed, "boom")
		if m.Overall() != StatusFailed {
			t.Errorf("Overall() = %s, want failed", m.Overall())
		}
	})

	t.Run("partial when any partial, none failed", func(t *testing.T) {
		m := all(StatusComplete)
		m.SetStage(StageRecon, StatusPartial, "degraded")
		if m.Overall() != StatusPartial {
			t.Errorf("Overall() = %s, want partial", m.Overall())
		}
	})

	t.Run("pending counts as not-complete", func(t *testing.T) {
		m := all(StatusComplete)
		m.SetStage(StageReport, StatusPending, "")
		if m.Overall() != StatusPartial {
			t.Errorf("Overall() = %s, want partial (aborted before report)", m.Overall())
		}
	})
}

func TestManifestEmptyIsFailed(t *testing.T) {
	m := &RunManifest{RunID: "r"}
	if m.Overall() != StatusFailed {
		t.Errorf("empty manifest Overall() = %s, want failed", m.Overall())
	}
}

func TestManifestUnknownStatusIsFailed(t *testing.T) {
	// A typo'd or zero-value status must never be read as success.
	m := NewRunManifest("r", time.Unix(0, 0))
	for _, st := range stageOrder {
		m.SetStage(st, StatusComplete, "")
	}
	m.SetStage(StageAttack, StageStatus("weird"), "")
	if m.Overall() != StatusFailed {
		t.Errorf("unknown status Overall() = %s, want failed", m.Overall())
	}
}

func TestSetStageAppendsUnknown(t *testing.T) {
	m := NewRunManifest("r", time.Unix(0, 0))
	before := len(m.Stages)
	m.SetStage(Stage("custom"), StatusComplete, "")
	if len(m.Stages) != before+1 {
		t.Errorf("unknown stage not appended: %d stages, want %d", len(m.Stages), before+1)
	}
}

func TestSetStageUpdatesInPlace(t *testing.T) {
	m := NewRunManifest("r", time.Unix(0, 0))
	m.SetStage(StageSandbox, StatusComplete, "ok")
	m.SetStage(StageSandbox, StatusFailed, "egress leak")
	count := 0
	for _, s := range m.Stages {
		if s.Stage == StageSandbox {
			count++
			if s.Status != StatusFailed || s.Detail != "egress leak" {
				t.Errorf("sandbox stage = %+v, want failed/egress leak", s)
			}
		}
	}
	if count != 1 {
		t.Errorf("sandbox stage appears %d times, want 1 (updated in place)", count)
	}
}
