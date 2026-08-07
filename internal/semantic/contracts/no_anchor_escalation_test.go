// Copyright 2026 Minh Hoang Ton
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package contracts

import (
	"context"
	"testing"

	"github.com/hoangharry-tm/zerotrust/internal/semantic/enrichment"
	"github.com/hoangharry-tm/zerotrust/internal/semantic/targeting"
)

// noAnchorSurface builds a SurfaceExternalInput surface with a real
// CPG-detected sink label that deliberately matches no Rulebook SinkAnchor
// (best == nil in Check), plus real Code — the shape escalateNoAnchor is
// designed to fire on.
func noAnchorSurface() enrichment.EnrichedSurface {
	return enrichment.EnrichedSurface{
		Surface: targeting.Surface{
			ID:   "no-anchor-surface",
			Kind: targeting.SurfaceExternalInput,
		},
		SinkNodes: []string{"internalDB.rawQuery"}, // real sink, unrecognized wrapper name
		Code:      "func handler(id string) { internalDB.rawQuery(\"SELECT * FROM t WHERE id=\" + id) }",
	}
}

func TestCheck_NoAnchorEscalation_MajorityMatchPromotesToViolation(t *testing.T) {
	// All 3 samples name CWE-89 — a clear, unanimous match.
	provider := &mockProvider{response: "The code concatenates id directly into a raw SQL query string.\nCWE-89"}
	c := NewWithEscalation(provider)
	result := c.Check(context.Background(), noAnchorSurface())

	if result.Verdict != VerdictViolation {
		t.Fatalf("expected VerdictViolation, got %s (evidence: %s)", result.Verdict, result.Evidence)
	}
	if result.CWE != "CWE-89" {
		t.Errorf("expected CWE-89, got %q", result.CWE)
	}
}

func TestCheck_NoAnchorEscalation_NoneAnswerStaysInconclusive(t *testing.T) {
	provider := &mockProvider{response: "This function only logs a value and performs no dangerous operation.\nNONE"}
	c := NewWithEscalation(provider)
	result := c.Check(context.Background(), noAnchorSurface())

	if result.Verdict != VerdictInconclusive {
		t.Fatalf("expected VerdictInconclusive on a NONE answer, got %s", result.Verdict)
	}
}

// TestCheck_NoAnchorEscalation_NoneAnswerPreservesFallbackCWE is a regression
// test for a real bug found live on a full pkg/api benchmark scan: a NONE (or
// split-vote) escalation outcome returns cwe=="" from escalateNoAnchor, and
// Check used to write that empty string straight into result.CWE, wiping out
// the primaryCWE fallback that was already set. Since Analysis's
// requiresInvestigation(surface.ContractCWE) gate keys directly off that
// field, every no-anchor-escalated surface that stayed Inconclusive —
// precisely the ambiguous, real-sink-node-bearing surfaces the escalation
// exists for — reached Analysis with the mandatory-investigation gate
// silently disabled. result.CWE must keep the primaryCWE fallback whenever
// escalateNoAnchor doesn't promote to a specific CWE.
func TestCheck_NoAnchorEscalation_NoneAnswerPreservesFallbackCWE(t *testing.T) {
	provider := &mockProvider{response: "This function only logs a value and performs no dangerous operation.\nNONE"}
	c := NewWithEscalation(provider)
	result := c.Check(context.Background(), noAnchorSurface())

	if result.Verdict != VerdictInconclusive {
		t.Fatalf("expected VerdictInconclusive on a NONE answer, got %s", result.Verdict)
	}
	if result.CWE == "" {
		t.Fatal("expected result.CWE to keep the primaryCWE fallback on a NONE outcome, got empty string — " +
			"this disables Analysis's mandatory-investigation gate for this surface")
	}
}

func TestCheck_NoAnchorEscalation_SplitVoteStaysInconclusive(t *testing.T) {
	// Two different CWEs and a NONE — no single answer reaches a strict
	// majority (2 of 3), so the conservative default (Inconclusive) must win.
	provider := &sequencedProvider{responses: []string{
		"Looks like a SQL-shaped call.\nCWE-89",
		"Looks like a path operation instead.\nCWE-22",
		"Not confident either way.\nNONE",
	}}
	c := NewWithEscalation(provider)
	result := c.Check(context.Background(), noAnchorSurface())

	if result.Verdict != VerdictInconclusive {
		t.Fatalf("expected VerdictInconclusive on a split vote, got %s (cwe=%s)", result.Verdict, result.CWE)
	}
}

func TestCheck_NoAnchorEscalation_LLMErrorStaysInconclusive(t *testing.T) {
	provider := &mockProvider{response: "", err: context.DeadlineExceeded}
	c := NewWithEscalation(provider)
	result := c.Check(context.Background(), noAnchorSurface())

	if result.Verdict != VerdictInconclusive {
		t.Fatalf("expected VerdictInconclusive when every escalation sample errors, got %s", result.Verdict)
	}
}

func TestCheck_NoAnchorEscalation_SkippedWhenNoSinkNodes(t *testing.T) {
	// No SinkNodes at all — nothing structural to ask about. The mock
	// provider would promote to Violation if called at all, so a Violation
	// result here would mean the guard failed to skip the LLM call.
	provider := &mockProvider{response: "Definitely a match.\nCWE-89"}
	c := NewWithEscalation(provider)
	surface := enrichment.EnrichedSurface{
		Surface: targeting.Surface{ID: "empty-sink-surface", Kind: targeting.SurfaceExternalInput},
		Code:    "func noop() {}",
	}
	result := c.Check(context.Background(), surface)

	if result.Verdict != VerdictInconclusive {
		t.Fatalf("expected VerdictInconclusive when SinkNodes is empty (no-anchor escalation should not fire), got %s", result.Verdict)
	}
}

func TestCheck_NoAnchorEscalation_NotConfiguredWithoutLLM(t *testing.T) {
	// Plain New() (no LLM) must preserve the pre-existing default behavior
	// exactly — this is the regression guard for TestBestIsNil_ExternalInput_ReturnsCWEMinus22.
	c := New()
	result := c.Check(context.Background(), noAnchorSurface())

	if result.Verdict != VerdictInconclusive {
		t.Fatalf("expected VerdictInconclusive with no LLM configured, got %s", result.Verdict)
	}
	if result.Evidence != "no sink anchor matched for any applicable CWE" {
		t.Errorf("expected unchanged default evidence text, got %q", result.Evidence)
	}
}

func TestParseNoAnchorAnswer(t *testing.T) {
	cweList := []string{"CWE-22", "CWE-89", "CWE-78"}
	tests := []struct {
		resp string
		want string
	}{
		{"Some reasoning.\nCWE-89", "CWE-89"},
		{"Some reasoning.\ncwe-22", "CWE-22"}, // case-insensitive
		{"Some reasoning.\nNONE", ""},
		{"Some reasoning.\nCWE-999", ""}, // not in the candidate list
		{"", ""},
	}
	for _, tt := range tests {
		if got := parseNoAnchorAnswer(tt.resp, cweList); got != tt.want {
			t.Errorf("parseNoAnchorAnswer(%q) = %q, want %q", tt.resp, got, tt.want)
		}
	}
}
