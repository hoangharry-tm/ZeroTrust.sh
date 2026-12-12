package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// buildMarkdown renders report.md: a summary, the stage status table, the
// confirmed findings with their evidence and PoC, the unconfirmed candidates,
// and the recon/oracle gaps. It states only counts and this run's own token/USD
// totals — no comparative or performance claims.
func buildMarkdown(in Input) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# ZeroTrust.sh run %s\n\n", in.RunID)
	fmt.Fprintf(&b, "- Overall status: **%s**\n", in.Manifest.Overall())
	fmt.Fprintf(&b, "- Provider / model: %s / %s\n", orNone(in.Provider), orNone(in.Model))
	fmt.Fprintf(&b, "- Context mode: %s\n", in.ContextMode)
	if in.EntryService != "" {
		fmt.Fprintf(&b, "- Entry service / port: %s:%d\n", in.EntryService, in.EntryPort)
	}
	fmt.Fprintf(&b, "- Candidate findings: %d; confirmed: %d\n", in.CandidateCount, in.confirmedCount())
	fmt.Fprintf(&b, "- LLM calls: %d; tokens: %d prompt + %d output = %d total; cost: $%.4f\n",
		in.Usage.LLMCalls, in.Usage.PromptTokens, in.Usage.OutputTokens, in.Usage.TotalTokens, in.Usage.USD)
	if in.StopReason != "" {
		fmt.Fprintf(&b, "- Attack stop reason: %s\n", in.StopReason)
	}
	b.WriteString("\nOnly findings a deterministic oracle confirmed are reported below.\n")

	writeStageTable(&b, in.Manifest)
	writeConfirmed(&b, in.Confirmed)
	writeUnconfirmed(&b, in.Unconfirmed)
	writeGaps(&b, in)
	writeArtifacts(&b, in)

	return b.String()
}

func writeStageTable(b *strings.Builder, m *core.RunManifest) {
	b.WriteString("\n## Stages\n\n")
	b.WriteString("| stage | status | detail |\n|---|---|---|\n")
	for _, s := range m.Stages {
		fmt.Fprintf(b, "| %s | %s | %s |\n", s.Stage, s.Status, mdCell(s.Detail))
	}
}

func writeConfirmed(b *strings.Builder, confirmed []core.Finding) {
	fmt.Fprintf(b, "\n## Confirmed findings (%d)\n\n", len(confirmed))
	if len(confirmed) == 0 {
		b.WriteString("No findings were confirmed in this run.\n")
		return
	}
	b.WriteString("| id | class | severity | cwe | route / file |\n|---|---|---|---|---|\n")
	for _, f := range confirmed {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n",
			f.ID, f.Class, orDash(string(f.Severity)), orDash(f.CWE), mdCell(locationLabel(f.Location)))
	}
	for _, f := range confirmed {
		writeFinding(b, f)
	}
}

func writeFinding(b *strings.Builder, f core.Finding) {
	fmt.Fprintf(b, "\n### %s — %s\n\n", f.ID, orNone(f.Title))
	fmt.Fprintf(b, "- Class: %s\n", f.Class)
	if f.Severity != "" {
		fmt.Fprintf(b, "- Severity: %s\n", f.Severity)
	}
	if f.CWE != "" {
		fmt.Fprintf(b, "- CWE: %s\n", f.CWE)
	}
	if f.Location.Route != "" {
		fmt.Fprintf(b, "- Route: %s\n", f.Location.Route)
	}
	if f.Location.File != "" {
		fmt.Fprintf(b, "- File: %s\n", locationFileLabel(f.Location))
	}
	if f.Specialist != "" {
		fmt.Fprintf(b, "- Specialist: %s\n", f.Specialist)
	}
	fmt.Fprintf(b, "- PoC file: `%s`\n", pocPath(f.ID))

	b.WriteString("\n**Oracle evidence**\n\n")
	if len(f.Confirmation.Evidence) == 0 {
		fmt.Fprintf(b, "- verdict: %s (no evidence detail)\n", f.Confirmation.Verdict)
	}
	for _, e := range f.Confirmation.Evidence {
		line := string(e.Kind)
		if d := strings.TrimSpace(e.Description); d != "" {
			line += ": " + d
		}
		if e.ProxyLogRef != "" {
			line += " (proxy log " + e.ProxyLogRef + ")"
		}
		fmt.Fprintf(b, "- %s\n", line)
	}

	if strings.TrimSpace(f.PoC.Notes) != "" {
		fmt.Fprintf(b, "\n**PoC notes:** %s\n", oneLine(f.PoC.Notes))
	}
	writePoCRequests(b, f.PoC)
}

func writePoCRequests(b *strings.Builder, poc core.PoC) {
	if len(poc.Requests) == 0 && poc.Victim == nil {
		return
	}
	b.WriteString("\n**PoC requests**\n\n```http\n")
	for i, r := range poc.Requests {
		if i > 0 {
			b.WriteString("\n")
		}
		writeHTTPRequest(b, r)
	}
	if poc.Victim != nil {
		b.WriteString("\n# victim browser loads:\n")
		writeHTTPRequest(b, *poc.Victim)
	}
	b.WriteString("```\n")
	if len(poc.Expect) > 0 {
		fmt.Fprintf(b, "\nExpected oracle signals: %s\n", strings.Join(poc.Expect, ", "))
	}
}

// writeHTTPRequest renders one request readably inside an http code fence.
func writeHTTPRequest(b *strings.Builder, r core.HTTPRequest) {
	method := r.Method
	if method == "" {
		method = "GET"
	}
	fmt.Fprintf(b, "%s %s\n", method, oneLine(r.URL))
	for _, k := range sortedKeys(r.Headers) {
		for _, v := range r.Headers[k] {
			fmt.Fprintf(b, "%s: %s\n", k, oneLine(v))
		}
	}
	if len(r.Body) > 0 {
		b.WriteString("\n")
		b.WriteString(truncate(oneLine(string(r.Body)), 2000))
		b.WriteString("\n")
	}
}

func writeUnconfirmed(b *strings.Builder, unconfirmed []Unconfirmed) {
	if len(unconfirmed) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## Unconfirmed candidates (%d)\n\n", len(unconfirmed))
	b.WriteString("These were submitted by the agents but not confirmed by any oracle, so they are not reported as findings.\n\n")
	for _, u := range unconfirmed {
		fmt.Fprintf(b, "- **%s** (%s): %s\n", u.ID, u.Class, orNone(u.Title))
		for _, n := range u.Notes {
			fmt.Fprintf(b, "  - %s\n", oneLine(n))
		}
	}
}

func writeGaps(b *strings.Builder, in Input) {
	if len(in.ReconGaps) == 0 && len(in.OracleNotes) == 0 {
		return
	}
	b.WriteString("\n## Gaps\n\n")
	for _, g := range in.ReconGaps {
		fmt.Fprintf(b, "- recon: %s\n", oneLine(g))
	}
	for _, n := range in.OracleNotes {
		fmt.Fprintf(b, "- oracle: %s\n", oneLine(n))
	}
}

func writeArtifacts(b *strings.Builder, in Input) {
	b.WriteString("\n## Artifacts\n\n")
	b.WriteString("- `run.json` — the full machine-readable run record and manifest.\n")
	b.WriteString("- `findings.sarif` — SARIF 2.1.0 of the confirmed findings.\n")
	if len(in.Confirmed) > 0 {
		b.WriteString("- `pocs/<finding-id>.json` — each confirmed finding's replayable PoC and oracle evidence.\n")
	}
	if in.ProxyLogPath != "" {
		b.WriteString("- `proxy.jsonl` — the sandbox proxy log of every request between the attack and target networks. " +
			"It contains the victim's per-run credentials and session cookie (the oracle logs the victim in through the proxy); treat it as a secret.\n")
	}
	if len(in.SafetyChanges) > 0 {
		b.WriteString("\n## Compose safety rewrite\n\nThe sandbox removed these settings from the target's compose file before booting it:\n\n")
		for _, c := range in.SafetyChanges {
			fmt.Fprintf(b, "- %s\n", oneLine(c))
		}
	}
}

// --- small helpers ---

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func locationLabel(l core.Location) string {
	switch {
	case l.Route != "" && l.File != "":
		return l.Route + " — " + locationFileLabel(l)
	case l.Route != "":
		return l.Route
	case l.File != "":
		return locationFileLabel(l)
	default:
		return ""
	}
}

func locationFileLabel(l core.Location) string {
	if l.Line > 0 {
		return fmt.Sprintf("%s:%d", l.File, l.Line)
	}
	return l.File
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// mdCell makes a string safe for a one-line markdown table cell.
func mdCell(s string) string {
	s = oneLine(s)
	return strings.ReplaceAll(s, "|", "\\|")
}

// oneLine collapses newlines so a value stays on one rendered line.
func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "\r", " ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…(truncated)"
}
