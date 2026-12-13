package report

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// buildMarkdown renders report.md: a summary, the stage status table, the
// confirmed findings with their evidence and PoC, the unconfirmed candidates,
// and the recon/oracle/attack gaps. It states only counts and this run's own
// token/USD totals — no comparative or performance claims.
//
// Most of what it renders was written by an LLM agent (titles, routes, files,
// PoC requests) or by the target (bodies), so every such value is treated as
// untrusted text: inline values are collapsed to one line and
// markdown-escaped, and multi-line content goes in a code fence longer than
// any backtick run it contains, so nothing it holds can open a heading, a
// link, raw HTML or close the fence early.
func buildMarkdown(in Input) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# ZeroTrust.sh run %s\n\n", mdText(in.RunID))
	verdict, reportExcluded := in.artifactVerdict()
	if reportExcluded {
		fmt.Fprintf(&b, "- Overall status: **%s** (every stage before this report; run.json records the final verdict)\n", verdict)
	} else {
		fmt.Fprintf(&b, "- Overall status: **%s**\n", verdict)
	}
	fmt.Fprintf(&b, "- Provider / model: %s / %s\n", mdText(orNone(in.Provider)), mdText(orNone(in.Model)))
	fmt.Fprintf(&b, "- Context mode: %s\n", mdText(in.ContextMode.String()))
	if in.EntryService != "" {
		fmt.Fprintf(&b, "- Entry service / port: %s:%d\n", mdText(in.EntryService), in.EntryPort)
	}
	fmt.Fprintf(&b, "- Candidate findings: %d; confirmed: %d\n", in.CandidateCount, in.confirmedCount())
	fmt.Fprintf(&b, "- LLM calls: %d; tokens: %d prompt + %d output = %d total; cost: $%.4f\n",
		in.Usage.LLMCalls, in.Usage.PromptTokens, in.Usage.OutputTokens, in.Usage.TotalTokens, in.Usage.USD)
	if in.StopReason != "" {
		fmt.Fprintf(&b, "- Attack stop reason: %s\n", mdText(in.StopReason))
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
		status, detail := string(s.Status), s.Detail
		if s.Stage == core.StageReport && s.Status == core.StatusPending {
			// This file is written as part of the report stage, before that
			// stage can end; run.json (written last) records its outcome.
			status, detail = "in progress", "final status recorded in run.json"
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n", mdText(string(s.Stage)), status, mdText(detail))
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
			mdText(f.ID), mdText(string(f.Class)), mdText(orDash(string(f.Severity))),
			mdText(orDash(f.CWE)), mdText(locationLabel(f.Location)))
	}
	for _, f := range confirmed {
		writeFinding(b, f)
	}
}

func writeFinding(b *strings.Builder, f core.Finding) {
	fmt.Fprintf(b, "\n### %s — %s\n\n", mdText(f.ID), mdText(orNone(f.Title)))
	fmt.Fprintf(b, "- Class: %s\n", mdText(string(f.Class)))
	if f.Severity != "" {
		fmt.Fprintf(b, "- Severity: %s\n", mdText(string(f.Severity)))
	}
	if f.CWE != "" {
		fmt.Fprintf(b, "- CWE: %s\n", mdText(f.CWE))
	}
	if f.Location.Route != "" {
		fmt.Fprintf(b, "- Route: %s\n", mdText(f.Location.Route))
	}
	if f.Location.File != "" {
		fmt.Fprintf(b, "- File: %s\n", mdText(locationFileLabel(f.Location)))
	}
	if f.Specialist != "" {
		fmt.Fprintf(b, "- Specialist: %s\n", mdText(f.Specialist))
	}
	fmt.Fprintf(b, "- PoC file: %s\n", codeSpan(pocPath(f.ID)))

	b.WriteString("\n**Oracle evidence**\n\n")
	if len(f.Confirmation.Evidence) == 0 {
		fmt.Fprintf(b, "- verdict: %s (no evidence detail)\n", mdText(string(f.Confirmation.Verdict)))
	}
	for _, e := range f.Confirmation.Evidence {
		line := string(e.Kind)
		if d := strings.TrimSpace(e.Description); d != "" {
			line += ": " + d
		}
		if e.ProxyLogRef != "" {
			line += " (proxy log " + e.ProxyLogRef + ")"
		}
		fmt.Fprintf(b, "- %s\n", mdText(line))
	}

	if strings.TrimSpace(f.PoC.Notes) != "" {
		fmt.Fprintf(b, "\n**PoC notes:** %s\n", mdText(f.PoC.Notes))
	}
	writePoCRequests(b, f.PoC)
}

// maxBodyBytes caps how much of a PoC request body report.md shows; the full
// request is always in pocs/<id>.json.
const maxBodyBytes = 2000

func writePoCRequests(b *strings.Builder, poc core.PoC) {
	if len(poc.Requests) == 0 && poc.Victim == nil {
		return
	}
	var body strings.Builder
	for i, r := range poc.Requests {
		if i > 0 {
			body.WriteString("\n")
		}
		writeHTTPRequest(&body, r)
	}
	if poc.Victim != nil {
		body.WriteString("\n# victim browser loads:\n")
		writeHTTPRequest(&body, *poc.Victim)
	}
	b.WriteString("\n**PoC requests**\n\n")
	writeFenced(b, "http", body.String())
	if len(poc.Expect) > 0 {
		expect := make([]string, len(poc.Expect))
		for i, e := range poc.Expect {
			expect[i] = codeSpan(oneLine(e))
		}
		fmt.Fprintf(b, "\nExpected oracle signals: %s\n", strings.Join(expect, ", "))
	}
}

// writeHTTPRequest renders one request readably; the caller fences it. The
// request line and headers are collapsed to one line each (as on the wire);
// the body is kept verbatim, truncated to maxBodyBytes.
func writeHTTPRequest(b *strings.Builder, r core.HTTPRequest) {
	method := r.Method
	if method == "" {
		method = "GET"
	}
	fmt.Fprintf(b, "%s %s\n", oneLine(method), oneLine(r.URL))
	for _, k := range sortedKeys(r.Headers) {
		for _, v := range r.Headers[k] {
			fmt.Fprintf(b, "%s: %s\n", oneLine(k), oneLine(v))
		}
	}
	if len(r.Body) > 0 {
		b.WriteString("\n")
		b.WriteString(truncate(string(r.Body), maxBodyBytes))
		b.WriteString("\n")
	}
}

func writeUnconfirmed(b *strings.Builder, unconfirmed []Unconfirmed) {
	if len(unconfirmed) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## Unconfirmed candidates (%d)\n\n", len(unconfirmed))
	b.WriteString("These were submitted by the agents but not confirmed by any oracle, so they are not reported as findings. \"unconfirmed\" means at least one applicable oracle ran and none saw the exploit (a refutation); \"error\" means confirmation could not be completed; \"not_evaluated\" means no applicable oracle could run (the notes say why). Neither \"error\" nor \"not_evaluated\" means the candidate was refuted.\n\n")
	for _, u := range unconfirmed {
		fmt.Fprintf(b, "- **%s** (%s, %s): %s\n", mdText(u.ID), mdText(string(u.Class)), mdText(orNone(u.Verdict)), mdText(orNone(u.Title)))
		for _, n := range u.Notes {
			fmt.Fprintf(b, "  - %s\n", mdText(n))
		}
	}
}

func writeGaps(b *strings.Builder, in Input) {
	if len(in.ReconGaps) == 0 && len(in.OracleNotes) == 0 && len(in.AttackGaps) == 0 {
		return
	}
	b.WriteString("\n## Gaps\n\n")
	for _, g := range in.ReconGaps {
		fmt.Fprintf(b, "- recon: %s\n", mdText(g))
	}
	for _, n := range in.OracleNotes {
		fmt.Fprintf(b, "- oracle: %s\n", mdText(n))
	}
	for _, g := range in.AttackGaps {
		fmt.Fprintf(b, "- attack: %s\n", mdText(g))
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
			fmt.Fprintf(b, "- %s\n", mdText(c))
		}
	}
	if len(in.CapGrants) > 0 {
		b.WriteString("\n## Per-service capability opt-ins\n\nThe harness spec opted these target services into a relaxed hardening " +
			"(allowlisted capabilities re-granted and no-new-privileges relaxed). Network, port, mount and resource isolation are unchanged:\n\n")
		for _, g := range in.CapGrants {
			fmt.Fprintf(b, "- %s\n", mdText(g))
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

// mdEscaper backslash-escapes the ASCII punctuation that can start inline
// markdown (emphasis, code spans, links, images, raw HTML, entities,
// strikethrough, table cells, heading close sequences). CommonMark allows a
// backslash before any ASCII punctuation, so escaping is always safe.
var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`,
	`(`, `\(`, `)`, `\)`, `<`, `\<`, `>`, `\>`, `|`, `\|`, `!`, `\!`,
	`~`, `\~`, `#`, `\#`, `&`, `\&`,
)

// mdText makes an untrusted value safe to place inline: one line (so it cannot
// start a heading, list or fence of its own) with markdown punctuation escaped.
// Every inline value is placed after literal text, never at a line start, so
// line-start-only markers ("-", "+", "1.") need no escaping.
func mdText(s string) string { return mdEscaper.Replace(oneLine(s)) }

// codeSpan renders s as an inline code span whose delimiter is one backtick
// longer than the longest run inside s, padded when s starts or ends with a
// backtick, per CommonMark.
func codeSpan(s string) string {
	s = oneLine(s)
	tick := strings.Repeat("`", longestBacktickRun(s)+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return tick + s + tick
}

// writeFenced writes content inside a fenced code block whose fence is longer
// than any backtick run in content, so the content cannot close it early.
func writeFenced(b *strings.Builder, info, content string) {
	fence := strings.Repeat("`", max(3, longestBacktickRun(content)+1))
	b.WriteString(fence + info + "\n")
	b.WriteString(content)
	if !strings.HasSuffix(content, "\n") {
		b.WriteString("\n")
	}
	b.WriteString(fence + "\n")
}

// longestBacktickRun is the length of the longest run of consecutive backticks.
func longestBacktickRun(s string) int {
	longest, run := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			run++
			longest = max(longest, run)
			continue
		}
		run = 0
	}
	return longest
}

// oneLine collapses line breaks so a value stays on one rendered line.
func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "\r", " ")
}

// truncate shortens s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…(truncated)"
}
