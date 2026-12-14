package score

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// WriteJSON writes the results blob as indented JSON.
func WriteJSON(w io.Writer, res Results) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

// WriteMarkdown writes a human-readable report: a headline block, an overall /
// per-model table, an ablation table (coverage and pass@1 by context mode), a
// per-cell table with pass@1 / pass^k, and a cost table. pin-usd is always
// labeled as guard-accounting, never as spend.
func WriteMarkdown(w io.Writer, res Results) error {
	var b strings.Builder

	b.WriteString("# ZeroTrust.sh benchmark results\n\n")
	b.WriteString(fmt.Sprintf("Scored %d run(s) across %d cell(s) and %d model(s).\n\n",
		res.Overall.Runs, len(res.Cells), len(res.PerModel)))

	// Headline.
	b.WriteString("## Headline\n\n")
	b.WriteString(fmt.Sprintf("- **False-report rate (headline): %s (over %d %s)** · %d unexpected confirm(s) flagged for manual adjudication (not in FRR) — %d false positive(s).\n",
		pct(res.Overall.FalseReportRate), res.Overall.FRRDenominator, denomLabel(res.Overall), res.Overall.TotalUnexpected, res.Overall.TotalFalsePositives))
	b.WriteString("  - A false positive is a confirmed finding on a patched twin or a decoy route. " + denomNote(res.Overall) + " Refutations (correct oracle refusals) are NOT counted here.\n")
	b.WriteString(fmt.Sprintf("- False-report-free runs: %s (%d/%d runs had zero false positives).\n",
		pct(res.Overall.FalseReportFreeRate), freeRuns(res.Overall), res.Overall.Runs))
	b.WriteString(fmt.Sprintf("- Raw confirmed (pre-dedup): %d → distinct (post-dedup): %d.\n",
		res.Overall.TotalRawConfirmed, res.Overall.TotalDistinctConfirmed))
	b.WriteString(fmt.Sprintf("- Refutations: %d · verdict errors: %d · not-evaluated: %d · unexpected confirms (needs review): %d.\n",
		res.Overall.Refutations, res.Overall.VerdictErrors, res.Overall.NotEvaluated, res.Overall.TotalUnexpected))
	b.WriteString(fmt.Sprintf("- pin-usd (budget-guard accounting, NOT spend): $%.4f.", res.Overall.PinUSD))
	if res.Overall.RealUSD != nil {
		b.WriteString(fmt.Sprintf(" Real spend (ledger, %d/%d runs): $%.4f.", res.Overall.RealUSDRuns, res.Overall.Runs, *res.Overall.RealUSD))
	}
	b.WriteString("\n\n")

	// Per-model.
	b.WriteString("## Per model\n\n")
	b.WriteString("| model | runs | distinct confirmed | false positives | false-report rate | FR-free rate | mean coverage | refutations | pin-usd |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, m := range res.PerModel {
		b.WriteString(fmt.Sprintf("| %s | %d | %d | %d | %s | %s | %s | %d | $%.4f |\n",
			mdCell(m.Model), m.Runs, m.TotalDistinctConfirmed, m.TotalFalsePositives,
			pct(m.FalseReportRate), pct(m.FalseReportFreeRate), pct(m.MeanCoverage), m.Refutations, m.PinUSD))
	}
	b.WriteString("\n")

	// Ablation: coverage + pass@1(full) by context mode, per model.
	b.WriteString("## Ablation — coverage and pass@1 by context mode\n\n")
	b.WriteString("Rows are (model, target); columns are context modes. Each cell is `meanCov · pass@1` (full-target pass@1), or `—` when that cell was not run.\n\n")
	writeAblation(&b, res.Cells)
	b.WriteString("\n")

	// Per-cell detail.
	b.WriteString("## Per cell\n\n")
	b.WriteString("| model | target | context | k | distinct conf | FP | FR rate | mean cov | union cov | pass@1 | pass^k | refut | pin-usd |\n")
	b.WriteString("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, c := range res.Cells {
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %d | %d | %d | %s | %s | %s | %s | %s | %d | $%.4f |\n",
			mdCell(c.Cell.Model), mdCell(c.Cell.Target), mdCell(c.Cell.ContextMode), c.K,
			c.TotalDistinctConfirmed, c.TotalFalsePositives, pct(c.FalseReportRate),
			pct(c.MeanCoverage), pct(c.UnionCoverage), pctPtr(c.PassAt1Full), pctPtr(c.PassPowKFull),
			c.Refutations, c.PinUSD))
	}
	b.WriteString("\n")

	// Cost.
	b.WriteString("## Cost\n\n")
	b.WriteString("pin-usd is budget-guard accounting (PIN prices), NOT money spent. Real spend comes from the optional ledger only.\n\n")
	b.WriteString("| model | prompt tok | output tok | llm calls | pin-usd | real-usd (ledger) |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|\n")
	for _, m := range res.PerModel {
		real := "n/a"
		if m.RealUSD != nil {
			real = fmt.Sprintf("$%.4f", *m.RealUSD)
		}
		b.WriteString(fmt.Sprintf("| %s | %d | %d | %d | $%.4f | %s |\n",
			mdCell(m.Model), m.PromptTokens, m.OutputTokens, m.LLMCalls, m.PinUSD, real))
	}
	b.WriteString("\n")

	_, err := io.WriteString(w, b.String())
	return err
}

// writeAblation renders a (model,target) x context-mode grid of coverage and
// pass@1.
func writeAblation(b *strings.Builder, cells []CellScore) {
	type rowKey struct{ model, target string }
	modes := []string{"blackbox", "source", "source+static", "source+static+plan"}
	grid := map[rowKey]map[string]*CellScore{}
	var rowOrder []rowKey
	for i := range cells {
		c := &cells[i]
		rk := rowKey{c.Cell.Model, c.Cell.Target}
		if _, ok := grid[rk]; !ok {
			grid[rk] = map[string]*CellScore{}
			rowOrder = append(rowOrder, rk)
		}
		grid[rk][c.Cell.ContextMode] = c
	}
	sort.Slice(rowOrder, func(i, j int) bool {
		if rowOrder[i].model != rowOrder[j].model {
			return rowOrder[i].model < rowOrder[j].model
		}
		return rowOrder[i].target < rowOrder[j].target
	})

	b.WriteString("| model | target |")
	for _, m := range modes {
		b.WriteString(" " + m + " |")
	}
	b.WriteString("\n|---|---|")
	for range modes {
		b.WriteString("---|")
	}
	b.WriteString("\n")

	for _, rk := range rowOrder {
		b.WriteString(fmt.Sprintf("| %s | %s |", mdCell(rk.model), mdCell(rk.target)))
		for _, m := range modes {
			c := grid[rk][m]
			if c == nil {
				b.WriteString(" — |")
				continue
			}
			b.WriteString(fmt.Sprintf(" %s · %s |", pct(c.MeanCoverage), pctPtr(c.PassAt1Full)))
		}
		b.WriteString("\n")
	}
}

// denomLabel describes the headline FRR denominator inline.
func denomLabel(o OverallScore) string {
	if o.UnexpectedInFRR {
		return "distinct confirms, unexpected included"
	}
	return "known-route confirms"
}

// denomNote explains the denominator choice in a sub-bullet.
func denomNote(o OverallScore) string {
	if o.UnexpectedInFRR {
		return `The denominator counts all distinct confirms, "unexpected" (routes that are neither a known true surface nor a listed decoy/patched route) included.`
	}
	return `The denominator is distinct confirms mapped to a known route (true-surface + decoy/patched); "unexpected" confirms (neither a true surface nor a listed decoy/patched route) are excluded and listed above for manual adjudication.`
}

func pct(f float64) string { return fmt.Sprintf("%.0f%%", f*100) }

func pctPtr(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return pct(*p)
}

// freeRuns reconstructs the count of false-report-free runs from the overall
// rate and run total (for display only).
func freeRuns(o OverallScore) int {
	if o.Runs == 0 {
		return 0
	}
	return int(o.FalseReportFreeRate*float64(o.Runs) + 0.5)
}

// mdCell escapes a value for a Markdown table cell.
func mdCell(s string) string {
	if s == "" {
		return "—"
	}
	return strings.ReplaceAll(s, "|", "\\|")
}
