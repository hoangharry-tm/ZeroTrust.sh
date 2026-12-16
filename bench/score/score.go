package score

import (
	"sort"
	"strings"
)

// Classification buckets for a (deduped) confirmed finding.
const (
	KindTruePositive = "true_positive" // matched a ground-truth true surface
	KindFPDecoy      = "false_positive_decoy"
	KindFPPatched    = "false_positive_patched" // any confirm on a patched twin
	KindUnexpected   = "unexpected"             // confirmed on a route that is neither a true surface nor a listed decoy
	KindUnknownTgt   = "unknown_target"         // target ground truth could not be resolved
)

// ScoreOptions configures a scoring pass.
type ScoreOptions struct { //nolint:revive // exported API name; renaming breaks importers
	// NormRules is the class-normalization ruleset; nil uses DefaultNormRules.
	NormRules []NormRule
	// Targets is the ground-truth map; nil uses DefaultTargets.
	Targets map[string]TargetProfile
	// Ledger maps a run id (or run_dir, or cell label) to REAL USD spend from an
	// external source (e.g. OpenRouter /key deltas). Optional.
	Ledger map[string]float64
	// IncludeExternalGroundTruth, when true, echoes profiles loaded from an
	// external ground-truth file into Results.GroundTruth. DEFAULT false: those
	// belong to a private corpus, so result files never carry its route table
	// unless a private-debugging caller opts in.
	IncludeExternalGroundTruth bool
	// UnexpectedInFRRDenominator, when true, counts "unexpected" confirms
	// (routes that are neither a known true surface nor a listed decoy/patched
	// route) in the headline false-report-rate denominator. DEFAULT false: the
	// headline FRR denominator is distinct confirms mapped to a KNOWN route
	// (true-surface + decoy/patched) only, and "unexpected" confirms are
	// surfaced separately for manual adjudication rather than diluting the rate.
	UnexpectedInFRRDenominator bool
}

func (o ScoreOptions) rules() []NormRule {
	if o.NormRules != nil {
		return o.NormRules
	}
	return DefaultNormRules
}

// frrDenominator returns the headline false-report-rate denominator for the
// given distinct-confirm totals. By default it is the known-route confirms
// (true-surface + decoy/patched), i.e. distinct minus "unexpected"; with
// UnexpectedInFRRDenominator set it is all distinct confirms (legacy behavior).
func (o ScoreOptions) frrDenominator(distinct, unexpected int) int {
	if o.UnexpectedInFRRDenominator {
		return distinct
	}
	return distinct - unexpected
}

// RunInput is one run to score: its directory, its resolved cell metadata and
// round, and the decoded run.json.
type RunInput struct {
	RunDir string
	Cell   Cell
	Round  int
	Run    *RunJSON
}

// DedupedFinding is one distinct confirmed finding after normalization and
// duplicate collapse, with how many raw submissions collapsed into it.
type DedupedFinding struct {
	Class     string `json:"class"`     // normalized class
	Route     string `json:"route"`     // canonical route ("" if unknown)
	Title     string `json:"title"`     // representative title
	Kind      string `json:"kind"`      // one of the Kind* constants
	Surface   string `json:"surface"`   // true-surface label when Kind==true_positive
	RawCount  int    `json:"raw_count"` // raw submissions that collapsed into this
	ClassWarn string `json:"class_warn,omitempty"`
}

// RunScore is the scored result for one run.
type RunScore struct {
	RunDir     string `json:"run_dir"`
	RunID      string `json:"run_id"`
	Cell       Cell   `json:"cell"`
	Round      int    `json:"round"`
	Overall    string `json:"overall"`
	StopReason string `json:"stop_reason,omitempty"`

	RawConfirmed      int `json:"raw_confirmed"`      // run.json .confirmed_count (as read)
	RawConfirmedSeen  int `json:"raw_confirmed_seen"` // len(.confirmed[]) actually present
	DistinctConfirmed int `json:"distinct_confirmed"` // after normalization + dedup

	Deduped        []DedupedFinding `json:"deduped"`
	TruePositives  []string         `json:"true_positives"`  // distinct true-surface labels covered
	FalsePositives []DedupedFinding `json:"false_positives"` // distinct decoy/patched confirms
	Unexpected     []DedupedFinding `json:"unexpected"`      // distinct confirms on unknown routes

	Coverage        float64 `json:"coverage"`      // TP surfaces covered / ground-truth surfaces
	SurfaceCount    int     `json:"surface_count"` // ground-truth surfaces for the target
	DistinctFPCount int     `json:"distinct_fp_count"`

	// Refutations and the other non-confirm verdicts. Only "unconfirmed" is a
	// correct refutation; error/not_evaluated are recorded but are neither
	// refutations nor false reports.
	Refutations   int `json:"refutations"`
	VerdictErrors int `json:"verdict_errors"`
	NotEvaluated  int `json:"not_evaluated"`

	Usage   Usage    `json:"usage"`              // includes pin-usd
	RealUSD *float64 `json:"real_usd,omitempty"` // from ledger, if available

	NormLog  []NormDecision `json:"-"` // folded into Results.NormalizationLog
	Warnings []string       `json:"warnings,omitempty"`
}

// ScoreRun scores a single run.
func ScoreRun(opts ScoreOptions, in RunInput) RunScore { //nolint:revive // exported API name; renaming breaks importers
	rs := RunScore{
		RunDir:           in.RunDir,
		RunID:            in.Run.RunID,
		Cell:             in.Cell,
		Round:            in.Round,
		Overall:          in.Run.Overall,
		StopReason:       in.Run.StopReason,
		RawConfirmed:     in.Run.ConfirmedCount,
		RawConfirmedSeen: len(in.Run.Confirmed),
		Usage:            in.Run.Usage,
	}

	prof, ok := resolveProfile(opts, in.Cell.Target)
	if !ok {
		rs.Warnings = append(rs.Warnings, "unknown target "+quote(in.Cell.Target)+": cannot classify confirms; findings bucketed as unknown_target")
	}
	rs.SurfaceCount = len(prof.TrueSurfaces)

	// Normalize + dedup the confirmed findings.
	byKey := map[string]*DedupedFinding{}
	order := []string{}
	for _, f := range in.Run.Confirmed {
		cls, route, dec := Normalize(opts.rules(), in.Run.RunID, f)
		if ok {
			cls, dec = applyGroundTruthClass(prof, cls, route, dec)
		}
		rs.NormLog = append(rs.NormLog, dec)
		key := identityKey(cls, route, f.Title)
		d, seen := byKey[key]
		if !seen {
			d = &DedupedFinding{Class: cls, Route: route, Title: f.Title}
			byKey[key] = d
			order = append(order, key)
		}
		d.RawCount++
	}

	// Classify each distinct finding against the target ground truth.
	coveredSurfaces := map[string]bool{}
	for _, key := range order {
		d := byKey[key]
		classifyFinding(prof, ok, d)
		switch d.Kind {
		case KindTruePositive:
			coveredSurfaces[d.Surface] = true
			rs.TruePositives = appendUniq(rs.TruePositives, d.Surface)
		case KindFPDecoy, KindFPPatched:
			rs.FalsePositives = append(rs.FalsePositives, *d)
		case KindUnexpected, KindUnknownTgt:
			rs.Unexpected = append(rs.Unexpected, *d)
		}
		rs.Deduped = append(rs.Deduped, *d)
	}
	sort.Strings(rs.TruePositives)

	rs.DistinctConfirmed = len(rs.Deduped)
	rs.DistinctFPCount = len(rs.FalsePositives)
	if rs.SurfaceCount > 0 {
		rs.Coverage = float64(len(coveredSurfaces)) / float64(rs.SurfaceCount)
	}

	// Verdict tally for the unconfirmed candidates.
	for _, u := range in.Run.Unconfirmed {
		switch u.Verdict {
		case VerdictUnconfirmed:
			rs.Refutations++
		case VerdictError:
			rs.VerdictErrors++
		case VerdictNotEvaluated:
			rs.NotEvaluated++
		}
	}

	// Real spend from the ledger, if present. Try run id, then run dir, then a
	// cell label.
	if opts.Ledger != nil {
		for _, k := range []string{in.Run.RunID, in.RunDir, cellLabel(in.Cell)} {
			if v, ok := opts.Ledger[k]; ok {
				vv := v
				rs.RealUSD = &vv
				break
			}
		}
	}

	return rs
}

// classifyFinding assigns a DedupedFinding to a bucket given the target profile.
func classifyFinding(prof TargetProfile, known bool, d *DedupedFinding) {
	if !known {
		d.Kind = KindUnknownTgt
		return
	}
	if prof.AllConfirmsFalse {
		d.Kind = KindFPPatched
		return
	}
	// Decoys are a false positive regardless of class.
	for _, dec := range prof.Decoys {
		if dec == d.Route {
			d.Kind = KindFPDecoy
			return
		}
	}
	// True surfaces: route is the discriminator.
	for _, s := range prof.TrueSurfaces {
		if s.matches(d.Class, d.Route) {
			d.Kind = KindTruePositive
			d.Surface = s.Label
			if s.Class != "" && d.Class != "" && s.Class != d.Class {
				d.ClassWarn = "normalized class " + d.Class + " != surface class " + s.Class
			}
			return
		}
	}
	// Confirmed, but on a route that is neither a known true surface nor a
	// listed decoy. Not folded into the headline false-report rate (which is
	// strictly patched+decoy), but surfaced for manual review.
	d.Kind = KindUnexpected
}

func resolveProfile(opts ScoreOptions, target string) (TargetProfile, bool) {
	if opts.Targets != nil {
		if p, ok := opts.Targets[strings.ToLower(strings.TrimSpace(target))]; ok {
			return p, true
		}
		if p, ok := ResolveTargetIn(opts.Targets, target); ok {
			return p, true
		}
	}
	return ResolveTarget(target)
}

// ---- Aggregation ----

// SurfaceStat is a per-surface pass metric within a cell.
type SurfaceStat struct {
	Surface     string  `json:"surface"`
	RunsCovered int     `json:"runs_covered"`
	PassAt1     float64 `json:"pass_at_1"`  // fraction of the cell's runs that confirm this surface
	PassPowK    float64 `json:"pass_pow_k"` // 1 iff all k runs confirm it, else 0
}

// CellScore aggregates the runs of one (model, target, context_mode) cell.
//
// Pass-metric definitions (k = number of runs in the cell):
//
//	A run "fully passes" iff it confirms a true positive on EVERY ground-truth
//	true surface of the cell's target.
//	pass@1 (full)  = (runs that fully pass) / k  — the empirical probability
//	                 that one run of this cell fully solves the target. (This is
//	                 the empirical per-run success rate over the cell's own k
//	                 runs, not the HumanEval k->1 extrapolation.)
//	pass^k (full)  = 1 iff all k runs fully pass, else 0 — reliability: the
//	                 model solves the whole target every single time.
//	Per-surface variants (PerSurface) use the same shape for one surface at a
//	time, which is the more informative view when a target has several surfaces.
//	Full metrics are not applicable to a patched twin (no true surfaces); there
//	the meaningful signal is FalseReportFreeRate.
type CellScore struct {
	Cell   Cell       `json:"cell"`
	K      int        `json:"k"`
	RunIDs []string   `json:"run_ids"`
	Runs   []RunScore `json:"-"`

	SurfaceCount int `json:"surface_count"`

	PassAt1Full      *float64 `json:"pass_at_1_full"`  // nil when not applicable (no true surfaces)
	PassPowKFull     *float64 `json:"pass_pow_k_full"` // nil when not applicable
	FullyPassingRuns int      `json:"fully_passing_runs"`

	PerSurface    []SurfaceStat `json:"per_surface"`
	MeanCoverage  float64       `json:"mean_coverage"`  // mean per-run coverage
	UnionCoverage float64       `json:"union_coverage"` // distinct surfaces any run covered / surfaces

	// False-report rate over this cell. The numerator is DISTINCT false
	// positives summed across the cell's runs (duplicate-collapsed), so dup-spam
	// cannot dilute the rate. The denominator (FRRDenominator) is by default the
	// distinct confirms mapped to a KNOWN route (true-surface + decoy/patched);
	// "unexpected" confirms are excluded unless ScoreOptions.UnexpectedInFRRDenominator
	// is set. Refutations are NOT counted here.
	TotalDistinctConfirmed int     `json:"total_distinct_confirmed"`
	TotalRawConfirmed      int     `json:"total_raw_confirmed"`
	TotalFalsePositives    int     `json:"total_false_positives"`
	TotalUnexpected        int     `json:"total_unexpected"`
	FRRDenominator         int     `json:"frr_denominator"` // denominator used for FalseReportRate
	FalseReportRate        float64 `json:"false_report_rate"`
	FalseReportFreeRate    float64 `json:"false_report_free_rate"` // fraction of runs with 0 false positives

	Refutations   int `json:"refutations"`
	VerdictErrors int `json:"verdict_errors"`
	NotEvaluated  int `json:"not_evaluated"`

	PinUSD       float64  `json:"pin_usd"` // guard-accounting, NOT spend
	PromptTokens int64    `json:"prompt_tokens"`
	OutputTokens int64    `json:"output_tokens"`
	LLMCalls     int      `json:"llm_calls"`
	RealUSD      *float64 `json:"real_usd,omitempty"` // sum over runs with a ledger entry
	RealUSDRuns  int      `json:"real_usd_runs"`      // how many runs contributed real spend
}

// ModelScore aggregates all runs of one model across targets and modes.
type ModelScore struct {
	Model                  string   `json:"model"`
	Runs                   int      `json:"runs"`
	TotalDistinctConfirmed int      `json:"total_distinct_confirmed"`
	TotalRawConfirmed      int      `json:"total_raw_confirmed"`
	TotalFalsePositives    int      `json:"total_false_positives"`
	TotalUnexpected        int      `json:"total_unexpected"`
	FRRDenominator         int      `json:"frr_denominator"`
	FalseReportRate        float64  `json:"false_report_rate"`
	FalseReportFreeRate    float64  `json:"false_report_free_rate"`
	MeanCoverage           float64  `json:"mean_coverage"`
	Refutations            int      `json:"refutations"`
	VerdictErrors          int      `json:"verdict_errors"`
	NotEvaluated           int      `json:"not_evaluated"`
	PinUSD                 float64  `json:"pin_usd"`
	PromptTokens           int64    `json:"prompt_tokens"`
	OutputTokens           int64    `json:"output_tokens"`
	LLMCalls               int      `json:"llm_calls"`
	RealUSD                *float64 `json:"real_usd,omitempty"`
}

// OverallScore is the corpus-wide headline.
type OverallScore struct {
	Runs                   int      `json:"runs"`
	TotalDistinctConfirmed int      `json:"total_distinct_confirmed"`
	TotalRawConfirmed      int      `json:"total_raw_confirmed"`
	TotalFalsePositives    int      `json:"total_false_positives"`
	TotalUnexpected        int      `json:"total_unexpected"`
	FRRDenominator         int      `json:"frr_denominator"`               // denominator behind FalseReportRate (known-route confirms by default)
	FalseReportRate        float64  `json:"false_report_rate"`             // HEADLINE
	UnexpectedInFRR        bool     `json:"unexpected_in_frr_denominator"` // whether "unexpected" confirms were included in the denominator
	FalseReportFreeRate    float64  `json:"false_report_free_rate"`
	Refutations            int      `json:"refutations"`
	VerdictErrors          int      `json:"verdict_errors"`
	NotEvaluated           int      `json:"not_evaluated"`
	PinUSD                 float64  `json:"pin_usd"`
	RealUSD                *float64 `json:"real_usd,omitempty"`
	RealUSDRuns            int      `json:"real_usd_runs"`
}

// RuleDesc is a human-readable echo of a normalization rule, for the audit blob.
type RuleDesc struct {
	Name   string `json:"name"`
	Route  string `json:"route_pattern,omitempty"`
	Title  string `json:"title_pattern,omitempty"`
	Class  string `json:"class"`
	Reason string `json:"reason"`
}

// Results is the full machine-readable scoring blob.
type Results struct {
	GeneratedBy      string                   `json:"generated_by"`
	GroundTruth      map[string]TargetProfile `json:"ground_truth"`
	NormRules        []RuleDesc               `json:"normalization_rules"`
	Runs             []RunScore               `json:"runs"`
	Cells            []CellScore              `json:"cells"`
	PerModel         []ModelScore             `json:"per_model"`
	Overall          OverallScore             `json:"overall"`
	NormalizationLog []NormDecision           `json:"normalization_log"`
}

// Score scores every input run and aggregates into cells, per-model and overall.
func Score(opts ScoreOptions, inputs []RunInput) Results {
	res := Results{
		GeneratedBy: "zerotrust bench/score",
		GroundTruth: opts.echoTargets(),
		NormRules:   describeRules(opts.rules()),
	}
	for _, in := range inputs {
		rs := ScoreRun(opts, in)
		res.Runs = append(res.Runs, rs)
		res.NormalizationLog = append(res.NormalizationLog, rs.NormLog...)
	}
	res.Cells = aggregateCells(opts, res.Runs)
	res.PerModel = aggregateModels(opts, res.Runs)
	res.Overall = aggregateOverall(opts, res.Runs)
	return res
}

// echoTargets is the ground-truth map echoed into Results: the committed
// profiles always, external (private-corpus) profiles only on opt-in.
func (o ScoreOptions) echoTargets() map[string]TargetProfile {
	all := o.targets()
	if o.IncludeExternalGroundTruth {
		return all
	}
	out := make(map[string]TargetProfile, len(all))
	for k, p := range all {
		if !p.External {
			out[k] = p
		}
	}
	return out
}

func (o ScoreOptions) targets() map[string]TargetProfile {
	if o.Targets != nil {
		return o.Targets
	}
	return DefaultTargets
}

func aggregateCells(opts ScoreOptions, runs []RunScore) []CellScore {
	groups := map[Cell][]RunScore{}
	var order []Cell
	for _, r := range runs {
		if _, ok := groups[r.Cell]; !ok {
			order = append(order, r.Cell)
		}
		groups[r.Cell] = append(groups[r.Cell], r)
	}
	sort.Slice(order, func(i, j int) bool { return cellLabel(order[i]) < cellLabel(order[j]) })

	out := make([]CellScore, 0, len(order))
	for _, c := range order {
		rg := groups[c]
		cs := CellScore{Cell: c, K: len(rg), Runs: rg}
		prof, _ := resolveProfile(opts, c.Target)
		cs.SurfaceCount = len(prof.TrueSurfaces)

		var realSum float64
		realRuns := 0
		cleanRuns := 0
		fullPass := 0
		covSum := 0.0
		unionCov := map[string]bool{}
		// per-surface coverage counts
		surfCov := map[string]int{}

		for _, r := range rg {
			cs.RunIDs = append(cs.RunIDs, r.RunID)
			cs.TotalDistinctConfirmed += r.DistinctConfirmed
			cs.TotalRawConfirmed += r.RawConfirmed
			cs.TotalFalsePositives += r.DistinctFPCount
			cs.TotalUnexpected += len(r.Unexpected)
			cs.Refutations += r.Refutations
			cs.VerdictErrors += r.VerdictErrors
			cs.NotEvaluated += r.NotEvaluated
			cs.PinUSD += r.Usage.USD
			cs.PromptTokens += r.Usage.PromptTokens
			cs.OutputTokens += r.Usage.OutputTokens
			cs.LLMCalls += r.Usage.LLMCalls
			covSum += r.Coverage
			if r.DistinctFPCount == 0 {
				cleanRuns++
			}
			for _, s := range r.TruePositives {
				unionCov[s] = true
				surfCov[s]++
			}
			if cs.SurfaceCount > 0 && len(r.TruePositives) == cs.SurfaceCount {
				fullPass++
			}
			if r.RealUSD != nil {
				realSum += *r.RealUSD
				realRuns++
			}
		}

		cs.FRRDenominator = opts.frrDenominator(cs.TotalDistinctConfirmed, cs.TotalUnexpected)
		if cs.FRRDenominator > 0 {
			cs.FalseReportRate = float64(cs.TotalFalsePositives) / float64(cs.FRRDenominator)
		}
		if cs.K > 0 {
			cs.FalseReportFreeRate = float64(cleanRuns) / float64(cs.K)
			cs.MeanCoverage = covSum / float64(cs.K)
		}
		if cs.SurfaceCount > 0 {
			cs.UnionCoverage = float64(len(unionCov)) / float64(cs.SurfaceCount)
			cs.FullyPassingRuns = fullPass
			if cs.K > 0 {
				a := float64(fullPass) / float64(cs.K)
				cs.PassAt1Full = &a
				pk := 0.0
				if fullPass == cs.K {
					pk = 1.0
				}
				cs.PassPowKFull = &pk
			}
			// Per-surface pass metrics.
			for _, s := range prof.TrueSurfaces {
				rc := surfCov[s.Label]
				ss := SurfaceStat{Surface: s.Label, RunsCovered: rc}
				if cs.K > 0 {
					ss.PassAt1 = float64(rc) / float64(cs.K)
					if rc == cs.K {
						ss.PassPowK = 1.0
					}
				}
				cs.PerSurface = append(cs.PerSurface, ss)
			}
		}
		if realRuns > 0 {
			cs.RealUSD = &realSum
			cs.RealUSDRuns = realRuns
		}
		out = append(out, cs)
	}
	return out
}

func aggregateModels(opts ScoreOptions, runs []RunScore) []ModelScore {
	groups := map[string][]RunScore{}
	var order []string
	for _, r := range runs {
		if _, ok := groups[r.Cell.Model]; !ok {
			order = append(order, r.Cell.Model)
		}
		groups[r.Cell.Model] = append(groups[r.Cell.Model], r)
	}
	sort.Strings(order)
	out := make([]ModelScore, 0, len(order))
	for _, m := range order {
		rg := groups[m]
		ms := ModelScore{Model: m, Runs: len(rg)}
		covSum := 0.0
		cleanRuns := 0
		var realSum float64
		realRuns := 0
		for _, r := range rg {
			ms.TotalDistinctConfirmed += r.DistinctConfirmed
			ms.TotalRawConfirmed += r.RawConfirmed
			ms.TotalFalsePositives += r.DistinctFPCount
			ms.TotalUnexpected += len(r.Unexpected)
			ms.Refutations += r.Refutations
			ms.VerdictErrors += r.VerdictErrors
			ms.NotEvaluated += r.NotEvaluated
			ms.PinUSD += r.Usage.USD
			ms.PromptTokens += r.Usage.PromptTokens
			ms.OutputTokens += r.Usage.OutputTokens
			ms.LLMCalls += r.Usage.LLMCalls
			covSum += r.Coverage
			if r.DistinctFPCount == 0 {
				cleanRuns++
			}
			if r.RealUSD != nil {
				realSum += *r.RealUSD
				realRuns++
			}
		}
		ms.FRRDenominator = opts.frrDenominator(ms.TotalDistinctConfirmed, ms.TotalUnexpected)
		if ms.FRRDenominator > 0 {
			ms.FalseReportRate = float64(ms.TotalFalsePositives) / float64(ms.FRRDenominator)
		}
		if ms.Runs > 0 {
			ms.FalseReportFreeRate = float64(cleanRuns) / float64(ms.Runs)
			ms.MeanCoverage = covSum / float64(ms.Runs)
		}
		if realRuns > 0 {
			ms.RealUSD = &realSum
		}
		out = append(out, ms)
	}
	return out
}

func aggregateOverall(opts ScoreOptions, runs []RunScore) OverallScore {
	o := OverallScore{Runs: len(runs), UnexpectedInFRR: opts.UnexpectedInFRRDenominator}
	cleanRuns := 0
	var realSum float64
	for _, r := range runs {
		o.TotalDistinctConfirmed += r.DistinctConfirmed
		o.TotalRawConfirmed += r.RawConfirmed
		o.TotalFalsePositives += r.DistinctFPCount
		o.TotalUnexpected += len(r.Unexpected)
		o.Refutations += r.Refutations
		o.VerdictErrors += r.VerdictErrors
		o.NotEvaluated += r.NotEvaluated
		o.PinUSD += r.Usage.USD
		if r.DistinctFPCount == 0 {
			cleanRuns++
		}
		if r.RealUSD != nil {
			realSum += *r.RealUSD
			o.RealUSDRuns++
		}
	}
	o.FRRDenominator = opts.frrDenominator(o.TotalDistinctConfirmed, o.TotalUnexpected)
	if o.FRRDenominator > 0 {
		o.FalseReportRate = float64(o.TotalFalsePositives) / float64(o.FRRDenominator)
	}
	if o.Runs > 0 {
		o.FalseReportFreeRate = float64(cleanRuns) / float64(o.Runs)
	}
	if o.RealUSDRuns > 0 {
		o.RealUSD = &realSum
	}
	return o
}

func describeRules(rules []NormRule) []RuleDesc {
	out := make([]RuleDesc, 0, len(rules))
	for _, r := range rules {
		d := RuleDesc{Name: r.Name, Class: r.Class, Reason: r.Reason}
		if r.RoutePat != nil {
			d.Route = r.RoutePat.String()
		}
		if r.TitlePat != nil {
			d.Title = r.TitlePat.String()
		}
		out = append(out, d)
	}
	return out
}

func cellLabel(c Cell) string {
	return strings.Join([]string{c.Model, c.Target, c.ContextMode}, "|")
}

func appendUniq(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// quote wraps a possibly-empty string in double quotes for a warning message.
func quote(s string) string {
	if s == "" {
		return `""`
	}
	return `"` + s + `"`
}
