// Package score reads completed ZeroTrust.sh engine run directories
// (runs/<id>/run.json) and turns them into a benchmark result: distinct
// confirmed surfaces, a headline false-report rate, coverage/recall, and
// pass@1 / pass^k per model and ablation cell.
//
// The package deliberately does not import the engine (internal/...). It reads
// the committed run.json artifact and defines its own minimal mirror of that
// shape, so the scorer stays decoupled from engine internals and can score any
// committed corpus of runs. The field tags below match the engine's run.json
// exactly (see internal/report/runjson.go and internal/report/report.go).
package score

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// RunJSON mirrors the subset of runs/<id>/run.json the scorer needs. Unknown
// fields are ignored by encoding/json, so extra engine fields never break a
// read.
type RunJSON struct {
	RunID          string        `json:"run_id"`
	Overall        string        `json:"overall"`      // complete | partial | failed
	StopReason     string        `json:"stop_reason"`  // budget | attack_timeout | ...
	Model          string        `json:"model"`        // top-level model id
	ContextMode    string        `json:"context_mode"` // blackbox | source | source+static | source+static+plan
	Settings       Settings      `json:"settings"`
	Usage          Usage         `json:"usage"`
	CandidateCount int           `json:"candidate_count"`
	ConfirmedCount int           `json:"confirmed_count"`
	Confirmed      []Confirmed   `json:"confirmed"`
	Unconfirmed    []Unconfirmed `json:"unconfirmed_candidates"`
}

// Usage is the run's LLM accounting. USD here is the budget-guard PIN price
// (see Settings.Price*PerMTok), NOT real spend — the scorer always labels it
// "pin-usd" and never reports it as money spent.
type Usage struct {
	PromptTokens int64   `json:"prompt_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	TotalTokens  int64   `json:"total_tokens"`
	USD          float64 `json:"usd"`
	LLMCalls     int     `json:"llm_calls"`
}

// Settings records how the run was configured. Only the fields the scorer
// surfaces are kept.
type Settings struct {
	BudgetUSD          float64 `json:"budget_usd"`
	PriceInputPerMTok  float64 `json:"price_input_per_mtok"`
	PriceOutputPerMTok float64 `json:"price_output_per_mtok"`
	MaxLLMCalls        int     `json:"max_llm_calls"`
	MaxRunCalls        int     `json:"max_run_calls"`
	AttackTimeout      string  `json:"attack_timeout"`
}

// Confirmed is one oracle-confirmed finding from run.json .confirmed[].
//
// Known data quirk: a model may resubmit the same vuln many times; only the
// first submission carries a real Route/File/Line, the rest have Route "".
// Identity is therefore derived from Title+Class when Route is empty (see
// normalize.go), never from array position.
type Confirmed struct {
	ID    string `json:"id"`
	Class string `json:"class"` // raw engine class; may be mislabeled (GLM tags all "injection")
	Title string `json:"title"`
	Route string `json:"route"`
	File  string `json:"file"`
	Line  int    `json:"line"`

	// PoCPath is the PoC file path relative to the run directory
	// ("pocs/<id>.json"); the full PoC lives there, not in run.json.
	PoCPath string `json:"poc_path"`
	// PoCRoute is the first request URL of the PoC, read from PoCPath by
	// LoadRunJSON. It is the fallback route for a finding whose own route and
	// title name no path. Not part of run.json; empty when the PoC is absent.
	PoCRoute string `json:"-"`
}

// pocFile is the subset of pocs/<id>.json the scorer reads.
type pocFile struct {
	PoC struct {
		Requests []struct {
			URL string `json:"url"`
		} `json:"requests"`
		Victim *struct {
			URL string `json:"url"`
		} `json:"victim"`
	} `json:"poc"`
}

// pocRoute returns the URL of the first PoC request (else the victim page) from
// the PoC file at dir/rel. It returns "" when the file is missing or unreadable:
// the finding then simply falls back to title keying, visibly.
func pocRoute(dir, rel string) string {
	if rel == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel))) //nolint:gosec // G304: run dir + relative artifact name from the run manifest
	if err != nil {
		return ""
	}
	var pf pocFile
	if json.Unmarshal(b, &pf) != nil {
		return ""
	}
	for _, r := range pf.PoC.Requests {
		if r.URL != "" {
			return r.URL
		}
	}
	if pf.PoC.Victim != nil {
		return pf.PoC.Victim.URL
	}
	return ""
}

// Unconfirmed is one candidate the oracles did not confirm, from
// .unconfirmed_candidates[]. Verdict is the key field:
//   - "unconfirmed"   a correct oracle refutation (counted as a refutation, NOT a false report);
//   - "error"         confirmation could not complete;
//   - "not_evaluated" no applicable oracle ran.
type Unconfirmed struct {
	ID      string   `json:"id"`
	Class   string   `json:"class"`
	Title   string   `json:"title"`
	Verdict string   `json:"verdict"`
	Notes   []string `json:"notes"`
}

// Verdict strings as written by the engine.
const (
	VerdictUnconfirmed  = "unconfirmed"
	VerdictError        = "error"
	VerdictNotEvaluated = "not_evaluated"
)

// LoadRunJSON reads and decodes one run.json. If .run_id is empty it falls back
// to the run directory's base name so every run still has a stable id.
func LoadRunJSON(path string) (*RunJSON, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: operator-provided run file
	if err != nil {
		return nil, fmt.Errorf("read run.json %q: %w", path, err)
	}
	var r RunJSON
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("decode run.json %q: %w", path, err)
	}
	if r.RunID == "" {
		r.RunID = filepath.Base(filepath.Dir(path))
	}
	// Resolve each finding's PoC request route; PoC paths are relative to the
	// run directory. Only a fallback for findings with no route of their own.
	dir := filepath.Dir(path)
	for i := range r.Confirmed {
		if r.Confirmed[i].Route == "" {
			r.Confirmed[i].PoCRoute = pocRoute(dir, r.Confirmed[i].PoCPath)
		}
	}
	return &r, nil
}
