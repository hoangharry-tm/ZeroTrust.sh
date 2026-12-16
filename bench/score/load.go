package score

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Manifest describes a set of completed run directories to score. It is the
// explicit, reliable source of each run's cell metadata; directory-name
// inference (InferCell) is only the fallback for fields a manifest entry omits.
type Manifest struct {
	// RunsRoot optionally bases relative RunDir paths. If empty, run dirs are
	// resolved relative to the manifest file's own directory.
	RunsRoot string          `json:"runs_root,omitempty"`
	Runs     []ManifestEntry `json:"runs"`
	// Ledger maps run id / run_dir / cell-label to REAL USD spend. Optional.
	Ledger map[string]float64 `json:"ledger,omitempty"`
	// LedgerFile is an optional path (relative to the manifest) to a JSON object
	// of the same shape as Ledger; merged into Ledger (Ledger wins on conflict).
	LedgerFile string `json:"ledger_file,omitempty"`
	// GroundTruthFiles are optional paths (relative to the manifest) to external
	// ground-truth files (see GroundTruthFile) that augment DefaultTargets.
	GroundTruthFiles []string `json:"ground_truth_files,omitempty"`
}

// GroundTruthPaths returns the manifest's ground-truth files resolved against
// baseDir (the manifest's directory).
func (m *Manifest) GroundTruthPaths(baseDir string) []string {
	out := make([]string, 0, len(m.GroundTruthFiles))
	for _, p := range m.GroundTruthFiles {
		if !filepath.IsAbs(p) {
			p = filepath.Join(baseDir, p)
		}
		out = append(out, p)
	}
	return out
}

// ManifestEntry describes one run. Any of Model/Target/ContextMode/Round may be
// omitted and will be inferred from the directory name, then from run.json.
type ManifestEntry struct {
	RunDir      string `json:"run_dir"`
	Model       string `json:"model,omitempty"`
	Target      string `json:"target,omitempty"`
	ContextMode string `json:"context_mode,omitempty"`
	Round       int    `json:"round,omitempty"`
}

// LoadManifest reads a manifest JSON and merges any ledger_file into Ledger.
func LoadManifest(path string) (*Manifest, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: operator-provided run/ledger file
	if err != nil {
		return nil, fmt.Errorf("read manifest %q: %w", path, err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("decode manifest %q: %w", path, err)
	}
	if m.LedgerFile != "" {
		lf := m.LedgerFile
		if !filepath.IsAbs(lf) {
			lf = filepath.Join(filepath.Dir(path), lf)
		}
		led, err := LoadLedger(lf)
		if err != nil {
			return nil, err
		}
		if m.Ledger == nil {
			m.Ledger = map[string]float64{}
		}
		for k, v := range led {
			if _, ok := m.Ledger[k]; !ok {
				m.Ledger[k] = v
			}
		}
	}
	return &m, nil
}

// LoadLedger reads a JSON object mapping run id / run_dir / cell-label to real
// USD spend.
func LoadLedger(path string) (map[string]float64, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: operator-provided run file
	if err != nil {
		return nil, fmt.Errorf("read ledger %q: %w", path, err)
	}
	var led map[string]float64
	if err := json.Unmarshal(b, &led); err != nil {
		return nil, fmt.Errorf("decode ledger %q: %w", path, err)
	}
	return led, nil
}

// InputsFromManifest resolves a manifest into scorable RunInputs. baseDir is the
// manifest file's directory (used to resolve relative paths); pass "" for the
// current directory.
func InputsFromManifest(m *Manifest, baseDir string) ([]RunInput, error) {
	return InputsFromManifestIn(DefaultTargets, m, baseDir)
}

// InputsFromManifestIn is InputsFromManifest resolving target names against an
// explicit ground-truth map (e.g. DefaultTargets plus LoadTargets output).
func InputsFromManifestIn(targets map[string]TargetProfile, m *Manifest, baseDir string) ([]RunInput, error) {
	base := baseDir
	if m.RunsRoot != "" {
		if filepath.IsAbs(m.RunsRoot) {
			base = m.RunsRoot
		} else {
			base = filepath.Join(baseDir, m.RunsRoot)
		}
	}
	var out []RunInput
	for _, e := range m.Runs {
		dir := e.RunDir
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(base, dir)
		}
		runPath, runDir := runJSONPath(dir)
		run, err := LoadRunJSON(runPath)
		if err != nil {
			return nil, err
		}
		out = append(out, RunInput{
			RunDir: runDir,
			Cell:   resolveCell(targets, runDir, run, e),
			Round:  resolveRound(targets, runDir, e),
			Run:    run,
		})
	}
	return out, nil
}

// ScanInputs walks root for run.json files and builds a RunInput for each, with
// all cell metadata inferred from the directory path (and run.json contents as
// a fallback for model/context_mode).
func ScanInputs(root string) ([]RunInput, error) {
	return ScanInputsIn(DefaultTargets, root)
}

// ScanInputsIn is ScanInputs resolving target names against an explicit
// ground-truth map.
func ScanInputsIn(targets map[string]TargetProfile, root string) ([]RunInput, error) {
	var out []RunInput
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "run.json" {
			return nil
		}
		runDir := filepath.Dir(path)
		run, lerr := LoadRunJSON(path)
		if lerr != nil {
			return lerr
		}
		out = append(out, RunInput{
			RunDir: runDir,
			Cell:   resolveCell(targets, runDir, run, ManifestEntry{}),
			Round:  resolveRound(targets, runDir, ManifestEntry{}),
			Run:    run,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// runJSONPath returns the run.json path and its directory for a run_dir entry
// that may point either at the directory or directly at the run.json file.
func runJSONPath(dir string) (runPath, runDir string) {
	if strings.HasSuffix(dir, "run.json") {
		return dir, filepath.Dir(dir)
	}
	return filepath.Join(dir, "run.json"), dir
}

// resolveCell fills a Cell with the priority: explicit manifest field, then the
// run.json value (for model/context_mode), then directory-name inference.
// Target has no run.json field, so it comes from the manifest or the dir name.
func resolveCell(targets map[string]TargetProfile, runDir string, run *RunJSON, e ManifestEntry) Cell {
	inferred, _ := InferCellIn(targets, runDir)
	c := Cell{}

	c.Model = firstNonEmpty(e.Model, run.Model, inferred.Model)
	c.ContextMode = firstNonEmpty(e.ContextMode, run.ContextMode, inferred.ContextMode)

	// Target: manifest first, else dir inference. Normalize to the canonical
	// profile name when it resolves.
	t := firstNonEmpty(e.Target, inferred.Target)
	if p, ok := ResolveTargetIn(targets, t); ok {
		t = p.Name
	}
	c.Target = t
	return c
}

func resolveRound(targets map[string]TargetProfile, runDir string, e ManifestEntry) int {
	if e.Round > 0 {
		return e.Round
	}
	_, r := InferCellIn(targets, runDir)
	return r
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
