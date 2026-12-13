package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Write writes the full runs/<id>/ layout into dir: WriteArtifacts, then
// WriteRunJSON. The pipeline calls the two halves itself, so it can record the
// report stage's outcome in the manifest between them; Write is the
// one-call form for callers that have already settled the manifest.
func Write(dir string, in Input) error {
	if err := WriteArtifacts(dir, in); err != nil {
		return err
	}
	return WriteRunJSON(dir, in)
}

// WriteArtifacts writes everything except run.json, creating dir if absent:
//
//	findings.sarif    SARIF 2.1.0, confirmed findings only
//	report.md         the human-readable summary
//	proxy.jsonl       the sandbox proxy log (if captured)
//	pocs/<id>.json    one file per confirmed finding
//
// It fails loudly: any file it cannot write is an error, so a run that could
// not be recorded does not look like one that was.
func WriteArtifacts(dir string, in Input) error {
	if in.Manifest == nil {
		return errors.New("report: Write needs a manifest")
	}
	// 0o700: the run dir holds proxy.jsonl, which carries the victim's per-run
	// credentials and session, so keep the whole tree owner-only.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("report: create run dir: %w", err)
	}

	sarif := buildSARIF(in)
	if err := writeJSONFile(filepath.Join(dir, "findings.sarif"), sarif); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte(buildMarkdown(in)), 0o600); err != nil {
		return fmt.Errorf("report: write report.md: %w", err)
	}
	if err := writePoCs(dir, in.Confirmed); err != nil {
		return err
	}
	return copyProxyLog(dir, in.ProxyLogPath)
}

// WriteRunJSON writes run.json, the run's machine-readable record. It is
// written last, so a run.json on disk means every other artifact was written
// and its manifest is final.
func WriteRunJSON(dir string, in Input) error {
	if in.Manifest == nil {
		return errors.New("report: Write needs a manifest")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("report: create run dir: %w", err)
	}
	return writeJSONFile(filepath.Join(dir, "run.json"), buildRunJSON(in))
}

// WriteEvents writes events.jsonl: one core.Event per line, in the order
// given (the run emitter's Seq order), creating dir if absent. The pipeline
// writes it after the report stage ends and before run.json. It is
// observational output, separate from run.json, which it never changes.
func WriteEvents(dir string, events []core.Event) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("report: create run dir: %w", err)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b) // Encode ends each value with a newline
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return fmt.Errorf("report: marshal event %d: %w", ev.Seq, err)
		}
	}
	// 0o600: like proxy.jsonl, events carry agent-written and target-derived text.
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), b.Bytes(), 0o600); err != nil {
		return fmt.Errorf("report: write events.jsonl: %w", err)
	}
	return nil
}

// pocPath returns the run-dir-relative path of a finding's PoC file, used in
// both the SARIF property bag and on disk.
func pocPath(id string) string { return filepath.ToSlash(filepath.Join("pocs", id+".json")) }

// writePoCs writes one JSON file per confirmed finding under pocs/. Each holds
// the full finding (metadata, the replayable PoC, and the oracle's evidence),
// so a reviewer can reproduce the exploit from the file alone.
func writePoCs(dir string, confirmed []core.Finding) error {
	if len(confirmed) == 0 {
		return nil
	}
	pocDir := filepath.Join(dir, "pocs")
	if err := os.MkdirAll(pocDir, 0o700); err != nil {
		return fmt.Errorf("report: create pocs dir: %w", err)
	}
	for _, f := range confirmed {
		if err := writeJSONFile(filepath.Join(dir, pocPath(f.ID)), f); err != nil {
			return err
		}
	}
	return nil
}

// copyProxyLog copies the sandbox proxy log into the run dir. A missing source
// (the sandbox never booted, or the snapshot could not be taken) is not an
// error — the report still stands — but an unreadable or unwritable file is.
func copyProxyLog(dir, src string) error {
	if src == "" {
		return nil
	}
	b, err := os.ReadFile(src) //nolint:gosec // G304: src is the sandbox state-dir proxy log path, pipeline-controlled, not attacker input
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("report: read proxy log %q: %w", src, err)
	}
	// 0o600: the proxy log holds the victim's per-run credentials and session.
	dst := filepath.Join(dir, "proxy.jsonl")
	if err := os.WriteFile(dst, b, 0o600); err != nil { //nolint:gosec // G703: dst is runDir/proxy.jsonl, a fixed name under our own output dir
		return fmt.Errorf("report: write proxy.jsonl: %w", err)
	}
	return nil
}

// writeJSONFile marshals v as indented JSON and writes it to path.
func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("report: marshal %s: %w", filepath.Base(path), err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("report: write %s: %w", filepath.Base(path), err)
	}
	return nil
}
