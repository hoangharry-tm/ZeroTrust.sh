package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// OOBCallbackBase is the URL a target service uses to reach the out-of-band
// sink: http://zt-oob:8081. Only target services can reach it (zt-oob sits on
// the target network alone; the proxy there forwards only to the
// entrypoint). Empty unless running.
func (s *Sandbox) OOBCallbackBase() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return ""
	}
	return "http://" + oobAlias + ":" + strconv.Itoa(oobPort)
}

// OOBRecords returns every request the sink has recorded since Boot, in
// arrival order. Records survive Reset (the sink is not a target service).
// The sink stops recording after oobMaxRecords requests; when that cap is
// reached a warning is logged, since later callbacks are then missing.
func (s *Sandbox) OOBRecords(ctx context.Context) ([]core.OOBRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return nil, ErrNotRunning
	}
	raw, err := s.eng.readFile(ctx, s.oobID, oobLogPath)
	if err != nil {
		return nil, err
	}
	recs, err := parseOOBLog(raw)
	if err != nil {
		return nil, err
	}
	if len(recs) >= oobMaxRecords {
		s.cfg.Logger.Warn("sandbox: the OOB sink reached its record cap; later callbacks were answered but not recorded",
			"project", s.project, "cap", oobMaxRecords)
	}
	return recs, nil
}

// parseOOBLog decodes the sink's JSONL file. A trailing line without a newline
// is a record still being written and is left for the next read. The sink
// numbers records 1, 2, 3... under its write lock (see ztproxy oobSink), so a
// malformed complete line or a gap in the sequence means a record was lost or
// corrupted, which is an error rather than a silently shorter list.
func parseOOBLog(raw []byte) ([]core.OOBRecord, error) {
	complete := bytes.LastIndexByte(raw, '\n') + 1
	recs := []core.OOBRecord{}
	for i, line := range bytes.Split(raw[:complete], []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r core.OOBRecord
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("sandbox: OOB record line %d is corrupt: %w", i+1, err)
		}
		if want := uint64(len(recs)) + 1; r.Seq != want {
			return nil, fmt.Errorf("sandbox: OOB records are missing entries: line %d has seq %d, want %d", i+1, r.Seq, want)
		}
		recs = append(recs, r)
	}
	return recs, nil
}
