package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// ErrOOBSinkDown is wrapped by the errors of OOBRecords and StopAttacker when
// the OOB sink's container zt-oob is not running. Nothing restarts it, so
// out-of-band confirmation is unavailable for the rest of the run; the
// pipeline checks for it with errors.Is and carries on with the other
// oracles.
var ErrOOBSinkDown = errors.New("sandbox: the OOB sink " + svcOOB + " is not running")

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
// arrival order, across epochs (StopAttacker starts the second one). Records
// survive Reset (the sink is not a target service). It fails with an error
// wrapping ErrOOBSinkDown if the sink's container is not running, since
// callbacks sent to a dead sink are lost.
// Once the current epoch holds oobMaxRecords records the sink stops
// recording until the next epoch, and a warning is logged, since later
// callbacks are then missing.
func (s *Sandbox) OOBRecords(ctx context.Context) ([]core.OOBRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return nil, ErrNotRunning
	}
	if err := s.checkOOBRunning(ctx); err != nil {
		return nil, err
	}
	raw, err := s.eng.readFile(ctx, s.oobID, oobLogPath)
	if err != nil {
		return nil, err
	}
	recs, epochCount, err := parseOOBLog(raw)
	if err != nil {
		return nil, err
	}
	if epochCount >= oobMaxRecords {
		s.cfg.Logger.Warn("sandbox: the OOB sink reached its record cap for this epoch; later callbacks were answered but not recorded",
			"project", s.project, "cap", oobMaxRecords)
	}
	return recs, nil
}

// oobLine is one line of the sink's log: a record, or (Rotation set, no
// seq) the boundary between two epochs (see ztproxy oobRotation).
type oobLine struct {
	core.OOBRecord
	Rotation uint64 `json:"rotation"`
}

// parseOOBLog decodes the sink's JSONL file and returns its records and how
// many of them are in the current epoch. A trailing line without a newline is
// a record still being written and is left for the next read. The sink
// numbers records 1, 2, 3... under its write lock, across epochs, and numbers
// rotations 1, 2... (see ztproxy oobSink), so a malformed complete line, a
// line longer than the sink can write, or a gap in either sequence means a
// record was lost or corrupted, which is an error rather than a silently
// shorter list.
func parseOOBLog(raw []byte) (recs []core.OOBRecord, epochCount int, err error) {
	complete := bytes.LastIndexByte(raw, '\n') + 1
	recs = []core.OOBRecord{}
	var rotation uint64
	for i, line := range bytes.Split(raw[:complete], []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if len(line)+1 > oobMaxLine {
			return nil, 0, fmt.Errorf("sandbox: OOB log line %d is %d bytes, longer than the sink writes", i+1, len(line)+1)
		}
		var l oobLine
		if err := json.Unmarshal(line, &l); err != nil {
			return nil, 0, fmt.Errorf("sandbox: OOB log line %d is corrupt: %w", i+1, err)
		}
		if l.Rotation != 0 {
			if l.Seq != 0 || l.Rotation != rotation+1 {
				return nil, 0, fmt.Errorf("sandbox: OOB log line %d is rotation %d (seq %d), want rotation %d", i+1, l.Rotation, l.Seq, rotation+1)
			}
			rotation, epochCount = l.Rotation, 0
			continue
		}
		if want := uint64(len(recs)) + 1; l.Seq != want {
			return nil, 0, fmt.Errorf("sandbox: OOB records are missing entries: line %d has seq %d, want %d", i+1, l.Seq, want)
		}
		recs = append(recs, l.OOBRecord)
		epochCount++
	}
	return recs, epochCount, nil
}

// checkOOBRunning asks the daemon whether zt-oob is running: nil if it is,
// an error wrapping ErrOOBSinkDown if it is not, and the daemon's own error
// if it cannot tell (which says nothing about the sink).
func (s *Sandbox) checkOOBRunning(ctx context.Context) error {
	c, err := s.eng.inspect(ctx, s.oobID)
	if err != nil {
		return err
	}
	if c.State == nil || !c.State.Running {
		return fmt.Errorf("%w (%s); callbacks sent to it are lost", ErrOOBSinkDown, containerState(c))
	}
	return nil
}

// rotateOOB starts the sink's next epoch (1, the only one): its record cap
// starts over and seq keeps counting. It runs `ztproxy oob-rotate` inside
// zt-oob, which asks the sink over its Unix control socket. Asking again for
// an epoch the sink already reached succeeds, so a lost reply can be retried.
// If the sink is not running, before the exec or after a failed one, the
// error wraps ErrOOBSinkDown. Callers hold mu exclusively.
func (s *Sandbox) rotateOOB(ctx context.Context) error {
	if err := s.checkOOBRunning(ctx); err != nil {
		return err
	}
	cmd := []string{proxyBin, "oob-rotate", "-control", oobControlPath, "-to", "1"}
	out, err := s.eng.exec(ctx, s.oobID, execSpec{Cmd: cmd, Limit: 4 << 10})
	if err == nil && !out.Interrupted && out.ExitCode == 0 {
		return nil
	}
	// The sink may have died since the check, which is what made the exec
	// fail.
	if down := s.checkOOBRunning(ctx); errors.Is(down, ErrOOBSinkDown) {
		return down
	}
	if err != nil {
		return fmt.Errorf("sandbox: rotate the OOB sink: %w", err)
	}
	return fmt.Errorf("sandbox: rotate the OOB sink (exit %d): %s", out.ExitCode, bytes.TrimSpace(out.Stderr))
}
