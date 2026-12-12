package sandbox

import (
	"context"
	"errors"
	"fmt"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// ErrOracleExec is returned by the oracle harness's Exec: the oracle has no
// business in the attacker container, and its own container runs only the
// victim browser and the request helper.
var ErrOracleExec = errors.New("sandbox: the oracle harness does not run commands in the attacker container; use ExecService for target services")

// ErrOracleNotReady is returned by the oracle harness's Send and by
// DialBrowser from the start of a StopAttacker or Reset call until a
// StopAttacker or Reset that replaces zt-oracle succeeds. After a failed call, zt-oracle may still be the previous phase's
// container, or a new one that failed its checks; retrying the call that
// failed replaces it.
var ErrOracleNotReady = errors.New("sandbox: " + svcOracle + " is not ready: the last StopAttacker or Reset failed; retry it")

// OracleHarness returns the core.Harness the oracle layer confirms through.
// Its Send runs `ztproxy send` inside zt-oracle, so oracle traffic reaches the
// target through the proxy (and is logged, with zt-oracle's address as the
// source) without ever crossing the agent-controlled attacker container, and
// keeps working after StopAttacker. After a failed StopAttacker or Reset it
// returns ErrOracleNotReady until a retry succeeds. BaseURL is the same
// http://zt-target:8080, the proxy's alias on the oracle network. Exec
// refuses with ErrOracleExec. Everything else (Boot, Reset, Teardown,
// ProxyLog, ExecService) is the Sandbox's own.
func (s *Sandbox) OracleHarness() core.Harness { return oracleHarness{s} }

type oracleHarness struct{ s *Sandbox }

var _ core.Harness = oracleHarness{}

func (h oracleHarness) Boot(ctx context.Context) error     { return h.s.Boot(ctx) }
func (h oracleHarness) BaseURL() string                    { return h.s.BaseURL() }
func (h oracleHarness) Reset(ctx context.Context) error    { return h.s.Reset(ctx) }
func (h oracleHarness) Teardown(ctx context.Context) error { return h.s.Teardown(ctx) }

func (h oracleHarness) ProxyLog(ctx context.Context) ([]core.ProxyLogEntry, error) {
	return h.s.ProxyLog(ctx)
}

func (h oracleHarness) ExecService(ctx context.Context, service string, req core.ExecRequest) (core.ExecResult, error) {
	return h.s.ExecService(ctx, service, req)
}

func (h oracleHarness) Exec(context.Context, core.ExecRequest) (core.ExecResult, error) {
	return core.ExecResult{}, ErrOracleExec
}

func (h oracleHarness) Send(ctx context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
	s := h.s
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return core.HTTPResponse{}, ErrNotRunning
	}
	if !s.oracleReady {
		return core.HTTPResponse{}, ErrOracleNotReady
	}
	return s.sendFrom(ctx, s.oracleID, req)
}

// StopAttacker ends the agent's influence on the sandbox. The pipeline calls
// it once, between the attack and confirm stages. It:
//
//   - stops the attacker container, so nothing the agent started there (a
//     listener, a background loop) survives into confirmation;
//   - replaces zt-oracle, and with it the victim browser (see
//     replaceOracle), so nothing the agent's pages ran in it during the
//     attack (xss_check) survives either, not even a process a page that
//     compromised Chrome left behind;
//   - starts the OOB sink's next epoch, so the sink's record cap starts over
//     and a flood of callbacks during the attack cannot leave confirmation
//     without room for its own; seq keeps counting and the attack's records
//     stay readable through OOBRecords.
//
// From the first call on, the agent-facing Exec and Send return
// ErrAttackerStopped, even if a later step fails. Each call that has work
// to do also closes the connections DialBrowser returned, and the oracle
// path until a StopAttacker or Reset that replaces zt-oracle succeeds:
// after a failure the oracle harness's Send and DialBrowser return
// ErrOracleNotReady, since zt-oracle may still be the attack stage's
// container. ExecService, ProxyLog and the OOB sink
// keep working either way. Reset does not restart the attacker, and
// Teardown still removes it. A failed call can be retried and does not
// repeat the attacker stop or the rotation once they are done (the
// replacement of zt-oracle is repeated); once a call has succeeded, later
// calls do nothing. It is exclusive like Reset (it waits for in-flight
// calls).
//
// A dead OOB sink does not hold up the other oracles. If zt-oob is not
// running, StopAttacker still stops the attacker and replaces zt-oracle,
// skips the rotation, and returns an error wrapping ErrOOBSinkDown: the
// agent's influence has ended, and only out-of-band confirmation is lost
// (nothing restarts the sink). Later calls do nothing and return the same
// error. Every other error means the influence has not ended yet: confirm
// nothing, or retry.
func (s *Sandbox) StopAttacker(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateRunning {
		return ErrNotRunning
	}
	s.agentClosed = true
	if s.influenceEnded {
		return s.oobDown
	}
	s.oracleReady = false
	s.revokeBrowserConns()
	if !s.attackerStopped {
		if err := s.stopAttacker(ctx); err != nil {
			return err
		}
		s.attackerStopped = true
	}
	if err := s.replaceOracle(ctx); err != nil {
		return err
	}
	if !s.oobRotated {
		switch err := s.rotateOOB(ctx); {
		case errors.Is(err, ErrOOBSinkDown):
			s.oobDown = err
		case err != nil:
			return err
		default:
			s.oobRotated = true
		}
	}
	s.influenceEnded, s.oracleReady = true, true
	return s.oobDown
}

// stopAttacker stops zt-attacker and confirms with the daemon that it is no
// longer running. Callers hold mu exclusively.
func (s *Sandbox) stopAttacker(ctx context.Context) error {
	if err := s.eng.compose(ctx, s.composeArgs([]string{"stop", "--timeout", "5"}, []string{svcAttacker})...); err != nil {
		return err
	}
	// Trust the daemon, not the exit status: a container still running
	// means agent code may still run.
	c, err := s.eng.inspect(ctx, s.attackerID)
	if err != nil {
		return err
	}
	if c.State != nil && c.State.Running {
		return fmt.Errorf("sandbox: %s is still running after stop", svcAttacker)
	}
	return nil
}
