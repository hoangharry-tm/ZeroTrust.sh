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

// OracleHarness returns the core.Harness the oracle layer confirms through.
// Its Send runs `ztproxy send` inside zt-oracle, so oracle traffic reaches the
// target through the proxy (and is logged, with zt-oracle's address as the
// source) without ever crossing the agent-controlled attacker container, and
// keeps working after StopAttacker. BaseURL is the same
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
	return s.sendFrom(ctx, s.oracleID, req)
}

// StopAttacker stops the attacker container, so nothing the agent started
// there (a listener, a background loop) survives into confirmation. From the
// first call on, the agent-facing Exec and Send return ErrAttackerStopped,
// even if stopping fails; OracleHarness, ExecService, ProxyLog, the OOB sink
// and the browser keep working; Reset does not restart the attacker, and
// Teardown still removes it. It is idempotent, and exclusive like Reset (it
// waits for in-flight Exec/Send calls).
func (s *Sandbox) StopAttacker(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateRunning {
		return ErrNotRunning
	}
	s.agentClosed = true
	if s.attackerStopped {
		return nil
	}
	if err := s.eng.compose(ctx, s.composeArgs([]string{"stop", "--timeout", "5"}, []string{svcAttacker})...); err != nil {
		return err
	}
	// Trust the daemon, not the exit status: a container still running
	// means agent code may still run.
	cs, err := s.eng.containers(ctx)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if c.ID == s.attackerID && c.State != nil && c.State.Running {
			return fmt.Errorf("sandbox: %s is still running after stop", svcAttacker)
		}
	}
	s.attackerStopped = true
	return nil
}
