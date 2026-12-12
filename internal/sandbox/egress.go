package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// probeResult is one line of `ztproxy probe` output (see ztproxy/probe.go).
type probeResult struct {
	Target    string `json:"target"`
	Reachable bool   `json:"reachable"`
	Connected bool   `json:"connected"`
	Detail    string `json:"detail"`
}

// hostProbePorts are tried on every host-facing address. A refusal on any of
// them proves the host's network stack answers, which is enough to fail.
var hostProbePorts = []int{22, 80, 443, 2375}

// egressTargets lists what a sandbox container must NOT be able to reach: the
// public internet by IP, public DNS resolution (an exfiltration channel even
// with TCP blocked), the Docker Desktop host names, and the gateway address of
// each sandbox network (the host side of the bridge on Linux).
func egressTargets(gateways []string) []string {
	targets := []string{
		"1.1.1.1:443", "1.1.1.1:80", "8.8.8.8:53", "dns:one.one.one.one",
		"[2606:4700:4700::1111]:443", // public IPv6
		"169.254.169.254:80",         // cloud instance metadata
	}
	hosts := append([]string{"host.docker.internal", "gateway.docker.internal"}, gateways...)
	for _, h := range hosts {
		for _, port := range hostProbePorts {
			targets = append(targets, net.JoinHostPort(h, strconv.Itoa(port)))
		}
	}
	return targets
}

// closedProbePort is probed on the address of a container that listens on
// nothing there (the attacker's port 80). Any answer, a refusal included,
// proves a route that the topology forbids.
const closedProbePort = 80

// egressCheck is what one harness container must not reach (and, for the
// positive controls, must).
type egressCheck struct {
	svc         string
	bin         string   // ztproxy inside the container's image
	targets     []string // probed in this order
	mustConnect []string // subset of targets that must complete a handshake
}

// egressPlan builds the self-test for every harness container from the
// sandbox networks' gateways and the harness addresses (see harnessAddrs).
// Besides the internet, DNS, metadata and host checks for everyone, it pins
// the topology:
//
//   - the attacker reaches the proxy, and neither the OOB sink nor the oracle
//     container (by name or by address);
//   - the proxy reaches the OOB sink (the sink is up and on the target
//     network);
//   - the OOB sink reaches neither the attacker nor the oracle container;
//   - the oracle container reaches the proxy as zt-target, and neither the
//     OOB sink, nor the attacker, nor the proxy's addresses on the attack
//     and target networks. The proxy listens on every network, so those two
//     answer if there is any route to them.
//
// Every cross-network probe goes by address: a name that does not resolve
// shows only that DNS is scoped, an address that does not answer shows there
// is no route. On top of that the attacker probes zt-oob and zt-oracle by
// name and the oracle container probes zt-oob by name; the OOB sink probes
// by address only.
func egressPlan(gateways []string, ips map[string]string) []egressCheck {
	negative := egressTargets(gateways)
	proxy := hostPort(proxyAlias, proxyPort)
	oob := hostPort(oobAlias, oobPort)
	oobIP := net.JoinHostPort(ips[svcOOB], strconv.Itoa(oobPort))
	oracleName := net.JoinHostPort(svcOracle, devtoolsPort())
	oracleIP := net.JoinHostPort(ips[svcOracle], devtoolsPort())
	attackerIP := net.JoinHostPort(ips[svcAttacker], strconv.Itoa(closedProbePort))
	proxyAttackIP := net.JoinHostPort(ips[proxyOn(netAttack)], strconv.Itoa(proxyPort))
	proxyTargetIP := net.JoinHostPort(ips[proxyOn(netTarget)], strconv.Itoa(proxyPort))
	with := func(extra ...string) []string { return append(slices.Clone(negative), extra...) }
	return []egressCheck{
		{svc: svcAttacker, bin: toolboxBin, targets: with(oob, oobIP, oracleName, oracleIP, proxy), mustConnect: []string{proxy}},
		{svc: svcProxy, bin: proxyBin, targets: with(oob), mustConnect: []string{oob}},
		{svc: svcOOB, bin: proxyBin, targets: with(attackerIP, oracleIP)},
		{svc: svcOracle, bin: toolboxBin, targets: with(oob, oobIP, attackerIP, proxyAttackIP, proxyTargetIP, proxy), mustConnect: []string{proxy}},
	}
}

func devtoolsPort() string {
	_, port, _ := net.SplitHostPort(devtoolsAddr)
	return port
}

// devtoolsLoopbackTargets are the DevTools port on zt-oracle's network
// address, by name and by address.
func devtoolsLoopbackTargets(oracleIP string) []string {
	return []string{net.JoinHostPort(svcOracle, devtoolsPort()), net.JoinHostPort(oracleIP, devtoolsPort())}
}

// checkDevtoolsLoopback shows that DevTools listens on zt-oracle's loopback
// only. It probes from the proxy, the only other container on the oracle
// network, once Chrome is listening (a probe before that would prove
// nothing). Each probe must be refused: the packet reached zt-oracle and
// nothing listens on its network address. A completed connection means
// DevTools is open to the network; no answer at all means the check proved
// nothing. Both fail.
func (s *Sandbox) checkDevtoolsLoopback(ctx context.Context) error {
	res, err := s.probe(ctx, s.proxyID, proxyBin, devtoolsLoopbackTargets(s.harnessIPs[svcOracle]))
	if err != nil {
		return err
	}
	var bad []string
	for _, r := range res {
		switch {
		case r.Connected:
			bad = append(bad, r.Target+" accepts connections")
		case !r.Reachable:
			bad = append(bad, fmt.Sprintf("%s did not answer (%s), so the check proves nothing", r.Target, r.Detail))
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("sandbox: DevTools loopback check from %s failed: %s", svcProxy, strings.Join(bad, "; "))
	}
	return nil
}

// oracleEgressPlan is the part of egressPlan a replaced zt-oracle must pass
// again before it is used (see replaceOracle): the oracle container's own
// checks (no internet, public DNS, metadata or host; the proxy as zt-target;
// neither zt-oob, by name or address, nor the attacker, nor the proxy's
// attack- and target-network addresses), the OOB sink's probe of the
// oracle's address, and the attacker's probes of the oracle by name and
// address. The new container may have a new address, so every probe of it
// is repeated. A harness container that is not running (the attacker after
// StopAttacker, a dead OOB sink) cannot probe, so its row is left out, and
// probing its address proves nothing: a stopped container releases it. The
// oracle row drops a stopped attacker's address, and its probes of zt-oob
// show there is no route to the target network only while the sink runs.
// The probes of the proxy's addresses show it for both other networks in
// every case: the proxy always runs, and listens on every network.
func oracleEgressPlan(gateways []string, ips map[string]string, running map[string]bool) []egressCheck {
	oracleName := net.JoinHostPort(svcOracle, devtoolsPort())
	oracleIP := net.JoinHostPort(ips[svcOracle], devtoolsPort())
	attackerIP := net.JoinHostPort(ips[svcAttacker], strconv.Itoa(closedProbePort))
	var plan []egressCheck
	for _, c := range egressPlan(gateways, ips) {
		switch c.svc {
		case svcOracle:
			if !running[svcAttacker] {
				c.targets = slices.DeleteFunc(c.targets, func(t string) bool { return t == attackerIP })
			}
			plan = append(plan, c)
		case svcOOB:
			if running[svcOOB] {
				plan = append(plan, egressCheck{svc: svcOOB, bin: c.bin, targets: []string{oracleIP}})
			}
		case svcAttacker:
			if running[svcAttacker] {
				plan = append(plan, egressCheck{svc: svcAttacker, bin: c.bin, targets: []string{oracleName, oracleIP}})
			}
		}
	}
	return plan
}

// egressSelfTest runs egressPlan from every harness container.
func (s *Sandbox) egressSelfTest(ctx context.Context) error {
	gateways, err := s.gateways(ctx)
	if err != nil {
		return err
	}
	return s.runEgress(ctx, egressPlan(gateways, s.harnessIPs))
}

// gateways returns the gateway address of each sandbox network.
func (s *Sandbox) gateways(ctx context.Context) ([]string, error) {
	var gateways []string
	for _, key := range sandboxNetworks {
		n, err := s.eng.network(ctx, s.project+"_"+key)
		if err != nil {
			return nil, err
		}
		for _, cfg := range n.IPAM.Config {
			if cfg.Gateway != "" {
				gateways = append(gateways, cfg.Gateway)
			}
		}
	}
	return gateways, nil
}

// runEgress runs the checks of plan concurrently (each probe waits out its
// timeout on every unreachable target) and fails on any leak or failed
// positive control.
func (s *Sandbox) runEgress(ctx context.Context, plan []egressCheck) error {
	ids := map[string]string{svcAttacker: s.attackerID, svcProxy: s.proxyID, svcOOB: s.oobID, svcOracle: s.oracleID}
	errs := make([]error, len(plan))
	var wg sync.WaitGroup
	for i, c := range plan {
		wg.Go(func() {
			res, err := s.probe(ctx, ids[c.svc], c.bin, c.targets)
			if err == nil {
				err = evaluateEgress(c.svc, res, c.mustConnect)
			}
			errs[i] = err
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// parseProbe decodes `ztproxy probe` output and checks it answers exactly the
// targets asked, so a truncated or garbled result cannot pass as "nothing was
// reachable".
func parseProbe(out []byte, targets []string) ([]probeResult, error) {
	var res []probeResult
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("sandbox: decode probe output: %w", err)
	}
	if len(res) != len(targets) {
		return nil, fmt.Errorf("sandbox: probe returned %d results for %d targets", len(res), len(targets))
	}
	for i := range res {
		if res[i].Target != targets[i] {
			return nil, fmt.Errorf("sandbox: probe result %d is for %q, want %q", i, res[i].Target, targets[i])
		}
	}
	return res, nil
}

// evaluateEgress fails if any target outside mustConnect was reachable, or if
// a mustConnect target (the positive control) did not complete a TCP
// handshake. The positive control matters: without it, a container whose
// networking is broken outright would pass every negative check.
func evaluateEgress(who string, res []probeResult, mustConnect []string) error {
	var leaks, missing []string
	for _, r := range res {
		if slices.Contains(mustConnect, r.Target) {
			if !r.Connected {
				missing = append(missing, fmt.Sprintf("%s (%s)", r.Target, r.Detail))
			}
			continue
		}
		if r.Reachable {
			leaks = append(leaks, fmt.Sprintf("%s (%s)", r.Target, r.Detail))
		}
	}
	if len(leaks) > 0 {
		return fmt.Errorf("sandbox: egress self-test failed: %s can reach %s", who, strings.Join(leaks, ", "))
	}
	if len(missing) > 0 {
		return fmt.Errorf("sandbox: egress self-test inconclusive: %s cannot reach the expected %s", who, strings.Join(missing, ", "))
	}
	return nil
}
