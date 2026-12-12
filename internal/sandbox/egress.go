package sandbox

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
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
