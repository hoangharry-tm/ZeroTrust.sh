package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

// probeResult reports whether one destination is reachable from this
// container. The fields mirror the host side's decoder in internal/sandbox.
type probeResult struct {
	Target string `json:"target"`
	// Reachable is true if anything answered: a completed TCP handshake, a
	// TCP reset/refusal (the host is there, the port is closed), or a DNS
	// lookup that resolved. For an isolation check, all of these are leaks.
	Reachable bool `json:"reachable"`
	// Connected is true only for a completed TCP handshake (used for the
	// readiness check and the positive control).
	Connected bool   `json:"connected"`
	Detail    string `json:"detail"`
}

// runProbe probes each target concurrently and prints a JSON array in input
// order. A target is "host:port" (TCP connect) or "dns:name" (DNS lookup).
func runProbe(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 3*time.Second, "per-target timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	targets := fs.Args()
	if len(targets) == 0 {
		return fmt.Errorf("probe: no targets")
	}
	results := make([]probeResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			results[i] = probe(ctx, t)
		}()
	}
	wg.Wait()
	return json.NewEncoder(stdout).Encode(results)
}

func probe(ctx context.Context, target string) probeResult {
	if name, ok := strings.CutPrefix(target, "dns:"); ok {
		addrs, err := net.DefaultResolver.LookupHost(ctx, name)
		if err != nil || len(addrs) == 0 {
			return probeResult{Target: target, Detail: fmt.Sprintf("lookup failed: %v", err)}
		}
		return probeResult{Target: target, Reachable: true, Detail: "resolved: " + strings.Join(addrs, ",")}
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", target)
	if err == nil {
		_ = conn.Close()
		return probeResult{Target: target, Reachable: true, Connected: true, Detail: "connected"}
	}
	reachable, detail := classifyDialError(err)
	return probeResult{Target: target, Reachable: reachable, Detail: detail}
}

// classifyDialError decides whether a failed TCP dial still proves the
// destination is reachable. A refusal or reset means a packet came back from
// the destination, so the network path exists. Timeouts, unreachable
// networks/hosts and failed name resolution mean it does not. The rule leans
// toward "reachable" on purpose: a false alarm fails the boot loudly, while
// the opposite mistake would hide a real egress path.
func classifyDialError(err error) (reachable bool, detail string) {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return true, "refused (destination answered)"
	case errors.Is(err, syscall.ECONNRESET):
		return true, "reset (destination answered)"
	default:
		return false, err.Error()
	}
}
