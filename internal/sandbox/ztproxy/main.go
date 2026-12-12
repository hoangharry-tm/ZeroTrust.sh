// Command ztproxy is the sandbox's in-container helper. It is built into two
// images by internal/sandbox and never runs on the host:
//
//   - ztproxy serve: the logging reverse proxy. It is the only container
//     attached to more than one network (attack, target and oracle),
//     forwards every request to the one target entrypoint, and appends each
//     exchange as a JSON line in the shape of core.ProxyLogEntry.
//   - ztproxy send: run (via docker exec) in the attacker container, or in
//     the oracle container for the oracle's requests, to carry one Send
//     request through the proxy. Request and response travel as JSON on
//     stdin/stdout so binary bodies survive intact.
//   - ztproxy probe: TCP/DNS reachability probes for the boot-time egress
//     self-test and the target readiness check.
//   - ztproxy oob: the out-of-band sink. It sits alone on the target network,
//     answers every HTTP request with 200 "ok" and appends a bounded record
//     of it as a JSON line in the shape of core.OOBRecord.
//   - ztproxy oob-rotate: run (via docker exec) in the sink's container to
//     start a new epoch over the sink's Unix control socket, so its record
//     cap starts over while seq keeps counting.
//   - ztproxy pipe: relays stdin/stdout to one TCP address. The host runs it
//     (via docker exec) in the oracle container to reach the victim browser's
//     DevTools port, which listens only on that container's loopback.
//   - ztproxy sweep: run (via docker exec) in the oracle container to replace
//     the victim browser. It kills every process there except the init and
//     the supervisor loop, which then starts a new Chrome.
//
// It must stay standard-library only: the image build compiles this directory
// on its own (go mod init + go build), without the main module's go.mod.
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "ztproxy:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: ztproxy serve|send|probe|oob|oob-rotate|pipe|sweep [flags]")
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "send":
		return runSend(args[1:], stdin, stdout)
	case "probe":
		return runProbe(args[1:], stdout)
	case "oob":
		return runOOB(args[1:])
	case "oob-rotate":
		return runOOBRotate(args[1:], stdout)
	case "pipe":
		return runPipe(args[1:], stdin, stdout)
	case "sweep":
		return runSweep(args[1:], stdout)
	default:
		return fmt.Errorf("unknown subcommand %q (want serve, send, probe, oob, oob-rotate, pipe or sweep)", args[0])
	}
}

// httpRequest and httpResponse mirror core.HTTPRequest/core.HTTPResponse field
// for field (including JSON tags). They are duplicated rather than imported
// because this binary is built outside the main module; a test pins the shapes
// together.
type httpRequest struct {
	Method  string              `json:"method"`
	URL     string              `json:"url"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
}

type httpResponse struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
}
