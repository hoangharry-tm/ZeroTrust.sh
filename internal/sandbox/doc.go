// Package sandbox implements core.Sandbox and core.Harness on Docker: it boots
// the target app from its own compose file inside an isolated environment and
// gives the agent an attacker container to act from. It also hosts the
// confirmation primitives the oracle layer drives from the host:
// core.OOBSink (an out-of-band HTTP sink) and core.BrowserHost (a victim
// Chrome), plus OracleHarness, the oracle's own request path.
//
// # Boot sequence
//
//  1. Load the compose file with compose-go, interpolating only from the
//     project's own .env (never the host environment). Every file the load
//     reads (the compose file, .env, env_file, label_file) must be a regular
//     file inside the source tree; include and extends.file are refused.
//  2. Safety-rewrite it (rewrite.go): strip published ports, privilege,
//     capabilities, host namespaces, host and device mounts, logging drivers,
//     host-gateway entries and unsafe build options; add cap_drop: ALL,
//     no-new-privileges and memory/pids limits (a named target service may opt
//     into re-granting an allowlisted, minimal set of caps and a relaxed
//     no-new-privileges through Config.AddCaps, for stock images whose
//     entrypoint drops privilege; nothing else about that service is relaxed);
//     pin the proxy variables the
//     docker CLI would copy in from the operator's config to empty; refuse
//     namespace or volume sharing with anything but the target's own
//     services; reject what cannot be made safe (build contexts or secret
//     files outside the source tree, secret or config names that are not a
//     single path element, host-side provider plugins) and any name a target
//     claims in the harness's zt- namespace, in any letter case (service,
//     job, alias, hostname, domain name, link alias, extra host); the
//     runtime policy refuses a target container with such a DNS name too.
//     Every container joins only the internal target network.
//  3. Inject the harness containers (see below), built from Dockerfiles
//     embedded in this package.
//  4. `docker compose build` (builds keep network access), then
//     `up --no-start`, then check the created containers and networks against
//     an independent runtime policy (verify.go) before anything starts.
//  5. Start only the harness and run the egress self-test from every harness
//     container: none may reach the internet (IPv4 or IPv6), public DNS,
//     cloud metadata or the host; the attacker and the oracle container must
//     reach the proxy, the proxy must reach the OOB sink, and no two of the
//     attacker, the OOB sink and the oracle container may reach each other.
//     The oracle container must not reach the proxy's attack- or
//     target-network address either (the proxy listens on every network).
//     Every cross-network probe goes by address (no answer means no route);
//     the attacker also probes zt-oob and zt-oracle by name, and the oracle
//     container zt-oob, while the OOB sink probes by address only. Then wait
//     for the victim browser's DevTools port and probe it from the proxy, the
//     only other container on the oracle network, by name and by address:
//     both must be refused, so DevTools listens on loopback only. Any failure
//     tears everything down. Only then start the target's own services.
//
// # Network topology
//
// Three `internal: true` networks, attack, target and oracle, have no route
// out, no host address on the bridge and no IPv6:
//
//	container        networks                role
//	target services  target                  the app under test
//	zt-proxy         attack, target, oracle  logging reverse proxy (alias zt-target on attack and oracle)
//	zt-attacker      attack                  the agent's hands (Exec/Send)
//	zt-oob           target                  OOB sink (alias zt-oob, port 8081)
//	zt-oracle        oracle                  victim Chrome + the oracle's Send
//
// The logging proxy (ztproxy serve) is the only container on more than one
// network, and it forwards every request to the one target entrypoint,
// whatever URL or Host header the client sends. It runs as a container rather
// than a host process because on Docker Desktop the host cannot route into an
// internal network at all, and any path that let it (a published port, a
// non-internal network) would also be a path out. Host-side callers therefore
// reach the target by exec'ing the ztproxy helper inside a container: Send in
// the attacker, OracleHarness().Send in zt-oracle, so their requests cross the
// proxy and are logged too, with the sending container's address as Src. The
// proxy log is read with the Docker archive API.
//
// # Confirmation primitives
//
// zt-oob (ztproxy oob, proxy image) records every HTTP request it receives as
// a core.OOBRecord JSON line and answers 200 "ok". Only target services can
// reach it, so a recorded callback was made by the target. A target cannot
// fill disk or memory through it: every recorded field is cut so that its
// JSON encoding is at most 1024 bytes (so a line is at most 4*1024+256
// bytes), it records at most 4096 requests per epoch and keeps answering once
// full, the sandbox starts one new epoch over its life (StopAttacker), and it
// serves at most 64 connections at once, without keep-alive. Records carry a
// seq that counts on across epochs, and a restarted sink resumes it from its
// file. OOBRecords reads the file with the archive API and fails with
// ErrOOBSinkDown if the sink is not running; records survive Reset. DNS
// callbacks are not supported.
//
// zt-oracle (toolbox image, which already carries chromium-headless-shell and
// ztproxy) runs headless Chrome under a small shell supervisor loop that
// starts it again on a fresh, empty profile (also its HOME) whenever it
// exits or crashes. DevTools listens on 127.0.0.1:9222 inside that
// container only, so no network peer can reach it. DialBrowser runs
// `ztproxy pipe 127.0.0.1:9222` there through docker exec and hands the host
// the stream as a net.Conn. Chrome runs with --no-sandbox: cap_drop: ALL,
// no-new-privileges and the default seccomp profile leave it no way to build
// its own sandbox, so the container is the sandbox (see chromeFlags).
//
// The browser is shared by the attack and confirm stages: during the attack
// the agent's xss_check runs pages the agent wrote in it. The rule is one
// fresh browser per confirmation phase, and one fresh browser context per
// visit. The sandbox owns the first half: StopAttacker and every Reset
// replace the zt-oracle container. Removing it ends every process inside at
// once (the kernel tears down its PID namespace as a whole, whatever those
// processes did to hide, such as a thread-group leader that exited while
// its other threads run) and drops its writable layer. The new container
// goes through the boot-time steps again: create, runtime policy check,
// start, the egress checks that involve zt-oracle (its own row, whose probes
// of the proxy's attack- and target-network addresses show there is no
// route to either network even with the attacker and the OOB sink down; and
// the OOB sink's and the attacker's probes of its address while each of
// them runs: a stopped container cannot probe), the wait for DevTools and
// the loopback check, and the browser must answer DevTools' /json/version
// (with at most 64 KiB read). Nothing is read from the old container on the
// way: it may be compromised, and a new container cannot hold its browser.
// Any failure fails the call and removes the new container (even once the
// caller's context has ended), and the oracle path stays closed until a
// StopAttacker or Reset that replaces zt-oracle succeeds: from the start of
// such a call, the oracle harness's Send and DialBrowser return
// ErrOracleNotReady, so nothing is confirmed in a container that was not
// replaced or that failed a check. The call also closes, as it starts,
// every connection DialBrowser returned, so none keeps driving the old
// browser even if the call fails before the replacement. zt-oracle's
// address may change at each reset. The second half is the oracle's: each
// visit opens its own browser context and disposes of it afterwards.
//
// After the attack stage the pipeline calls StopAttacker, the one step that
// ends the agent's influence: the attacker container stops, so nothing the
// agent left running there survives into confirmation, and Exec/Send return
// ErrAttackerStopped from then on; zt-oracle is replaced; and the
// OOB sink starts its second epoch, so callbacks during the attack cannot use
// up the record cap confirmation needs. If the sink has died, StopAttacker
// does the rest and returns an error wrapping ErrOOBSinkDown: only
// out-of-band confirmation is lost. The oracle path does not depend on the
// attacker.
//
// Nothing is ever given the Docker socket: lifecycle runs through the docker
// CLI and exec/inspection through the moby client, both from the host, and
// the runtime policy refuses any mount on a harness container.
//
// # Known gaps
//
// pre_start hooks: docker compose (5.8) creates a hook container at
// `up --no-start`, which the runtime check sees, but `up` then destroys it
// and runs a freshly created one. The hook container that actually runs is
// therefore guarded by the rewrite alone (it is built from the same
// rewritten configuration), not by the runtime check.
//
// Isolation between phases comes from replacing zt-oracle; within a phase,
// a page that compromised Chrome (which runs with --no-sandbox) controls
// zt-oracle until the next reset. Confirmation visits render target pages,
// which may carry content the agent planted, so a Chrome exploit there could
// tamper with that phase's browser confirmation.
//
// The OOB sink records the request line and Host only: request bodies are
// not recorded, and for an absolute-form request target the Host header is
// replaced by the URI's host (net/http's RFC 9112 handling).
//
// # Testing
//
// Unit tests are hermetic (no Docker, no network beyond loopback). Tests that
// drive a real daemon carry the `integration` build tag and skip when the
// daemon is unreachable:
//
//	go test -tags integration ./internal/sandbox/
package sandbox
