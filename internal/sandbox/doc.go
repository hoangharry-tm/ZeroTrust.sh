// Package sandbox implements core.Sandbox and core.Harness on Docker: it boots
// the target app from its own compose file inside an isolated environment and
// gives the agent an attacker container to act from.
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
//     no-new-privileges and memory/pids limits; pin the proxy variables the
//     docker CLI would copy in from the operator's config to empty; refuse
//     namespace or volume sharing with anything but the target's own
//     services; reject what cannot be made safe (build contexts or secret
//     files outside the source tree, host-side provider plugins). Every
//     container joins only the internal target network.
//  3. Inject the logging proxy and the attacker toolbox, both built from
//     Dockerfiles embedded in this package.
//  4. `docker compose build` (builds keep network access), then
//     `up --no-start`, then check the created containers and networks against
//     an independent runtime policy (verify.go) before anything starts.
//  5. Start only the proxy and attacker and run the egress self-test from
//     both: neither may reach the internet (IPv4 or IPv6), public DNS,
//     cloud metadata or the host; the attacker must reach the proxy. Any
//     failure tears everything down. Only then start the target's own
//     services.
//
// # Network topology and the proxy
//
// Two `internal: true` networks, attack and target, have no route out. The
// logging proxy (ztproxy serve) is the only container attached to both, and it
// forwards every request to the one target entrypoint, whatever URL or Host
// header the client sends. It runs as a container rather than a host process
// because on Docker Desktop the host cannot route into an internal network
// at all, and any path that let it (a published port, a non-internal network)
// would also be a path out. Host-side callers therefore reach the target by
// exec'ing the ztproxy helper inside the attacker container (Send), so their
// requests cross the same attack -> proxy -> target path and are logged too.
// The proxy log is read with the Docker archive API.
//
// Nothing is ever given the Docker socket: lifecycle runs through the docker
// CLI and exec/inspection through the moby client, both from the host.
//
// # Known gaps
//
// pre_start hooks: docker compose (5.8) creates a hook container at
// `up --no-start`, which the runtime check sees, but `up` then destroys it
// and runs a freshly created one. The hook container that actually runs is
// therefore guarded by the rewrite alone (it is built from the same
// rewritten configuration), not by the runtime check.
//
// # Testing
//
// Unit tests are hermetic (no Docker, no network beyond loopback). Tests that
// drive a real daemon carry the `integration` build tag and skip when the
// daemon is unreachable:
//
//	go test -tags integration ./internal/sandbox/
package sandbox
