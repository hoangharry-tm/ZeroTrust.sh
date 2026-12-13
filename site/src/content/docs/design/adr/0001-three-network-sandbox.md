---
title: 'ADR 0001: Three internal networks bridged by a logging proxy'
description: Why the sandbox puts the target, the attacker and the oracle on three separate internal Docker networks with a single logging proxy between them.
sidebar:
  label: '0001: Three-network sandbox'
  order: 1
---

**Status:** Accepted. Implemented in `internal/sandbox`.

## Context

A run executes code nobody on the operator's side wrote, and it is driven by
an agent that may be steered by text in that code or in the app's responses.
Both must be treated as hostile. The sandbox has to satisfy several
requirements at once:

- The target must have no path to the internet, the host, cloud metadata or
  the operator's network.
- The agent must be able to reach the target, and nothing else.
- An out-of-band callback is evidence only if it is certain the target, not
  the agent, made it.
- Confirmation traffic must not pass through a container the agent
  controlled, or the agent could tamper with it.
- Every request must be recorded, as evidence and for the report.
- On Docker Desktop the host cannot route into an internal Docker network at
  all, and any path that would let it (a published port, a non-internal
  network) would also be a path out.

## Decision

Use three `internal: true` Docker networks, `attack`, `target` and `oracle`,
each with no host address on the bridge and no IPv6.

- Target services join only `target`.
- `zt-attacker`, the agent's container, joins only `attack`.
- `zt-oob`, the out-of-band sink, joins only `target`, so only target
  services can reach it.
- `zt-oracle`, the victim Chrome and the oracle's request path, joins only
  `oracle`. DevTools listens on its loopback only.
- `zt-proxy`, which runs `ztproxy serve`, is the only container on more
  than one network. It forwards every request to the one target
  entrypoint, whatever URL or Host header it is sent, and logs each request
  and response.

Host-side callers reach the target by running `ztproxy send` inside a
container (the attacker for the agent, `zt-oracle` for the oracle), so their
requests cross the proxy too. Before any target code starts, an egress
self-test from every harness container must fail to reach the internet,
public DNS, cloud metadata and the host, and must show the expected
container-to-container reachability; otherwise the run is torn down.

## Consequences

- A recorded callback is attributable to the target by topology alone, which
  is what lets the out-of-band oracle trust it.
- Oracle traffic never crosses the agent-controlled container. After the
  attack, the attacker is stopped and `zt-oracle` is replaced; the oracle
  path stays closed until the replacement passes its checks.
- Every request, from the agent, the oracle or the victim's login, is in the
  proxy log. That makes `proxy.jsonl` sensitive: it holds the victim's
  per-run credentials and session.
- Only plain HTTP to a single entrypoint is supported. https targets and
  WebSocket and h2c upgrades through the proxy are not supported yet.
- DNS out-of-band callbacks are not supported in the sandbox.
- Image builds are outside this design and keep network access; only the
  running app is isolated.
- Isolation is container-level. A kernel or container-runtime escape is out
  of scope.

## Alternatives considered

- **Two internal networks.** An earlier design bridged an attack network and
  a target network with the logging proxy, and sent the harness's own
  requests by running a helper in the attacker container. Confirmation
  traffic then crossed the agent-controlled container. The third network
  separates the oracle from the attacker.
- **A proxy on the host.** Not routable on Docker Desktop, and any change
  that made it routable would also open a path out of the sandbox.
- **Published ports or a non-internal network.** Each is a path out, which
  the egress self-test exists to rule out.
- **Mounting the Docker socket into a harness container.** Rejected: nothing
  in the sandbox gets the socket. Lifecycle runs through the docker CLI and
  exec and inspection through the Docker API, both from the host.
