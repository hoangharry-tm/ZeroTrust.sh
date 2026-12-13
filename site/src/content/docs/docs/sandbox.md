---
title: Sandbox and threat model
description: What the sandbox assumes about the target and the agent, the three-network topology, the egress self-test, and what is not isolated.
---

## Threat model

ZeroTrust.sh runs code you did not write, and the agent driving it may be
steered by text in that code or in the app's responses. The design assumes
both are hostile:

- **The target** may try to reach the internet, the host, cloud metadata or
  the operator's network, or to escape through its compose file.
- **The agent** may be prompt-injected by source code, scanner output or HTTP
  responses into exfiltrating data, attacking something other than the
  target, or faking a confirmation.

The sandbox's job is to make the first harmless and the second unable to
affect the result. Isolation is Docker's, not a virtual machine's: a
container escape through the kernel or the container runtime is out of
scope.

## Only apps it booted

There is no option to attack a URL. A run attacks the containers it built
from the source tree you gave it.

## Compose is rewritten, not trusted

The target's compose file is loaded with compose-go, interpolating only from
the project's own `.env`, never the host environment. Every file the load
reads must be a regular file inside the source tree; compose `include` and
`extends.file` are refused.

The loaded project is then safety-rewritten:

- Published ports, privileged mode, added capabilities, host namespaces, host
  and device mounts, logging drivers, host-gateway entries and unsafe build
  options are stripped.
- Build contexts or secret files outside the source tree are refused, as is
  any name a target claims in the harness's `zt-` namespace.
- Every container gets `cap_drop: ALL`, `no-new-privileges`, and memory and
  process limits, and joins only the internal target network.

The one exception is opt-in. [`services`](/docs/configuration/#services) in
`zerotrust.yaml` can let a named target service re-gain capabilities from a
fixed allowlist (for stock images whose entrypoint starts as root and drops
privilege), which also relaxes `no-new-privileges` for that service. It keeps
every other restriction, and `run.json` records the grant
(`capability_opt_ins`). Capabilities the compose file itself adds are still
stripped.

After `docker compose up --no-start`, the created containers and networks are
checked against an independent runtime policy before anything starts. The
policy enforces the capability allowlist a second time: a target container
may hold only the capabilities its service opted into, and only an opted-in
service may lack `no-new-privileges`. Harness containers may hold none.

## Three internal networks

All three networks are `internal: true`: no route out, no host address on the
bridge, and no IPv6.

| container | networks | role |
| --- | --- | --- |
| target services | target | the app under test |
| `zt-proxy` | attack, target, oracle | logging reverse proxy to the target's entrypoint |
| `zt-attacker` | attack | the agent's hands: its HTTP requests and allow-listed tool commands run here |
| `zt-oob` | target | out-of-band sink: records every HTTP request it receives |
| `zt-oracle` | oracle | victim Chrome, and the oracle's own request path |

**`zt-proxy`**, which runs the `ztproxy serve` helper, is the only container
on more than one network. It forwards every request to the one target
entrypoint, whatever URL or Host header it is sent, and records each request
and response in the proxy log. It runs as a
container rather than a host process because on Docker Desktop the host
cannot route into an internal network at all, and any path that let it (a
published port, a non-internal network) would also be a path out. Host-side
callers reach the target by running `ztproxy send` inside a container, so
their requests cross the proxy and are logged too.

**zt-oob** sits on the target network, which only target services share, so a
callback it records was made by the target. It caps what it records, so a
target cannot fill disk or memory through it.

**zt-oracle** runs headless Chrome with DevTools listening on its own
loopback only; no network peer can reach it. The host drives the browser
through the container runtime. It reaches nothing but the target entrypoint,
through the proxy.

## Egress self-test

Before any target code starts, the harness containers start alone and every
one of them probes the network:

- None may reach the public internet over IPv4 or IPv6, public DNS, cloud
  instance metadata, or the host (Docker Desktop's host names and each
  network's gateway).
- The attacker and `zt-oracle` must reach the proxy, and the proxy must reach
  the out-of-band sink (positive controls, so a test that reaches nothing
  cannot pass by accident).
- No two of the attacker, the out-of-band sink and `zt-oracle` may reach each
  other, and `zt-oracle` must not reach the proxy's attack- or target-network
  address.
- DevTools must refuse connections from the proxy, the only other container
  on the oracle network, by name and by address.

Any failure tears everything down. Only then do the target's own services
start.

## Nothing gets the Docker socket

Container lifecycle runs through the docker CLI, and exec and inspection
through the Docker API, both from the host. The runtime policy refuses any
mount on a harness container.

## Keys stay on the host

LLM credentials never enter the sandbox. The model is called from the host
process, and the agent acts only through typed tools: an HTTP request to the
target, an allow-listed toolbox command in the attacker container, source
read and search confined to the source tree, an out-of-band token, an XSS
check, and `submit_finding`.

## Untrusted text is fenced

Source code, scanner output and target responses reach the model inside
delimited data blocks, with an instruction not to follow anything inside
them. This reduces prompt injection; it does not eliminate it, which is why
the oracle, not the model, decides what is reported.

## Confirmation is isolated from the agent

After the attack stage, the attacker container is stopped, so nothing the
agent left running there survives into confirmation. `zt-oracle` is destroyed
and recreated, and passes its egress checks again, before confirmation and
before every candidate; until that succeeds the oracle path refuses to run.
Oracle traffic originates from `zt-oracle`, which the agent never controls.

## What is not isolated

- **Image builds have network access.** `docker compose build` keeps network
  access, so the target's Dockerfile `RUN` steps can reach the internet while
  its images are built. Only the running app is isolated.
- **Container-level isolation.** A kernel or container-runtime escape is out
  of scope.
- **The victim Chrome runs without its own sandbox.** Its container already
  drops all capabilities, so Chrome cannot build one, and it runs with
  `--no-sandbox`. Replacing the container at each phase and candidate bounds
  what a page that compromised Chrome could do, but within one phase such a
  page shares the container with the pages that follow, and could disturb the
  in-container supervisor loop or that phase's browser confirmation.
- **`pre_start` hooks.** docker compose creates a hook container at
  `up --no-start`, which the runtime check sees, but `up` then replaces it
  with a fresh one. The hook container that actually runs is guarded by the
  rewrite alone, not by the runtime check.
- **The run output holds that run's secrets.** `proxy.jsonl` contains the
  victim's per-run password and session. See [Run output](/docs/reports/).
