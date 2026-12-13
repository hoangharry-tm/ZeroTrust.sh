<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" alt="ZeroTrust.sh" width="187" height="32">
</picture>

White-box agentic pentester for web apps: reports only exploits a
deterministic oracle confirmed against a reset copy.

[Docs](site/src/content/docs/docs/index.md) ·
[Quickstart](#quickstart) ·
[How it works](#how-it-works) ·
[Limitations](#status-and-limitations) ·
[Security](SECURITY.md)

[![CI](https://github.com/hoangharry-tm/ZeroTrust.sh/actions/workflows/ci.yml/badge.svg?branch=v2)](https://github.com/hoangharry-tm/ZeroTrust.sh/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/hoangharry-tm/ZeroTrust.sh.svg)](https://pkg.go.dev/github.com/hoangharry-tm/ZeroTrust.sh)
[![Go 1.26](https://img.shields.io/badge/go-1.26-lightgrey)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-lightgrey)](LICENSE)

You point ZeroTrust.sh at an application's source tree and compose file. It
boots the application inside an isolated Docker sandbox, a team of LLM agents
attacks the running app, and every claimed vulnerability is replayed against
a freshly reset copy while Go code, not the model, decides whether the
exploit worked. A claim without a working, replayable proof of concept is
dropped, not downgraded.

This is the `v2` branch, a from-scratch rewrite. It runs end to end, but it
is early and there are no benchmark results yet, so this README makes no
claim about how many vulnerabilities it finds or how often it is wrong.

<!-- demo: docs/demo/demo.gif (generated from docs/demo/demo.tape; caption will state model and date of the recorded run) -->

## Quickstart

You need Docker Engine with the compose v2 plugin, Go 1.26, and
[Ollama](https://ollama.com) serving a model that supports tool calling
(`ollama pull qwen3:8b`). From a clone, on the `v2` branch, run `make tools`
once to download the pinned, checksum-verified scanners into `.tools/bin`.
Then:

```sh
make build                   # build/zerotrust
./build/zerotrust doctor     # checks Docker, compose and the scanners
./build/zerotrust run testdata/vulnapp --provider ollama --model qwen3:8b
```

`testdata/vulnapp` is a small Flask app with seeded vulnerabilities and
decoys. The run writes `runs/<id>/` and prints its path; replay it with
`./build/zerotrust view runs/<id>`. Expect a small local model to confirm few
findings or none. The pipeline itself is checked by an end-to-end test with
a scripted model; [Getting started](site/src/content/docs/docs/getting-started.md)
shows how to run it. Hosted providers need an API key and an explicit spend
cap; see the [CLI reference](site/src/content/docs/docs/cli.md).

## How it works

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/perimeter-dark.svg">
  <img src="docs/diagrams/perimeter-light.svg" alt="The zerotrust process, with the agent runtime, the LLM API key and the oracles, runs on the host outside the sandbox. Inside, three internal Docker networks: attack (zt-attacker), target (the app under test and the zt-oob callback sink) and oracle (zt-oracle, the victim Chrome). zt-proxy, a logging proxy, is the only container on all three and forwards only to the app. At confirmation a candidate goes from the oracles into zt-oracle, through zt-proxy, to a reset copy of the app.">
</picture></p>

A run is a fixed sequence of stages. Each records `complete`, `partial` or
`failed` in `run.json`, and the exit status is 0 only when all of them
completed, 2 when the worst was partial, and 1 when one failed.

- **sandbox.** Load the compose file, rewrite it into a safe form, build the
  images, inject the harness containers and run the egress self-test. The
  target's own code starts only after every harness container has failed to
  reach the outside.
- **recon.** Build the static context the agents start from: routes,
  dangerous sinks and scanner leads from opengrep, ast-grep, osv-scanner and
  gitleaks. `--context-mode` sets how much of this they get, from nothing
  (`blackbox`) to a planned attack queue; comparing those modes is the
  experiment the project is built to run.
- **oracle.** Plant per-run canary secrets where `zerotrust.yaml` says the
  app keeps them, create a victim account for the browser, and start the
  out-of-band sink.
- **attack.** A planner and one specialist agent per class (injection, XSS,
  SSRF, broken access control/IDOR, SSTI) work against the running app
  through typed tools. A finding is a `submit_finding` call carrying a
  replayable proof of concept; until confirmed it is only a candidate.
- **confirm.** Stop the attacker container and replace the victim browser's.
  Then, for each candidate: reset the target, re-seed it with fresh canaries
  the agent has never seen, replay the PoC from `zt-oracle`, and let the
  class's oracle decide.
- **teardown.** Remove every container, network and volume the run created.
  It runs on its own bounded context, so it still happens after Ctrl-C.
- **report.** Write `runs/<id>/`: `findings.sarif` and `report.md` (confirmed
  findings only), `run.json` (every candidate with its verdict, stage
  statuses, settings, token use), `proxy.jsonl`, `events.jsonl`, `pocs/` and a
  self-contained `report.html`. See [Run output](site/src/content/docs/docs/run-output.md).

The reasoning behind this shape is written up as decision records:
[three networks bridged by one logging proxy](site/src/content/docs/design/adr/0001-three-network-sandbox.md),
[only deterministic oracles confirm](site/src/content/docs/design/adr/0002-oracle-only-confirmation.md),
and [provider-agnostic models with keys outside the sandbox](site/src/content/docs/design/adr/0003-provider-agnostic-llm.md).

### What counts as confirmed

The oracles are Go code; none of them takes the model's word for anything.

- **Canary** (injection, IDOR, SSTI): the harness plants random per-run
  secrets in the target (a file, a database row, another user's object).
  At confirmation it plants fresh values the agent has never seen and
  confirms only if one surfaces in a response to the PoC, and was not sent in
  the PoC's own requests under a common encoding.
- **Out-of-band** (SSRF, blind injection): the agent embeds a token the
  harness issued. At confirmation the harness swaps in a fresh token and
  confirms only if a target service calls it back. The callback sink sits on
  the target network, where nothing but target services can reach it.
- **Browser** (reflected and stored XSS): a headless Chrome inside the
  sandbox loads the victim page in a fresh browser context, logged in as a
  victim account the harness created with a per-run password. The agent never
  supplies the victim's cookies or headers. It confirms only if injected
  script ran in the target's origin and read a per-visit cookie, which rules
  out reflection that never executes and the app's own code calling the probe.
- **Replay**: every oracle above runs against a target that was reset to a
  just-booted state and re-seeded, so a finding that depended on state left
  over from the attack does not reproduce.

A candidate that is not confirmed is kept in `run.json` with a verdict:
`unconfirmed` (an applicable oracle ran and did not confirm it), `error` or
`not_evaluated`. Only `unconfirmed` is a refutation; the other two mean the
candidate was neither confirmed nor refuted. See
[Oracles](site/src/content/docs/docs/oracles.md) and
[Verdicts](site/src/content/docs/docs/concepts.md#verdicts).

### Safety model

ZeroTrust.sh runs code you did not write, and the agent driving it may be
steered by text in that code or in the app's responses. The design assumes
both are hostile.

- **Only apps it booted.** There is no option to attack a URL. A run attacks
  the containers it built from the source tree you gave it.
- **No network path out.** The target, the attacker toolbox and the harness
  containers sit on three `internal: true` Docker networks with no host
  address and no IPv6. The logging proxy is the only container on more than
  one network, and it forwards only to the target's entrypoint, whatever URL
  or Host header it is sent. Before any target code starts, an egress
  self-test from every harness container must fail to reach the internet
  (IPv4 and IPv6), public DNS, cloud metadata addresses and the host;
  otherwise the run is torn down.
- **Compose is rewritten, not trusted.** Published ports, privileged mode,
  added capabilities, host namespaces, host and device mounts, and paths
  outside the source tree are stripped or refused; every container gets
  `cap_drop: ALL`, `no-new-privileges` and memory and process limits. A named
  target service can opt (through `zerotrust.yaml`) into re-granting a minimal,
  allowlisted set of capabilities and a relaxed `no-new-privileges` — for stock
  images whose entrypoint starts as root and drops privilege — without changing
  any other protection (dangerous caps are refused; the service keeps its
  network, port, mount and resource isolation). The created containers are
  checked against an independent runtime policy before they start.
- **Nothing gets the Docker socket.** Lifecycle runs through the docker CLI
  and exec/inspection through the Docker API, both from the host.
- **Keys stay on the host.** LLM credentials never enter the sandbox; the
  agent acts through typed tools (HTTP request, an allow-listed toolbox
  command, source read/search, out-of-band token, XSS check,
  `submit_finding`).
- **Untrusted text is fenced.** Source code, scanner output and target
  responses reach the model inside delimited data blocks with an instruction
  not to follow anything inside them. This reduces prompt injection; it does
  not eliminate it, which is why the oracle, not the model, decides. The
  terminal and HTML views treat the same text as hostile.
- **Confirmation is isolated from the agent.** The attacker container is
  stopped before confirmation. The container holding the victim browser is
  destroyed and recreated, and passes its egress checks again, before
  confirmation and before every candidate. Until that succeeds the oracle
  path refuses to run. Oracle traffic originates from that container, which
  the agent never controls.

Two things this does not cover: image **builds** run with network access
(the target's Dockerfile `RUN` steps can reach the internet while the image is
built; only the running app is isolated), and the isolation is Docker's, not
a VM's: a container escape in the kernel or the runtime is out of scope. The
full threat model is in [Sandbox](site/src/content/docs/docs/sandbox.md).

## Why you might not want it

- **It needs Docker and runs the target's code.** Every run builds and boots
  the app from its compose file next to the harness containers, whose images
  the first run builds (compiling ffuf and nuclei, installing sqlmap and
  Chromium).
- **White-box only.** It needs the source tree and a compose file that boots
  the app with a single plain-HTTP entrypoint. It cannot be pointed at a
  deployed site.
- **It is slow by design.** It builds and boots the app, lets agents explore
  it, and resets the target before every candidate it confirms. A static
  scanner does none of that.
- **Five classes, no more.** Injection, XSS, SSRF, broken access
  control/IDOR and SSTI. A class is supported only once it has a
  deterministic oracle, so business-logic flaws, CSRF, weak authentication
  and anything else without one are out of scope.
- **An empty report proves nothing.** Missed bugs are the expected failure
  mode. Results depend on the model, and two runs of the same model
  on the same app can confirm different findings.
- **Some oracles need setup.** Data-exfiltration and IDOR findings are
  confirmable only through canaries declared in `zerotrust.yaml`; stored XSS
  behind a login needs the victim's login recipe.
- **Hosted models cost money.** Any provider other than Ollama needs
  `--budget-usd` and the model's per-token prices; there is no built-in price
  table, and a run will not start without them.
- **It is not a penetration test.** It does not replace a human tester or a
  code review, and it says nothing about the classes it does not cover.

## Status and limitations

`zerotrust run` works end to end against `testdata/vulnapp` and its patched
twin; that is what the integration-tagged end-to-end test checks on real
Docker with a scripted model. **There are no benchmark results yet.** Any
figure published later will come with the committed harness, raw data and
environment that produced it ([Benchmarks](site/src/content/docs/benchmarks.md)).

Known gaps:

- Not supported: https targets, WebSocket and h2c upgrades through the
  proxy, compose `include` and `extends.file`, and DNS out-of-band callbacks
  (HTTP callbacks only).
- Image builds keep network access; only the running app is isolated.
- `runs/<id>/proxy.jsonl` contains the victim's per-run password and session
  cookie, the canary values and whatever data the target returned. Treat
  `runs/` as sensitive.
- The victim Chrome runs with `--no-sandbox` inside `zt-oracle`, because its
  container drops every capability. `zt-oracle` is replaced at every
  attacker stop and every reset, but within one phase a page that
  compromised Chrome can disturb the in-container supervisor loop.
- Development and testing have been on Docker Desktop for macOS on Apple
  silicon. The CI integration job has not yet been proven on a
  GitHub-hosted runner, which would be the sandbox's first run on rootful
  Linux Docker.

The full list is on the [Limitations](site/src/content/docs/docs/limitations.md)
page.

## Documentation

- [Docs](site/src/content/docs/docs/index.md): getting started, how a run
  works, [`zerotrust.yaml`](site/src/content/docs/docs/configuration.md), the
  [CLI](site/src/content/docs/docs/cli.md), the
  [architecture](site/src/content/docs/docs/architecture.md) and the
  [design decisions](site/src/content/docs/design/index.md).
- [Security](SECURITY.md): reporting a vulnerability in ZeroTrust.sh itself.
- [Contributing](CONTRIBUTING.md): building, testing and commit style.
- [License](LICENSE): Apache License 2.0.
