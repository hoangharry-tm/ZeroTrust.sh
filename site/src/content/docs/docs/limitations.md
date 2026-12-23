---
title: Limitations
description: What ZeroTrust.sh does not do, does not support yet, or does not isolate. Read this before relying on a run.
---

This list is kept in step with the repository's README and project notes.
If something here is out of date, that is a documentation bug; please
[open an issue](https://github.com/hoangharry-tm/ZeroTrust.sh/issues).

## Scope

- **Web applications only**, and only ones that boot from a compose file with
  a single HTTP entrypoint. Reverse engineering, binaries, mobile apps and
  network services are not covered.
- **Five classes:** injection, XSS, SSRF, broken access control/IDOR and
  SSTI. A class counts as supported only once it has a deterministic oracle.

## Not supported yet

- https targets.
- WebSocket and h2c upgrades through the proxy.
- Compose `include` and `extends.file`.
- DNS out-of-band callbacks. Only HTTP callbacks are supported.

## Oracles need to be told where the secrets are

- The canary oracle needs `canaries` in
  [zerotrust.yaml](/docs/configuration/#canaries). Data-exfiltration and IDOR
  findings are confirmable only through canaries the harness spec declares.
- Stored XSS behind a login needs the victim recipe: seed, login and check.
- An unconfirmed candidate carries a verdict: `unconfirmed` (at least one
  applicable oracle ran and none confirmed; the notes name any that did not
  run), `error`, or `not_evaluated` (no applicable oracle could run). Only
  the first is a refutation.
  See [Verdicts](/docs/concepts/#verdicts).

## Model quality

A local model that fits on a laptop may miss vulnerabilities a hosted
frontier model would find, or fail to produce a PoC the oracle accepts.
Missed bugs are the expected failure mode; reporting unconfirmed ones is not.

## Local models through Ollama

- **zerotrust cannot set Ollama's context window.** It uses Ollama's
  OpenAI-compatible endpoint, and `doctor` does not check the window. The
  default depends on the machine's VRAM
  ([Ollama docs](https://docs.ollama.com/context-length)); where it is
  small (4096 tokens on the Ollama 0.30.10 install this was checked on), a
  server left at it silently truncates any agent prompt that grows past it.
  The CONTEXT column of `ollama ps` shows the window a loaded model is
  using; if it shows less than 16384, start the server with 16384, as
  [Getting started](/docs/getting-started/#run-it-with-a-local-model)
  shows.
- **A larger window can still be outgrown, and a model's tool calls can be
  unparseable.** On a long run an agent's history can outgrow even a
  16384-token window, and some small models return tool calls the Ollama
  backend cannot parse. Either way the model's response has no content. The
  engine then stops that specialist, keeps the candidates it had already
  submitted and still confirms them, ends the attack `partial` rather than
  `failed`, and records the gap in `run.json`. A hard provider error, such as
  an HTTP 500, still fails the attack.

## Benchmark results are small and limited

One 285-cell re-run is published, with its limits: small n, two models, a
saturated benchmark set used only as a capability floor, and a hardest target
that was rarely solved. The two comparisons it ran, capability plugins and
context modes, came out negative or null. See
[Benchmark results](/benchmarks/#6-limitations).

## Isolation

- **Image builds have network access.** The target's Dockerfile `RUN` steps
  can reach the internet while the image is built; only the running app is
  isolated.
- **The capability opt-in weakens the default hardening** for the services
  [`services`](/docs/configuration/#services) names: they run with the granted
  capabilities and without `no-new-privileges`. It is off unless
  `zerotrust.yaml` asks for it, and every grant is recorded in `run.json` and
  `report.md`.
- **Isolation is container-level, not a virtual machine.** A container escape
  in the kernel or the runtime is out of scope.
- **The victim Chrome runs with `--no-sandbox` inside `zt-oracle`.** Its
  container drops all capabilities, so Chrome cannot build its own sandbox.
  `zt-oracle` is replaced on every attacker stop and every reset, but within
  one phase a page that compromised Chrome can disturb the in-container
  supervisor loop.
- **`pre_start` hooks** are guarded by the compose rewrite alone, not by the
  runtime policy check. See [Sandbox](/docs/sandbox/#what-is-not-isolated).

## Run output contains that run's secrets

`proxy.jsonl` records each request and response that crossed the proxy,
headers and bodies included (each logged body is cut at 4 MiB). That includes
the victim's per-run password and session cookie, the canary values, and
whatever data the target returned. The credentials are useless once the run
is torn down. Even so, treat `runs/` as sensitive and do not publish it
unredacted.

## Platforms and CI

- Development and testing have been on Docker Desktop for macOS on Apple
  silicon. The CI workflow targets native Docker on Ubuntu; other engines
  may work but are untested.
- The CI integration job has not yet been proven on a GitHub-hosted runner,
  which would be the sandbox's first run on rootful Linux Docker.
- `make tools` knows macOS on arm64 and Linux on amd64 only. Elsewhere,
  install the pinned scanner versions yourself.
