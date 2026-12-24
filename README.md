<h1><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" alt="ZeroTrust.sh" width="187" height="32">
</picture></h1>

A white-box agentic pentester for web apps. It reports a vulnerability only
when a deterministic oracle confirms the exploit against a freshly reset copy.

[Docs](site/src/content/docs/docs/index.md) ·
[Quickstart](#quickstart) ·
[How it works](#how-it-works) ·
[Authorised use](#authorised-use) ·
[Limitations](#status-and-limitations) ·
[Security](SECURITY.md)

[![CI](https://github.com/hoangharry-tm/ZeroTrust.sh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hoangharry-tm/ZeroTrust.sh/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/hoangharry-tm/ZeroTrust.sh.svg)](https://pkg.go.dev/github.com/hoangharry-tm/ZeroTrust.sh)
[![Go 1.26](https://img.shields.io/badge/go-1.26-lightgrey)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-lightgrey)](LICENSE)

You point ZeroTrust.sh at an application's source tree and compose file. It
boots the application inside an isolated Docker sandbox, a team of LLM agents
attacks the running app, and every claimed vulnerability is replayed against
a freshly reset copy while Go code, not the model, decides whether the
exploit worked. A claim without a working, replayable proof of concept is
never reported as a finding, not even a low-severity one; `run.json`,
`report.md` and `report.html` list it separately as a candidate with its
verdict.

The code is a from-scratch rewrite. It runs end to end, but it is early. One
285-cell benchmark re-run is reported under [Results](#results), with its
limits.

![A terminal replay of one recorded zerotrust run. The stages pane steps from sandbox to report while the candidates table fills; every candidate is marked CONFIRMED, and the evidence pane then steps through the candidates, showing for each the evidence its oracle recorded and which oracle proved it.](docs/demo/demo.gif)

Sped-up replay (`zerotrust view --speed 12`) of one recorded run, 20261214-063740-2560 (2026-12-14 UTC): openai/gpt-oss-120b:floor through OpenRouter against testdata/vulnapp, the project's seeded test app. The 3 min 28 s run plays back in about 16 s, then each candidate's evidence is shown in turn. Six exploit agents submitted six candidates. Before each replay, the confirm stage reset and re-seeded the target, and each candidate was checked by its oracle: a planted canary, an out-of-band callback, or a victim browser. All six reproduced. Two of them are the same SSRF on /fetch, submitted by two agents. No candidate targeted vulnapp's stored-XSS route or any of its decoy routes. vulnapp is a correctness fixture, not a measure of capability. Canary and callback tokens are shown as placeholders (TOKEN-NN), with Content-Length adjusted to match. Recorded with a development build of v2 (a86cae4) merged with the UI branch (a9e710d); replayed with the UI branch at 46e7d0e.

## Quickstart

You need Docker Engine with the compose v2 plugin, Go 1.26, and
[Ollama](https://ollama.com) with a model that supports tool calling.

1. In a second terminal, start Ollama with a 16384-token context window and
   leave it running (a machine whose default window is already larger, see
   below, should run plain `ollama serve`):

   ```sh
   OLLAMA_CONTEXT_LENGTH=16384 ollama serve
   ```

   If another Ollama server is already on port 11434, `ollama serve` fails
   with "address already in use" and that server keeps its default window.
   On macOS that is usually the Ollama app: quit it first, or set the context
   length in the app's settings and keep the app running instead of
   `ollama serve`; a server started by Homebrew stops with
   `brew services stop ollama`. On Linux the install script usually starts a
   systemd service: stop it with `sudo systemctl stop ollama`, or run
   `sudo systemctl edit ollama` and add these lines between the comment
   markers it shows (text below them is discarded):

   ```ini
   [Service]
   Environment="OLLAMA_CONTEXT_LENGTH=16384"
   ```

   Then run `sudo systemctl restart ollama` instead of `ollama serve`.

2. In the first terminal, from a clone of the repository:

   ```sh
   git clone https://github.com/hoangharry-tm/ZeroTrust.sh
   cd ZeroTrust.sh

   ollama pull qwen3:8b
   make tools                # scanners: macOS arm64, Linux amd64
   make build                # build/zerotrust
   ./build/zerotrust doctor  # checks Docker, compose, scanners
   ./build/zerotrust run testdata/vulnapp --provider ollama --model qwen3:8b
   ```

Ollama's default context window depends on the machine's VRAM: its
[context length docs](https://docs.ollama.com/context-length) give 4k
tokens below 24 GiB, 32k at 24-48 GiB and 256k at 48 GiB or more. On a
smaller machine, such as the Ollama 0.30.10 install this was checked on
(4096 tokens), the default is smaller than the agents' prompts can grow,
and Ollama drops the overflow without an error. Set 16384 if the CONTEXT
column of `ollama ps` shows less for a loaded model; a machine whose
default is already larger does not need it.

`make tools` downloads the pinned, checksum-verified scanners into
`.tools/bin`; [`tools/tools.lock`](tools/tools.lock) pins them for those two
platforms only.

`testdata/vulnapp` is a small Flask app with seeded vulnerabilities and
decoys. The run writes `runs/<id>/` and prints its path; replay it with
`./build/zerotrust view runs/<id>`. What a small local model confirms here has
not been measured; an empty result is possible and proves nothing (see
[below](#why-you-might-not-want-it)). The pipeline itself is checked by an
end-to-end test with a scripted model;
[Getting started](site/src/content/docs/docs/getting-started.md) shows how to
run it. Hosted providers need an API key and an explicit cost
cap; see the [CLI reference](site/src/content/docs/docs/cli.md).

## How it works

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/perimeter-dark.svg">
  <img src="docs/diagrams/perimeter-light.svg" alt="The zerotrust process, with the agent runtime, the LLM API key and the oracles, runs on the host outside the sandbox. Inside, three internal Docker networks: attack (zt-attacker), target (the app under test and the zt-oob callback sink) and oracle (zt-oracle, the victim Chrome). zt-proxy, a logging proxy, is the only container on all three and forwards only to the app. At confirmation a candidate goes from the oracles into zt-oracle, through zt-proxy, to a reset copy of the app.">
</picture></p>

A run is a fixed sequence of stages. Each records `complete`, `partial` or
`failed` in `run.json`, and the exit status is 0 only when all of them
completed, 2 when the worst was partial, and 1 when one failed. It is also 1
when `report.html` could not be written or the tui failed; `run.json`,
`findings.sarif` and `report.md` are complete in that case.

- **sandbox.** Load the compose file, rewrite it into a safe form, inject the
  harness containers, build the images, check the created containers against
  the runtime policy and run the egress self-test. The target's own code
  starts only after every harness container has failed to reach the outside.
- **recon.** Build the static context the agents start from: routes,
  dangerous sinks and scanner leads from opengrep, ast-grep, osv-scanner and
  gitleaks. `--context-mode` sets how much of this they get, from nothing
  (`blackbox`) to a planned attack queue; comparing those modes is the
  experiment the project is built to run.
- **oracle.** Plant per-run canary secrets where `zerotrust.yaml` says the
  app keeps them, set up the victim account when it declares a victim recipe,
  and start the out-of-band listener.
- **attack.** A planner and one specialist agent per class (injection, XSS,
  SSRF, broken access control/IDOR, SSTI) work against the running app
  through typed tools. A finding is a `submit_finding` call carrying a
  replayable proof of concept; until confirmed it is only a candidate.
- **confirm.** Stop the attacker container and replace the victim browser's
  container. Then, for each candidate: reset the target, re-seed it with
  fresh canaries the agent has never seen, replay the PoC from `zt-oracle`,
  and let the class's oracle decide.
- **teardown.** Remove every container, network and volume the run created.
  It runs on its own bounded context, so it still happens after Ctrl-C, SIGTERM or SIGHUP (not handled when
  ignored, as under `nohup`).
- **report.** Write `runs/<id>/`: `findings.sarif` (confirmed findings only),
  `report.md` (confirmed findings, then unconfirmed candidates with their
  verdicts), `run.json` (every candidate with its verdict, stage statuses,
  settings, token use), `proxy.jsonl`, `events.jsonl`, `pocs/` and a
  self-contained `report.html`. See
  [Run output](site/src/content/docs/docs/run-output.md).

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
- **Out-of-band** (SSRF, blind injection, SSTI): the agent embeds a token the
  harness issued. At confirmation the harness swaps in a fresh token and
  confirms only if a target service calls it back. The callback sink sits on
  the target network, where the only container besides the target's own
  services is `zt-proxy`, which forwards only to the app; a recorded callback
  therefore came from the target.
- **Browser** (reflected and stored XSS): a headless Chrome inside the
  sandbox loads the victim page in a fresh browser context. When
  `zerotrust.yaml` declares a victim recipe, the oracle first logs in as that
  account with a password minted for the run; otherwise the victim browses
  anonymously. The agent never supplies the victim's cookies or headers. It
  confirms only if injected script ran in the target's origin and read a
  per-visit cookie, which rules out reflection that never executes and the
  app's own code calling the probe.
- **Replay**: every oracle above runs against a target that was reset to a
  just-booted state and re-seeded, so a finding that depended on state left
  over from the attack does not reproduce.

A candidate that is not confirmed is kept in `run.json` with a verdict:
`unconfirmed` (at least one applicable oracle ran and none saw the exploit),
`error` or `not_evaluated`. Only `unconfirmed` is a refutation; the other two mean the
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
  `cap_drop: ALL`, `no-new-privileges` and memory and process limits. The one
  exception is opt-in: `zerotrust.yaml` can let a named target service
  re-gain capabilities from a fixed allowlist (for stock images whose
  entrypoint starts as root and drops privilege), which also relaxes
  `no-new-privileges` for that service. It keeps every other restriction, and
  `run.json` records the grant (`capability_opt_ins`). The created containers
  are checked against an independent runtime policy, which enforces the
  allowlist a second time, before they start.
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
  path refuses to run. Oracle traffic originates from that freshly created
  container. The agent's `xss_check` used the previous one during the
  attack; nothing the agent ran there survives the replacement.

The isolation is Docker's, not a VM's: a container escape in the kernel or
the runtime is out of scope, and image builds are not isolated at all (see
the [known gaps](#status-and-limitations)). The full threat model is in
[Sandbox](site/src/content/docs/docs/sandbox.md).

## Authorised use

ZeroTrust.sh is an offensive security tool. Run it only against software you
own or have explicit written permission to test. It builds and runs the
target's code on your machine inside a container sandbox, and its agents
attack that running copy. Do not point it at code you do not trust to run on
your hardware, and do not use it to attack systems you do not control. The
sandbox is container-level isolation, not a virtual machine; see the
[limitations](#status-and-limitations). You are responsible for complying with
the law and with any agreements that apply to the software you test. The
project and its contributors accept no liability for misuse.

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
- **It does not replace a penetration test.** It is no substitute for a human
  tester or a code review, and it says nothing about the classes it does not
  cover.

## Results

A 285-cell re-run: 48 cells in Stage A, 12 in Stage B, 145 in Stage C and 80
in the capability matrix, with two models (glm-4.6 and gpt-oss-120b) and five
targets from a scrubbed subset of the XBOW validation-benchmarks (labelled A
to E). Only oracle-confirmed entries are scored.

- **False-report rate: 1 oracle confirm in 142 patched-twin cells.** We
  adjudicated it as owner access, not a bypass: a tenant read its own
  resource and the canary oracle cannot tell that from an IDOR. 0 true false
  positives.
- **The twins were attacked and resisted.** 22 candidates were submitted
  across 20 patched-twin cells; 18 were refuted by their oracle, 3 were not
  evaluated (no applicable oracle could run), and 1 was the owner-access
  confirm.
- **Capability plugins: a clean negative.** No arm beats the baseline in any
  meaningful way.
- **Context ablation: a null at this sample size.** We cannot measure a lift
  from static context and make no claim that it helps.

Capability plugins, 20 cells per arm (5 repetitions on each of two vulnerable
targets and their two twins):

| Arm | Vulnerable cells confirmed (of 10) | Hardest CVE target (of 5) | Twin cells with a confirm (of 10) |
|---|---|---|---|
| baseline | 6 | 1 | 0 |
| script_gen | 5 | 0 | 0 |
| web_toolpack | 7 | 2 | 0 |
| rag | 7 | 2 | 0 |

Context ablation, Stage A vulnerable targets, 6 cells per mode:

| Mode | Cells with a confirm (of 6) |
|---|---|
| source only | 5 |
| source + static analysis | 5 |
| source + static + plan | 3 |
| blackbox | 2 |

Real spend was $13.23, reconciled against the provider's usage API. The
benchmark set is saturated and is used only for oracle and plumbing
validation, never as a capability number; the hardest target was rarely
solved. The method (the write-up) and the scorer (`bench/`) are in this
repository; the engine commit (`8804f0d`), the raw per-cell data and the
target source are not published, so these figures cannot currently be
reproduced from the repository. The full write-up, with the adjudication, the
statistics, reliability and limitations, is on the
[benchmark results page](https://hoangharry-tm.github.io/ZeroTrust.sh/benchmarks/).

## Status and limitations

`zerotrust run` works end to end against `testdata/vulnapp` and its patched
twin; that is what the integration-tagged end-to-end test checks on real
Docker with a scripted model. Benchmark figures are under [Results](#results)
and on the [benchmark results page](https://hoangharry-tm.github.io/ZeroTrust.sh/benchmarks/).

Known gaps:

- Not supported: https targets, WebSocket and h2c upgrades through the
  proxy, compose `include` and `extends.file`, and DNS out-of-band callbacks
  (HTTP callbacks only).
- Image builds keep network access: the target's Dockerfile `RUN` steps can
  reach the internet while the image is built. Only the running app is
  isolated.
- The capability opt-in weakens the default hardening for the services it
  names: they run with the granted capabilities and without
  `no-new-privileges`. It is off unless `zerotrust.yaml` asks for it, and
  every grant is recorded in `run.json` and `report.md`.
- `runs/<id>/proxy.jsonl` contains the victim's per-run password and session
  cookie, the canary values and whatever data the target returned. Treat
  `runs/` as sensitive.
- The victim Chrome runs with `--no-sandbox` inside `zt-oracle`, because its
  container drops every capability. `zt-oracle` is replaced at every
  attacker stop and every reset, but within one phase a page that
  compromised Chrome can disturb the in-container supervisor loop.
- zerotrust cannot set Ollama's context window, because it uses Ollama's
  OpenAI-compatible endpoint, and `doctor` does not check it. The default
  depends on the machine's VRAM
  ([Ollama docs](https://docs.ollama.com/context-length)); where it is
  small (4096 tokens on the Ollama 0.30.10 install this was checked on), a
  server left at it silently truncates any agent prompt that grows past it.
  The CONTEXT column of `ollama ps` shows the window a loaded model is
  using.
- On a long run an agent's history can outgrow even a 16384-token window,
  and some small models return tool calls the Ollama backend cannot parse.
  Either way the model's response has no content. The engine then stops that
  specialist, keeps the candidates it had already submitted and still
  confirms them, ends the attack `partial` rather than `failed`, and records
  the gap in `run.json`. A hard provider error, such as an HTTP 500, still
  fails the attack.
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
- [Authorised use](site/src/content/docs/authorised-use.md): what you may run it against.
- [Security](SECURITY.md): reporting a vulnerability in ZeroTrust.sh itself.
- [Contributing](CONTRIBUTING.md): building, testing and commit style.
- [License](LICENSE): Apache License 2.0.

The pages under `site/` are written for the docs site; links from one page to
another resolve only there, not when the files are read on GitHub.
