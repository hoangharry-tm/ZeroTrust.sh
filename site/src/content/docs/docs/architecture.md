---
title: Architecture
description: The Go packages that make up zerotrust, the interfaces between them, and the events seam.
---

ZeroTrust.sh is a single Go binary. Its packages meet only through the
shared types in `internal/core`; no package imports another's concrete types.
The full contract between packages is
[`docs/design/interfaces.md`](https://github.com/hoangharry-tm/ZeroTrust.sh/blob/HEAD/docs/design/interfaces.md)
in the repository.

## Package map

| package | responsibility |
| --- | --- |
| `cmd/zerotrust` | The CLI (cobra): `run`, `view` and `doctor`, and the preflight `run` and `doctor` share. Picks the UI and writes `report.html`. |
| `internal/pipeline` | Stage orchestration (sandbox, recon, oracle, attack, confirm, teardown, report), the `zerotrust.yaml` harness spec, run manifest timings, and the exit status. |
| `internal/core` | Domain types and interfaces shared across the pipeline. No heavy dependencies: no Docker client, no compose-go, no agent framework. |
| `internal/sandbox` | `core.Sandbox` and `core.Harness` on Docker: compose load confined to the source tree, safety rewrite, the three internal networks bridged by the logging proxy, the attacker toolbox, the out-of-band sink, the victim Chrome, the egress self-test, reset, and stopping the attacker. |
| `internal/oracle` | Deterministic confirmation: canary, out-of-band, browser and replay oracles, and the oracle-owned victim session. Never trusts agent-written fields. |
| `internal/recon` | The context pack for each context mode, from pinned opengrep (with its own taint rules), ast-grep (routes and sinks), osv-scanner and gitleaks. Code read and search confined to the source tree. A missing or failing scanner becomes a recorded gap. |
| `internal/agent` | The agent layer on ADK Go v2: provider factory, planner, per-class specialist modules, typed tools, call-count and USD budgets, fencing of untrusted content, and scripted models for hermetic tests. |
| `internal/report` | `runs/<id>/`: SARIF, Markdown, `run.json`, `events.jsonl`, the proxy log and PoCs. |
| `internal/ui` | The application layer, which observes engine events one way: terminal-safe sanitizing of untrusted text, the event bus, `events.jsonl` reader and replay, the tui (live and replay), the plain line renderer, and `report.html`. |
| `internal/e2e` | End-to-end tests (integration build tag) with a scripted model. |
| `internal/itest` | Shared helper that skips an integration test when a dependency is missing, or fails it when <code>ZT_<wbr>REQUIRE_<wbr>INTEGRATION</code> is set. |
| `testdata/vulnapp`, `testdata/vulnapp-patched` | A small vulnerable Flask app with seeded vulnerabilities and decoys, and its patched twin. |

## Core interfaces

The main shapes in `internal/core`:

- **`Target`**: the app under test, a source directory and compose file.
  Only apps the tool booted are attacked; there are no external-URL targets.
- **`Sandbox`**: `Boot`, `BaseURL`, `Send`, `Exec`, `Reset`, `Teardown`,
  `ProxyLog`. The isolated world the target runs in and the only place the
  agent acts. `Send` is the single HTTP path to the target, routed through
  the logging proxy.
- **`Harness`**: a `Sandbox` plus `ExecService`, which runs a command inside
  a target service container. Handed only to oracles, so they can plant
  canaries; never to the agent.
- **`Oracle`**: `Kind`, `Seed`, `Confirm`, all acting through a `Harness`.
  `OOBSink` and `BrowserHost` are the in-sandbox primitives the sandbox
  provides for the out-of-band and browser oracles.
- **`ContextPack`** and **`ContextMode`**: the static context handed to the
  agent, and the four context modes.
- **`Finding`** and **`PoC`**: a reported vulnerability and its replayable
  request sequence.
- **`SpecialistModule`**: a pluggable attack domain, made of a prompt, a tool
  set, the oracle kinds that can confirm it, and a benchmark tag. The current
  modules are injection, XSS, SSRF, authz/IDOR and SSTI.
- **`ExperienceStore`**: a reserved learning hook. Only the no-op
  implementation is wired.
- **`RunManifest`**: per-stage `complete`, `partial`, `failed` or `pending`
  status, so a partial or aborted run never reads as success.

## How the agent reaches the target

Findings flow through a `submit_finding` function tool, not a structured
response schema, because structured output is unreliable on
OpenAI-compatible endpoints. The agent's other tools bind to the interfaces
above: `http_request` to `Sandbox.Send`, `run_tool` to `Sandbox.Exec`,
`read_code` and `search_code` to recon's confined readers, `oob_token` and
`oob_poll` to the out-of-band listener, and `xss_check` to the victim
browser.

The agent never receives a `Harness`, the proxy log, the victim's
credentials, or the probe payload a browser visit captured.

## Events seam

The engine publishes immutable events as a run progresses, and the
application layer (`internal/ui`) observes that stream; the run also records
them in `events.jsonl`. Nothing flows back: observers cannot change the
engine's state or influence a verdict, so adding or removing an observer
cannot change what a run reports.
