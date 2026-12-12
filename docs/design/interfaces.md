# Package boundaries and Wave-1 ownership

This is the contract the four Wave-1 engineers build against. Everything crosses
between slices through `internal/core`; no slice imports another slice's
concrete types. If a change needs a new shape between slices, it changes
`internal/core` first (and this doc), with the tech lead's sign-off — that keeps
the parallel work from drifting.

## The shared core (`internal/core`)

Pure domain types and interfaces, no heavy dependencies (no Docker client, no
compose-go, no ADK). Any engineer can build a fake of a neighbouring slice from
these definitions alone and test against it.

- `Target` — the app under test: source dir + compose file, with `Resolve` to
  the absolute, existence-checked form. v1 only attacks apps it booted (no
  external-URL targets).
- `Sandbox` — `Boot / BaseURL / Send / Exec / Reset / Teardown / ProxyLog`. The
  isolated world the target runs in and the only place the agent acts. `Send` is
  the single HTTP path to the target (routed through the logging proxy, since a
  host process can't reach an internal Docker network); `ProxyLog` returns
  structured `ProxyLogEntry` records.
- `Harness` — `Sandbox` plus `ExecService` (run inside a target service
  container). Handed only to oracles so they can seed canaries; never to the
  agent.
- `Oracle` — `Kind / Seed / Confirm`, both acting through a `Harness`.
  Deterministic confirmation; it never trusts the agent's verdict. `Verdict` is
  `confirmed` or `unconfirmed` only. `OOBListener` and `VictimBrowser` are the
  live confirmation primitives the agent's tools bind to.
- `ContextPack` + `ContextMode` — the static context handed to the agent, and the
  four ablation modes (`blackbox`, `source`, `source+static`,
  `source+static+plan`).
- `Finding`, `PoC`, `HTTPRequest/HTTPResponse` — a reported vulnerability, its
  replayable request sequence, and the wire values a PoC carries.
- `SpecialistModule` — a pluggable attack domain = {prompt/skills, tool set,
  oracle kinds, benchmark tag}. v1 classes: injection, XSS, SSRF, authz/IDOR,
  SSTI.
- `ExperienceStore` (+ `NoopExperienceStore`) — reserved learning hook; v1 wires
  the no-op only.
- `RunManifest` — per-stage `complete / partial / failed / pending` status, so a
  partial or aborted run never reads as success.

## Wave-1 slices

### 1. Sandbox & environment — `internal/sandbox`
Implements `core.Sandbox` and `core.Harness`. compose-go v2 load + safety
rewrite (strip published ports/privileged/host binds, `cap_drop: ALL`, resource
limits), `docker compose` subprocess on the rewritten file, moby client for
exec/lifecycle/reset, two internal networks bridged only by a Go logging proxy
that records each request as a `core.ProxyLogEntry` and backs `Send`/`BaseURL`,
attacker toolbox image, `ExecService` into target containers (for oracle
seeding), and the boot-time egress self-test that fails the run if the sandbox
can reach the host or internet. Never mounts `docker.sock`.

### 2. Oracles & validation — `internal/oracle`
Implements `core.Oracle` for each `OracleKind` (canary, OOB, browser, replay):
per-run random canary seeder, out-of-band listener (`core.OOBListener`),
headless victim browser (`core.VictimBrowser`), and the replay validator that
reruns a `PoC` against a freshly `Reset` target. Seeds and confirms through a
`core.Harness`. Owns how a `Confirmation`/`Evidence` is produced (citing
`ProxyLogEntry` IDs). Depends on `core.Harness` only (a fake suffices for its
own tests).

### 3. Recon / static context — `internal/recon`
Produces a `core.ContextPack` per `ContextMode`: OpenGrep runner + owned rules,
ast-grep route/sink extraction, osv-scanner + gitleaks run as pinned
subprocesses (their `--format json` is a stable contract, which avoids pulling
those tools' large module graphs in and lets recon scrub the scanners'
environment), and the read/search-code tools. Populates `Routes`, `Sinks`,
`ScannerFindings`, and
(plan mode) the attack queue. Everything it emits is untrusted data.

### 4. Agents — `internal/agent`
Owns the provider factory (already seeded: `NewModel` over ADK Go v2 — gemini,
anthropic, openai, ollama-via-chat-completions), the planner agent, the
per-class exploit agents built from `SpecialistModule`s, the typed tool bindings
(`http_request` → `Sandbox.Send`, `run_tool` → `Sandbox.Exec`, `read_code`,
`search_code`, `oob_token/poll` → `core.OOBListener`, `xss_check` →
`core.VictimBrowser`, `submit_finding`), the `MaxLLMCalls` + USD budget
enforcement, the usage/cost plugin, and the prompt-injection fencing for all
untrusted data.
Findings flow through a `submit_finding` function tool, not a response schema
(OutputSchema is unreliable on OpenAI-compatible endpoints). Builds fakes of the
sandbox/oracle/recon slices for its own tests.

## Wiring (tech lead, Wave 2)
`cmd/zerotrust` composes the four slices and drives the `RunManifest` across
stages: sandbox boot → recon → oracle seed → agent attack → report. Each stage
sets its status; any failure means a non-zero exit.
