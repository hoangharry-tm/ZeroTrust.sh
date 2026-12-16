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
rewrite (strip published ports/privileged/host binds, `cap_drop: ALL` +
`no-new-privileges`, resource limits). A per-service opt-in (`Config.AddCaps`,
wired from `zerotrust.yaml` `services:`) re-grants an allowlisted, minimal set
of caps and relaxes `no-new-privileges` for a named service only — for stock
images whose entrypoint drops privilege — and touches no other protection; the
independent runtime policy enforces that the opt-in holds only the granted caps
and nothing else. `docker compose` subprocess on the rewritten file, moby client for
exec/lifecycle/reset, two internal networks (superseded by the Wave-2 "Topology"
section below, which describes the three-network attack/target/oracle layout the
code now uses) bridged only by a Go logging proxy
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
Exploit specialists run strictly serially: the attack stage runs one specialist
per plan item, in order, each to completion before the next begins — no
concurrent specialists and no sub-agents. The only concurrency is ADK's default
task runner running multiple tool calls within a single specialist turn, which
is why `findingSink` is mutex-guarded.

## Wiring (tech lead, Wave 2)
`cmd/zerotrust` composes the four slices and drives the `RunManifest` across
stages: sandbox boot → recon → oracle seed → agent attack → report. Each stage
sets its status; any failure means a non-zero exit.

Contracts the slices left for wiring to honour:

- **Placement.** On Docker Desktop the host cannot route into the sandbox's
  internal networks; `Sandbox.Send` reaches the target by exec'ing a helper in
  the attacker container. The OOB listener and the victim browser therefore
  run inside the sandbox (superseded by Wave 2, see "Topology" below).
- **Oracle construction.** `oracle.NewReplayOracle` wraps an inner oracle and
  never reads `PoC.Expect`. `oracle.Listener.Start` refuses to run without
  `WithSink` and `WithTargetOrigin` or an explicit `WithTrustedTopology()`.
  (Wave 2 removed the browser's `WithCanaries`; see "Oracle construction"
  below.)
- **Agent prompts.** XSS payloads must call `oracle.ProbeJS()` (or otherwise
  pass `document.cookie` to the probe): the browser oracle confirms only when
  the probe's payload carries the visit's `zt_canary` cookie. The victim page
  is loaded with a plain GET; every header of the victim request is dropped
  and its method and body are ignored (Wave 2).
  `PoC.Expect` is the agent's note, not evidence: no
  oracle confirms on it. The OOB oracle uses it only to find which
  listener-issued tokens to swap for a fresh one, so the agent should list the
  tokens it embedded there.
- **Scanner paths.** `doctor` resolves scanners from the pinned tools
  directory, located from the running binary (`<real executable
  dir>/../.tools/bin`, where `make tools` installs them for
  `build/zerotrust`) and never from the working directory, then `ZT_*` env
  vars, then `PATH`; recon resolves from `ZT_*` then `PATH`. A `ZT_*` value
  must be an absolute path; both refuse anything else. The pipeline hands
  recon the canonical path (symlinks resolved) that preflight vetted and
  probed, and recon refuses a relative one, so a run cannot silently use a
  different install.

## Wave 2: in-sandbox oracles, the run pipeline, the report

Wave 2 wires the slices into `zerotrust run`. The shapes below are the
contract between the Wave-2 work items; change them here first.

### Topology

Three `internal: true` networks, all with no host address on the bridge and
no IPv6. The logging proxy (`zt-proxy`, alias `zt-target`) is the only
container on more than one of them, and it forwards only to the target
entrypoint, whatever URL or Host header it is sent.

| container     | networks         | role |
|---------------|------------------|------|
| target services | target         | the app under test |
| `zt-proxy`    | attack, target, oracle | logging reverse proxy to the entrypoint |
| `zt-attacker` | attack           | the agent's hands (`Sandbox.Exec`/`Send`) |
| `zt-oob`      | target           | out-of-band sink: records every HTTP request it receives |
| `zt-oracle`   | oracle           | victim Chrome (DevTools on its own loopback only) + the oracle's request path |

Consequences the oracle layer relies on:

- Only target services can reach `zt-oob`, so a recorded callback was made by
  the target (`core.OOBSink`; the listener is constructed with
  `WithTrustedTopology()` on that basis). DNS callbacks are not supported in
  the sandbox.
- The victim browser reaches nothing but the target entrypoint, through the
  proxy, so its traffic is logged and confined by topology. No network peer
  can reach its DevTools port; the host drives it over the container runtime
  (`core.BrowserHost`).
- Oracle traffic never crosses the agent-controlled container:
  `Sandbox.OracleHarness()` returns a `core.Harness` whose `Send` runs from
  `zt-oracle`. After the attack stage the pipeline calls
  `Sandbox.StopAttacker`, so nothing the agent left running in `zt-attacker`
  can interfere with confirmation.
- Every browser reset replaces the `zt-oracle` container: `StopAttacker` does
  it once, and every `Reset` does it again. Nothing that ran in the old
  container survives (removing it ends its whole PID namespace and drops its
  writable layer), and the new one passes the boot-time checks before it is
  used: runtime policy, the egress checks that involve it, and DevTools on
  loopback only. Consequences for callers: connections `DialBrowser`
  returned earlier are closed when a reset starts (even one that then fails
  before the replacement), and `zt-oracle`'s address can change,
  so nothing may cache it. If any step fails, the call fails and the new
  container is removed.
- The oracle path is closed while a browser reset is not done: from the
  start of a `StopAttacker` or `Reset` call until a `StopAttacker` or
  `Reset` that replaces `zt-oracle` succeeds,
  `OracleHarness().Send` and `DialBrowser` return
  `sandbox.ErrOracleNotReady` without reaching any container. After a
  failure `zt-oracle` may still be the previous phase's container, or a new
  one that failed a check, so nothing is confirmed until the failed call has
  been retried successfully.
- `StopAttacker` returns nil once the agent's influence has ended: the
  attacker is stopped, `zt-oracle` replaced and the OOB sink in its second
  epoch. An error wrapping `sandbox.ErrOOBSinkDown` means the influence has
  ended all the same, and only out-of-band confirmation is lost (the sink is
  not running and nothing restarts it); the pipeline carries on with the
  other oracles, and later calls return the same error. Any other error
  means the influence has not ended: confirm nothing (a retry repeats only
  the steps not yet done, and always the replacement of `zt-oracle`).
  `OOBRecords` also wraps `ErrOOBSinkDown` when the sink is not running.

### Oracle-owned victim session

The agent no longer supplies any victim header: the browser drops every header
of `PoC.Victim` and reports the names. If the target's harness spec declares a
victim account, the browser oracle seeds it (per-run random password, written
on stdin to the seed command) and logs it in itself through the oracle
harness before each visit; the session cookies go into a fresh browser
context. Without a victim account the victim is anonymous. The probe payload
(`document.cookie`) is never echoed back to the agent.

Every visit also carries a fresh, script-readable `zt_canary` cookie
(`oracle.CanaryCookie`); `BrowserResult.CanaryObserved` is true only when the
probe payload contained it, i.e. injected script read the victim's cookie
jar. The browser oracle confirms only when both `ScriptExecuted` (the probe
fired from the target origin) and `CanaryObserved` hold: the app's own code
can call the probe (a same-origin JSONP endpoint with a caller-chosen
callback name), but it cannot know the per-visit cookie value. The agent's
`xss_check` reports both flags, so the agent can tell a gadget call from a
confirmable payload.

### Oracle construction (Wave 2)

The `internal/oracle` API the pipeline wires against. It depends only on
`internal/core`; the sandbox provides `core.OOBSink`, `core.BrowserHost` and
the oracle harness.

```go
// Out-of-band: sink-backed, binds nothing locally.
l := oracle.NewListener(oracle.WithSink(sink), oracle.WithTrustedTopology())
err := l.Start(ctx)                // after Boot; checks the sink answers
oob := oracle.NewOOBOracle(l, oracle.WithOOBReseed(reseed))

// Victim account (optional): password minted here, never shown to the agent.
v, err := oracle.NewVictim(username, &oracle.VictimSeed{Service: s, Argv: argv}, loginTemplate,
    oracle.VictimCheck(checkRequest)) // optional

// Agent-facing browser (xss_check): logs in through the oracle harness.
b, err := oracle.NewBrowser(oh.BaseURL(),
    oracle.WithBrowserHost(host), oracle.WithVictim(v), oracle.WithLoginHarness(oh))

// Browser oracle: Seed plants the victim; Confirm logs in through its harness.
bo, err := oracle.NewBrowserOracle(oracle.WithBrowserHost(host), oracle.WithVictim(v))
```

- `NewBrowser`/`NewBrowserOracle` fail without `WithBrowserHost`; `NewBrowser`
  with a victim fails without `WithLoginHarness`. Share one `*Victim` between
  the two so both use the seeded password. `baseURL` is the target as the
  in-sandbox browser reaches it (the oracle harness's `BaseURL`).
- A victim login that cannot be sent, answers outside 2xx/3xx, or sets no
  cookie is a Go error from `Visit`/`Confirm` (harness misconfiguration), not
  an unconfirmed verdict. With `VictimCheck`, the oracle then sends the check
  request with the login's cookies through the same harness and requires an
  exact 2xx (a redirect fails), so a failed login that still redirects and
  sets a flash cookie is caught; a failed check is also a Go error. Without a
  check the visit's Detail says the login is unverified. `Confirm` logs in
  before firing the PoC's planting requests.
- The seed command gets the password on stdin as its exact bytes (no trailing
  newline); `{{username}}` in its argv is replaced; `{{password}}` there is
  rejected. Login template placeholders are substituted literally, so the
  username is restricted to letters, digits and `._@-`. `{{password}}` may
  appear only in the login's body or header values (never its URL, which
  transport errors repeat), and never in the check; every login and seed
  error is redacted before it can reach the agent.
- The login request, and its response with the session cookie, cross the
  logging proxy, so the proxy log holds the victim's credentials: it must not
  be shown to the agent.

### Harness spec (`zerotrust.yaml`)

Optional file at the target's source root (or `run --harness PATH`). It tells
the harness what it cannot infer from compose. No secrets live in it: tokens
and the victim password are minted per run.

```yaml
entry:                 # the HTTP entrypoint (flags --entry-service/--entry-port override)
  service: web
  port: 5000
canaries:              # per-run secrets for the canary oracle
  - service: web
    file: /srv/flag.txt                 # token written as the file's sole contents
  - service: web
    command: [python, /app/zt_seed.py, secret]   # token on stdin; must upsert
    where: "row in table secrets"       # note shown to the agent
victim:                # the browser oracle's victim account
  username: victim
  seed:                                 # optional; password on stdin; must upsert
    service: web
    command: [python, /app/zt_seed.py, victim]
  login:                                # {{username}} / {{password}} substituted
    method: POST
    path: /login
    headers: {Content-Type: application/x-www-form-urlencoded}
    body: "username={{username}}&password={{password}}"
  check: {method: GET, path: /inbox}    # optional; must answer 2xx (no redirect) once logged in
```

The check is sent the login's cookies that apply to its URL, in the order a
browser sends them (longest path first). When the check's response changes
those cookies (rotates, deletes, empties or adds one), the oracle sends the
check again with the changed cookies. That request must answer 2xx as well, and
its response may not delete a cookie it was sent. Of the cookies installed in
the victim's browser, those that apply to the check URL are exactly the ones
the last check was sent and answered 2xx for, except the per-visit `zt_canary`
cookie, which is added on `/` after the check and never sent to it: a rotated
session is followed, a cookie the app clears once shown (Django's cookie-backed
messages) is dropped, and a Set-Cookie the oracle reads differently from a
browser ends in a jar the app accepted once more, or in an error. Login cookies
on paths outside the check URL are installed as the login set them, unverified;
a cookie the check response sets on such a path is not installed.

The second response's own changes are not applied. If it rotates a cookie it
was sent, the browser gets the value the check accepted, and an app that
retires a session value on every request has already retired it, so the visit
may run without the session. The visit's description of the victim notes this
case, and any cookie that was not installed.

Seed and plant commands re-run after every Reset and at confirmation time with
fresh tokens, so they must overwrite, not append. Without canaries the canary
oracle is not wired and the oracle stage is partial.

### Pipeline (`internal/pipeline`, driven by `cmd/zerotrust run`)

Stages, each recorded in the `RunManifest` with start/end times:

1. preflight (before any stage): the target and the output root are
   validated first (the output root may not resolve into the source tree);
   then the doctor-resolved tool paths, refusing before execution any tool
   binary in the target source tree (a binary there, a link placed there, or
   a link pointing there), whether it came from the pinned tools directory, a
   `ZT_*` variable or `PATH`, docker included. Containment is decided by file
   identity, not by comparing path strings: each component of the path is
   resolved in turn (symlinks followed, `..` applied to the resolved
   directory) and the path is inside if any directory on the way is the same
   file as the tree root, so a case alias on a case-insensitive filesystem
   or a directory symlink inside the tree does not get around it. What is
   walked is exactly what is used. A tool path is walked as given, `..`
   applied the kernel's way, because the kernel resolves it at exec. The
   output root is first made absolute and cleaned (`..` removed as text, as
   `filepath.Join` does), that cleaned path is walked up to its first
   component that does not exist yet, and `CheckTarget` returns it: the run
   is written under exactly that path. The vetted scanner path is
   canonicalised once; that path is what the probe runs, `run.json` records
   and recon executes.
   Docker required; scanners required in the static modes. Any provider
   other than ollama needs `--budget-usd`, `--price-input-per-mtok` and
   `--price-output-per-mtok`, all > 0; there is no built-in price table.
2. `sandbox`: boot (includes the egress self-test).
3. `recon`: `ContextPack` for the chosen mode, from the doctor-resolved
   scanner paths; any gap makes it partial.
4. `oracle`: build the canary / OOB / browser oracles from the harness spec,
   each wrapped in `NewReplayOracle` whose reseed hook re-seeds the other
   oracles (the wrapper re-seeds its own), so a confirmation resets once and
   re-seeds each oracle once; seed. No canaries, or a victim without a
   `check` request ("victim login unverified"), makes it partial.
5. `attack`: the agent engine with the plain `Sandbox`, the sink-backed
   listener, the in-sandbox browser, the seed canaries and `oracle.ProbeJS()`.
   A budget or call-cap stop makes it partial. So does a priced model that
   answers without token usage (no metadata, or all counts zero): the cost
   estimate (`usage.usd` in `run.json`: token counts times the configured
   `--price-*` per-token prices, not a billed amount) is computed from usage,
   so the engine refuses the next call, records the gap
   "USD cap cannot be enforced: the model reported no token usage" and the
   stop reason `usage_unreported`. An unpriced model (ollama) is not metered.
6. `confirm`: stop the attacker, then for every candidate finding try the
   replay-wrapped oracles of its class's module in order until one confirms.
   If `StopAttacker` fails with `sandbox.ErrOOBSinkDown`, confirmation
   continues without the OOB oracle and the stage is partial; any other
   `StopAttacker` error confirms nothing (the oracle path would refuse with
   `sandbox.ErrOracleNotReady` anyway), fails the stage and lists every
   candidate with verdict `error` and that reason. A candidate whose oracle
   or Reset failed during confirmation (including `ErrOracleNotReady` after a
   failed Reset) gets verdict `error`, not `unconfirmed`, and makes the stage
   partial (failed if every candidate errored); the next candidate's replay
   Reset retries the sandbox. A candidate for which an applicable oracle
   never ran (disabled, e.g. OOB after `ErrOOBSinkDown`; not wired; or no
   module for its class) gets verdict `not_evaluated`, with a note saying
   why — i.e. no applicable oracle could run. `unconfirmed` means at least
   one applicable oracle ran and none saw the exploit (a refutation), even if
   another listed oracle kind was skipped.
   The candidate list is recorded (all `error`) before confirmation starts,
   so a panic during it does not lose them.
7. `teardown`: final proxy-log snapshot, then remove every container, network
   and volume, each on a fresh bounded context so it runs even after a
   cancel (Ctrl-C, SIGTERM or SIGHUP; a second signal kills the process;
   SIGHUP is not caught when ignored, so `nohup` still works, and teardown on
   SIGHUP is best-effort since sshd may follow the HUP with a SIGKILL). A failed
   teardown fails the run. A panic in any stage is recovered: if teardown had
   not yet called `Runtime.Teardown` (the panic came before it, or in the
   snapshot), the sandbox is still removed, once, without retrying the step
   that panicked.
8. `report`: write `runs/<id>/`; `events.jsonl` after the report stage
   ends, `run.json` last.

Exit status: 0 when every stage is complete, 2 when the worst stage is
partial, 1 when any stage failed (or the run could not start, or panicked).
The CLI also exits 1 when `report.html` could not be written or the tui
failed, turning a 0 or 2 into 1; `run.json`, `findings.sarif` and `report.md`
are complete in that case (`report.html` is written after the engine's report
stage, through a temporary file and a rename).

### Run output (`internal/report`)

`runs/<id>/` (the output root may not be inside the target source tree):

- `run.json` — manifest (stage statuses and timings), zerotrust/tool/docker
  versions, provider and model, context mode, token usage and USD, stop
  reason, recon gaps, safety-rewrite changes, candidate and confirmed counts,
  and each unconfirmed candidate with its verdict (`unconfirmed`: at least one
  applicable oracle ran and none saw the exploit; `error`: confirmation could
  not be completed; `not_evaluated`: no applicable oracle could run) and the oracles' notes.
- `findings.sarif` — SARIF 2.1.0, confirmed findings only.
- `report.md` — human-readable summary.
- `proxy.jsonl` — the sandbox proxy log.
- `pocs/<finding-id>.json` — each confirmed finding's PoC and evidence.
- `events.jsonl` — the run's events, one `core.Event` per line in `seq`
  order (see "Events seam" below).
- `trace/llm.jsonl` — only with `--trace`: one JSON record per model call, the
  full request (model, system instruction, conversation, offered tools,
  generation config incl. temperature) and the full response (content, tool
  calls with arguments, finish reason, token usage), untruncated. Sensitive
  (fenced untrusted content verbatim; may echo the victim's credentials);
  nothing is scrubbed in the engine, so it is opt-in. `run.json` records
  `trace.enabled` and `trace.path`.

Implementation refinements (Wave 2, E3):

- A failed or aborted run still writes `runs/<id>/`, so there is always a
  record of what happened; the stages that never ran stay `pending` and the
  overall verdict in `run.json` reflects that (worst-of). The report stage is
  marked `complete` only after the other files are written, and `run.json` is
  written last, so its manifest is final; `report.md` shows the report stage
  as in progress.
- `run.json` additionally carries the overall verdict, the resolved scanner
  paths (not just versions), the LLM call count, the engine's attack gaps,
  the run settings (target and harness paths, budget, token prices, call cap,
  attack timeout), and a one-line summary of each confirmed finding (its full
  PoC and evidence live in `pocs/`).
- `report.md` treats agent- and target-supplied text as untrusted: inline
  values are escaped, and PoC requests sit in a fence longer than any
  backtick run they contain.
- `findings.sarif` locations are source-relative, percent-encoded URIs under
  `uriBaseId: "SRCROOT"`; a file that is absolute, escapes the tree or is a
  URI with a scheme goes into the result's `reportedFile` property instead.
- `findings.sarif` is validated in a unit test against the committed SARIF
  2.1.0 JSON schema (`internal/report/testdata/`).

### Events seam (`internal/core/events.go`)

A one-way channel that lets an observer (a UI) watch a run without the engine
depending on it. The engine publishes; the observer consumes; nothing flows
back.

- **Contract.** `core.Event` is an immutable value: `seq`, `time`, `kind` and
  optional fields (`stage`, `status`, `agent`, `tool`, `method`, `route`,
  `http_status`, `candidate_id`, `class`, `title`, `oracle`, `verdict`,
  `detail`, and `usage` on `budget_tick`). Kinds: `stage_started`,
  `stage_ended`, `invoke_agent`, `execute_tool`, `tool_returned`,
  `candidate_submitted`, `oracle_verdict`, `budget_tick`, `gap`, `warning`.
  The JSON tags are the wire format and are frozen for v1. An event holds no
  pointer into engine state and no key or credential; `detail`, `title` and
  `route` are cut to 2 KiB and are untrusted (agent- or target-written).
  `candidate_id` is the run-unique `<run-id>-NNN`, the same on
  `candidate_submitted` and `oracle_verdict`.
- **Publishing.** `pipeline.Config.Events` takes a `core.EventSink` (nil:
  `core.NopSink`). The run's `core.Emitter` stamps `seq` and `time`, records
  every event in memory, and hands the sink a copy through a bounded queue
  drained by one goroutine that recovers panics. A full queue drops the event
  for the sink only and counts it; dropped events and sink panics are noted
  as `warning` events in the record. `Close` waits at most one second for the
  queue to drain, so a sink that blocks forever is abandoned, not waited on.
  An abandoned sink keeps its drain goroutine for the life of the process:
  harmless for the one-shot CLI, but a long-lived host running many runs must
  not attach a sink that can block forever.
- **Memory.** The in-memory record keeps every event of the run until the
  report stage writes it. It has no cap of its own; in practice it is bounded
  by the run's LLM-call and USD caps, which bound the agent turns and tool
  calls that produce most events.
- **Sources.** The pipeline emits stage, gap, warning and per-candidate
  `oracle_verdict` events; the agent engine emits `invoke_agent`, and an
  observe-only ADK plugin registered after the budget plugin emits
  `execute_tool`, `tool_returned` and `budget_tick` (a copy of the settled
  usage). Every event is built after the value it reports was decided, from
  a copy; the plugin's callbacks always return `(nil, nil)`.
- **The one-way rule.** No engine decision reads an event. The sink, the
  emitter and `events.jsonl` cannot change a verdict, a finding, the stop
  reason, usage or anything in `run.json`; a failure to write `events.jsonl`
  is logged and does not change the run's status. Engine packages (`core`,
  `pipeline`, `agent`, `sandbox`, `oracle`, `recon`, `report`) may not import
  `internal/ui` or a TUI library: a depguard rule in `.golangci.yml` and
  `internal/core/isolation_test.go` (which walks `go list -deps`) enforce it,
  and the integration-tagged `internal/e2e/events_test.go` checks that no
  sink, a recording sink, a panicking sink and a blocking sink all produce
  the same `run.json` and confirmed findings.
