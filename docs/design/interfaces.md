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
- **Scanner paths.** `doctor` resolves scanners from `.tools/bin`, then `ZT_*`
  env vars, then `PATH`; recon resolves from `ZT_*` then `PATH`. The pipeline
  must hand recon the paths `doctor` resolved, so a run cannot silently use an
  older system install.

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

1. preflight (before any stage): doctor-resolved tool paths; Docker required;
   scanners required in the static modes.
2. `sandbox`: boot (includes the egress self-test).
3. `recon`: `ContextPack` for the chosen mode, from the doctor-resolved
   scanner paths; any gap makes it partial.
4. `oracle`: build the canary / OOB / browser oracles from the harness spec,
   each wrapped in `NewReplayOracle` with a reseed hook that re-seeds all of
   them; seed.
5. `attack`: the agent engine with the plain `Sandbox`, the sink-backed
   listener, the in-sandbox browser, the seed canaries and `oracle.ProbeJS()`.
   A budget or call-cap stop makes it partial.
6. `confirm`: stop the attacker, then for every candidate finding try the
   replay-wrapped oracles of its class's module in order until one confirms.
7. `report`: write `runs/<id>/`.

Exit status: 0 when every stage is complete, 2 when the worst stage is
partial, 1 when any stage failed (or the run could not start).

### Run output (`internal/report`)

`runs/<id>/` (the output root may not be inside the target source tree):

- `run.json` — manifest (stage statuses and timings), zerotrust/tool/docker
  versions, provider and model, context mode, token usage and USD, stop
  reason, recon gaps, safety-rewrite changes, candidate and confirmed counts,
  and each unconfirmed candidate with the oracle's note.
- `findings.sarif` — SARIF 2.1.0, confirmed findings only.
- `report.md` — human-readable summary.
- `proxy.jsonl` — the sandbox proxy log.
- `pocs/<finding-id>.json` — each confirmed finding's PoC and evidence.
