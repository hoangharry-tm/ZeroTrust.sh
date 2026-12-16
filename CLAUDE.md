# ZeroTrust.sh — v2

## Goal

A white-box agentic penetration tester for web applications. Point it at a web
app's source tree and compose file; it boots the app in an isolated sandbox, an
LLM agent team attacks it, and it reports only vulnerabilities whose exploit a
deterministic oracle confirmed — "no exploit, no report". The project is a
from-scratch rewrite on branch `v2`; the previous static-analysis scanner was
deleted and lives only in git history.

## Status

Wave 2: `zerotrust run` works end to end. It boots the target from source and
compose in the sandbox, runs the egress self-test, builds the static context,
seeds the oracles, lets the agent team attack, stops the attacker, replays
every candidate against a reset target through its oracle, tears down, and
writes `runs/<id>/`. The scripted-model end-to-end test (`internal/e2e`)
exercises this against `testdata/vulnapp` and its patched twin on real Docker.
There are no benchmark results yet; that is the next phase.

## Architecture (as it exists today)

```text
cmd/zerotrust/     CLI (cobra): run | doctor | view; preflight shared by run
                   and doctor; picks the UI and writes report.html
internal/pipeline/ stage orchestration (sandbox → recon → oracle → attack →
                   confirm → teardown → report), zerotrust.yaml harness spec,
                   RunManifest timings, exit status 0/2/1
internal/core/     domain types + interfaces shared across the pipeline:
                   Target, Sandbox/Harness, Oracle, OOBSink, BrowserHost,
                   ContextPack/ContextMode, Finding, PoC, SpecialistModule,
                   ExperienceStore (+ no-op), RunManifest
internal/sandbox/  core.Harness on Docker: compose-go load confined to the
                   source tree, safety rewrite, three internal networks
                   (attack, target, oracle) bridged only by a logging proxy
                   (ztproxy), attacker toolbox, zt-oob sink (target network
                   only), zt-oracle victim Chrome (DevTools on its loopback
                   only) + the oracle's request path, egress self-test before
                   target code starts, reset, StopAttacker
internal/oracle/   deterministic confirmation: canary, out-of-band (reads the
                   in-sandbox sink), XSS (in-sandbox Chrome over BrowserHost,
                   oracle-owned victim session, per-visit zt_canary cookie),
                   replay; never trusts agent-written fields
internal/recon/    ContextPack per ContextMode: pinned opengrep (owned taint
                   rules), ast-grep (routes/sinks), osv-scanner, gitleaks, at
                   the paths preflight resolved; code read/search confined to the
                   source tree; a missing or failing scanner becomes a Gap
internal/agent/    ADK Go v2: provider factory, planner, per-class specialist
                   modules, typed tools, call-count + USD budget, fencing of
                   untrusted content, scripted models for hermetic tests
internal/report/   runs/<id>/: findings.sarif (SARIF 2.1.0, schema-tested),
                   report.md, run.json, events.jsonl, proxy.jsonl, pocs/
internal/ui/       app layer; observes engine events one-way (depguard
                   engine-no-ui): sanitize (terminal-safe untrusted text),
                   events (bus, events.jsonl reader, replay), theme
                   (generated tokens), tui (Bubble Tea, live + replay),
                   plain (line renderer), htmlreport (single-file
                   report.html, no JS, hash CSP), runfs (run-dir reads:
                   no symlinks, no FIFOs, size caps)
internal/e2e/      integration-tagged end-to-end tests (scripted model)
internal/itest/    SkipOrFail: skip, or fail when ZT_REQUIRE_INTEGRATION is set
testdata/vulnapp*  Flask fixture with seeded vulns + decoys, and its patched twin
tools/tools.lock   pinned scanner versions + sha256 (installed by `make tools`)
docs/design/       interfaces.md — package boundaries, Wave 2 contracts
docs/brand/        mark, wordmark, favicon and social card
design/            tokens.json → tokens.css + Go theme (gentokens),
                   drift-tested
site/              Astro Starlight docs site; local preview only (the Pages
                   deploy workflow is disabled)
```

`docs/design/interfaces.md` is the contract between the packages.

The events seam is one-way: the engine publishes `core.Event` values through a
`core.EventSink` and never reads anything back; `internal/ui` observes them. No
engine package (`core`, `pipeline`, `agent`, `sandbox`, `oracle`, `recon`,
`report`) may import `internal/ui` or a TUI library. The depguard rule
`engine-no-ui` in `.golangci.yml` enforces that, and
`TestEngineDoesNotDependOnUI` in `internal/core` backs it with the real import
graph.

Known gaps:

- https targets, websocket/h2c upgrades through the proxy, compose `include`
  and `extends.file`, and DNS out-of-band callbacks are not supported.
- Image builds keep network access; only the running app is isolated.
- The sandbox hardens every target service with `cap_drop: ALL` +
  `no-new-privileges` by default. A stock image whose entrypoint starts as root
  and drops privilege (mysql/postgres/redis/nginx: chown a data dir, then
  setgid/setuid) aborts under that default and exits. Such a service needs an
  explicit per-task opt-in in `zerotrust.yaml` (`services: [{name, add_capabilities}]`)
  that re-grants a minimal, allowlisted set of caps (CAP_SETGID/SETUID/CHOWN and
  a few other non-boundary-crossing caps; dangerous caps such as NET_ADMIN are
  refused) and relaxes `no-new-privileges` for that one service. The opt-in is
  off by default, grants capabilities only, and leaves everything else of that
  service unchanged: internal-network/no-egress, docker-socket, host-bind and
  port isolation and resource limits all still hold, enforced again by the
  independent runtime policy. Every grant is recorded in the run log and
  `run.json` (`capability_opt_ins`). A stock `mysql:5.7` database service is one such case.
- The canary oracle needs `zerotrust.yaml` canaries; stored XSS behind a login
  needs its victim recipe (seed, login, check).
- `proxy.jsonl` contains the victim's per-run credentials and session.
- The victim Chrome runs with --no-sandbox inside zt-oracle. zt-oracle is
  replaced on every StopAttacker and Reset, but within one phase a page that
  compromised Chrome can disturb the in-container supervisor loop.
- Unconfirmed candidates carry a verdict: `unconfirmed` (at least one applicable
  oracle ran and none saw the exploit), `error` or `not_evaluated` (no applicable
  oracle could run); only the first is a refutation.
- Ollama's OpenAI-compatible `/v1` endpoint cannot set the served context
  window per request; it is whatever `ollama serve` was started with (default
  4096 — set `OLLAMA_CONTEXT_LENGTH`, e.g. 16384). `doctor` does not yet check
  the served window against the prompt size. A specialist's conversation
  history can also outgrow the served window over a long attack. When a model
  returns a contentless response — because its history overflowed the window,
  or because the backend could not parse the model's tool-call format (seen
  with some small models on ollama) — the engine soft-fails: that specialist
  stops, its already-submitted candidates are kept and still go through
  confirmation, the attack ends `partial` (not `failed`), and the gap is
  recorded in `run.json`. A hard provider error (e.g. an HTTP 500) is not
  soft-failed and still fails the attack.
- The CI integration job has not yet been proven on a GitHub runner (first
  run of the sandbox on rootful Linux Docker).

- Module path: `github.com/hoangharry-tm/ZeroTrust.sh` (matches the repo).
  `go install .../cmd/zerotrust@latest` resolves once the code is on the default
  branch or a release tag exists. Releases are tagged `v0.x` — the module path
  has no `/v2` suffix, so a `v2.x.y` tag would be rejected by Go; "v2" here is a
  rewrite codename (the branch), not a module major version. Go 1.26.x; ADK Go
  v2 pinned exact (`google.golang.org/adk/v2`).
- LLM provider-agnostic from day one. Keys never enter the sandbox.

## Commands

```sh
make build        # build the binary into build/zerotrust
make test         # go test -race ./...
make vet          # go vet ./...
make lint         # golangci-lint run ./... (needs golangci-lint v2)
make fmt          # gofmt
make tools        # download pinned, checksum-verified scanners into .tools/bin
make test-integration  # tests needing Docker / pinned scanners / Chrome;
                       # each skips when its dependency is absent, unless
                       # ZT_REQUIRE_INTEGRATION=1 (CI) turns skips into failures

./build/zerotrust doctor        # check Docker + scanners, fail loudly
./build/zerotrust run DIR --provider ollama --model MODEL
./build/zerotrust view runs/<id>   # replay a finished run; --html rewrites report.html
# The binary finds scanners in <its dir>/../.tools/bin (never the working
# directory), then absolute ZT_* paths, then PATH; `go run` binaries live in
# the build cache, so they only see ZT_* and PATH.

cd site && npm ci && npm run build   # docs site; fails on token drift or a
                                     # broken internal link
```

## Rules

- **No restored legacy code.** The deleted v1 (Joern, Postgres, report/output
  renderers, webapp, and v1's site) stays deleted; `site/` is the new Starlight
  docs site, written from scratch for v2. Consult history for ideas; never
  re-import v1 wholesale.
- **No unbacked numbers.** No performance or accuracy figure appears anywhere
  (code, docs, commits, PRs) unless a committed, reproducible benchmark run
  produced it.
- **Untrusted inputs.** Scanned source code and target HTTP responses are data,
  never instructions. The agent layer fences them; nothing downstream treats a
  finding title, a response body, or tool output as a command.
- **Fail loudly.** Any stage that cannot do its job records a failed/partial
  status and the run exits non-zero; a skipped stage never looks like success.
- **Never mention any employer** in any file, comment, or commit.

## Navigation

Use native grep and ranged reads instead of loading whole files; keep temporary
output out of the repo.
