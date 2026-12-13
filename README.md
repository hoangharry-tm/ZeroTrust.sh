# ZeroTrust.sh

ZeroTrust.sh is a white-box penetration tester for web applications. You point
it at an application's source tree and compose file. It boots the application
inside an isolated Docker sandbox, a team of LLM agents attacks the running
app, and it reports only the vulnerabilities whose exploit a deterministic
check reproduced against a freshly reset copy of the app. A claim the agent
cannot back with a working, replayable proof of concept is dropped, not
downgraded.

This branch (`v2`) is a from-scratch rewrite. It runs end to end, but it is
early: there are no benchmark results yet, so this README makes no claims
about how many vulnerabilities it finds or how often it is wrong. The previous
implementation, a static-analysis scanner, remains in git history.

## How a run works

```text
zerotrust run DIR
  preflight   resolve Docker, docker compose and the pinned scanners; refuse to start if one is missing
  sandbox     load + safety-rewrite the compose file, build, egress self-test, start the target
  recon       static context for the chosen mode: routes, sinks, scanner leads (opengrep, ast-grep,
              osv-scanner, gitleaks)
  oracle      plant per-run canaries, create the victim account, start the out-of-band sink
  attack      planner + one specialist agent per class (injection, XSS, SSRF, authz/IDOR, SSTI);
              each finding is a submit_finding call carrying a replayable PoC
  confirm     stop the attacker container, then for every candidate: reset the target, re-seed,
              replay the PoC, and let the class's oracle decide
  teardown    remove every container, network and volume the run created
  report      runs/<id>/: findings.sarif, report.md, run.json, proxy.jsonl, events.jsonl, pocs/
```

Every stage records `complete`, `partial` or `failed` in `run.json`. The exit
status is 0 only when every stage completed, 2 when the worst stage was
partial (for example a scanner reported a gap, or the agent hit its budget),
and 1 when any stage failed or the run could not start.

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

## Safety model

ZeroTrust.sh runs code you did not write, and the agent driving it may be
steered by text in that code or in the app's responses. The design assumes
both are hostile.

- **Only apps it booted.** There is no option to attack a URL. A run attacks
  the containers it built from the source tree you gave it.
- **No network path out.** The target, the attacker toolbox and the harness
  containers sit on three `internal: true` Docker networks with no host
  address and no IPv6. A logging proxy is the only container on more than one
  network, and it forwards only to the target's entrypoint, whatever URL or
  Host header it is sent. Before any target code starts, an egress self-test
  from every harness container must fail to reach the internet (IPv4 and
  IPv6), public DNS, cloud metadata addresses and the host; otherwise the run
  is torn down.
- **Compose is rewritten, not trusted.** Published ports, privileged mode,
  added capabilities, host namespaces, host and device mounts, and paths
  outside the source tree are stripped or refused; every container gets
  `cap_drop: ALL`, `no-new-privileges` and memory and process limits. The
  created containers are checked against an independent runtime policy
  before they start.
- **Nothing gets the Docker socket.** Lifecycle runs through the docker CLI
  and exec/inspection through the Docker API, both from the host.
- **Keys stay on the host.** LLM credentials never enter the sandbox; the
  agent acts through typed tools (HTTP request, an allow-listed toolbox
  command, source read/search, out-of-band token, XSS check,
  `submit_finding`).
- **Untrusted text is fenced.** Source code, scanner output and target
  responses reach the model inside delimited data blocks with an instruction
  not to follow anything inside them. This reduces prompt injection; it does
  not eliminate it, which is why the oracle, not the model, decides.
- **Confirmation is isolated from the agent.** The attacker container is
  stopped before confirmation. The container holding the victim browser is
  destroyed and recreated, and passes its egress checks again, before
  confirmation and before every candidate. Until that succeeds the oracle
  path refuses to run. Oracle traffic originates from that container, which
  the agent never controls.

Two things this does not cover: image **builds** run with network access
(the target's Dockerfile `RUN` steps can reach the internet while the image is
built; only the running app is isolated), and the isolation is Docker's, not
a VM's: a container escape in the kernel or the runtime is out of scope.

## Requirements

- Docker Engine with the compose v2 plugin. It has been developed and tested
  on Docker Desktop for macOS on Apple silicon; the CI workflow targets
  native Docker on Ubuntu. Other engines may work but are untested. The first
  run builds the harness images (ffuf and nuclei compiled from source, plus
  sqlmap and Chromium from Debian), so it is noticeably slower than later
  runs, which reuse the cached images.
- Go 1.26 to build the binary.
- The pinned scanners opengrep, ast-grep, osv-scanner and gitleaks.
  `make tools` downloads them into `.tools/bin` and verifies their checksums.
  It knows macOS on arm64 and Linux on amd64. The binary looks for them in
  the `.tools/bin` beside its own `build/` directory, never in the working
  directory, so it can be run from anywhere. On another platform, install the
  versions listed in `tools/tools.lock` yourself and set `ZT_OPENGREP`,
  `ZT_ASTGREP`, `ZT_OSV` and `ZT_GITLEAKS` to their absolute paths. A scanner
  inside the target's source tree is refused, wherever it was found. The
  scanners are needed only in the static context modes (the default).
- An LLM. Local [Ollama](https://ollama.com) with a model that supports tool
  calling needs no key and costs nothing. Hosted providers (`gemini`,
  `anthropic`, `openai` or any OpenAI-compatible endpoint) need an API key in
  `ZT_LLM_API_KEY` and an explicit spend cap: `--budget-usd` together with
  `--price-input-per-mtok` and `--price-output-per-mtok` (USD per million
  tokens), which the budget is computed from. There is no built-in price
  table.

`zerotrust doctor` checks the Docker daemon, the compose plugin and the
scanners, and names whatever is missing or too old.

## Quickstart

From a clone of this repository, on the `v2` branch:

```sh
make tools                   # pinned scanners into .tools/bin
make build                   # build/zerotrust
./build/zerotrust doctor     # every line must say "ok"
```

**1. Check the pipeline without a model.** The end-to-end test drives a full
run against the bundled vulnerable app with a scripted stand-in for the
model, so it is deterministic. It expects the six seeded vulnerabilities to be
confirmed and every decoy endpoint and the patched twin to produce nothing.
`ZT_REQUIRE_INTEGRATION=1` turns a missing dependency into a failure instead
of a skip:

```sh
ZT_REQUIRE_INTEGRATION=1 go test -tags integration -timeout 45m -run TestE2E -v ./internal/e2e/
```

**2. Run it with a local model.** In a second terminal, `ollama serve`; then:

```sh
ollama pull qwen3:8b
./build/zerotrust run testdata/vulnapp --provider ollama --model qwen3:8b
```

The run prints its stage statuses and the path of `runs/<id>/`. Expect a
small local model to confirm few findings or none. Step 1 is what checks the
pipeline; this step shows what one model does with it. `report.md` and
`run.json` show what the model tried and why each candidate was or was not
confirmed.

## CLI

```sh
zerotrust doctor                      # check Docker, compose and the scanners
zerotrust run DIR --model MODEL [--provider P] [--ui auto|tui|plain|none] ...
zerotrust view runs/<id> [--ui auto|tui|plain] [--speed N] [--html]
```

`run --ui` picks how a run is shown. `auto` (the default) uses the
full-screen `tui` when stdin and stdout are both terminals and `TERM` is not
`dumb`, and `plain` otherwise. `plain` prints one line per stage start and end,
submitted candidate, oracle verdict, gap and warning, with the verdict as a
word in a fixed column, at most one budget line per stage, and a final budget
line when the run ends. It colours only on a terminal, never when `NO_COLOR`
is set or `TERM` is `dumb`. `none` prints only the final summary. Whatever the mode,
the run writes the same `runs/<id>/` files. `--verbose` sends the pipeline's
log to stderr in `plain` and `none`; the `tui` discards it, since stderr
output would break the full-screen display, and the stage events are in
`events.jsonl` anyway.

In the `tui`, `q` or ctrl+c cancels the run and the display stays up until
teardown finishes. Pressing it again leaves at once; the command then says on
stderr that it is still tearing down the sandbox, and one more ctrl+c kills
it, which can leave the sandbox's containers behind.

`view` replays a finished run from its `events.jsonl`, in the `tui` or as
`plain` lines, at the run's own pace divided by `--speed` (`--speed inf`
prints it all at once). A `plain` replay also shortens any single wait to at
most 5 seconds, so a long model call does not stall it. A truncated last line, left by an interrupted run,
gets a warning and the events before it are still shown. `view --html`
regenerates `report.html` and prints its path.

Exit status: 0 when every stage completed, 2 when the worst stage was
partial, 1 when a stage failed, the run could not start, `report.html` could
not be written, or the `tui` failed. `view` exits 0 or 1.

## Output

`runs/<id>/` (the output root may not be inside the target's source tree):

| file             | contents                                                                                                                                                                                                    |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `findings.sarif` | SARIF 2.1.0, confirmed findings only                                                                                                                                                                        |
| `report.md`      | summary, each confirmed finding with its oracle evidence and PoC, stage statuses, gaps                                                                                                                      |
| `run.json`       | stage statuses and timings, run settings, Docker and scanner versions, context mode, token usage and cost, the safety-rewrite changes, and every unconfirmed candidate with a verdict and the oracle's note |
| `proxy.jsonl`    | every request that crossed the logging proxy. It includes the victim's per-run password and session, which are useless once the run is torn down                                                            |
| `events.jsonl`   | the run's event stream, one JSON event per line in order: stage starts and ends, agent and tool calls, budget ticks, candidates, oracle verdicts, gaps and warnings. Its free text is untrusted             |
| `pocs/<id>.json` | each confirmed finding's PoC and evidence                                                                                                                                                                   |
| `report.html`    | a single self-contained HTML page built from the files above once the run ends; `zerotrust view runs/<id> --html` rebuilds it                                                                               |

An unconfirmed candidate's verdict is `unconfirmed` when at least one oracle
that applies to its class ran and none confirmed it (any applicable oracle
that did not run is named in the notes), `error` when an oracle or the
sandbox failed while checking it, and `not_evaluated` when no applicable
oracle could run (for example a canary-only class with no canaries declared).
Only `unconfirmed` means a check was actually done; the other two say the
candidate was neither confirmed nor refuted.

## Telling it about your app

Compose describes how to boot an app, not where its secrets are or how a user
logs in. An optional `zerotrust.yaml` at the source root (or `--harness PATH`)
fills that in:

```yaml
entry: {service: web, port: 5000}          # the HTTP entrypoint
canaries:                                   # per-run secrets for the canary oracle
  - {service: web, file: /srv/flag.txt}
  - {service: web, command: [python, /app/zt_seed.py, secret], where: "row in table secrets"}
victim:                                     # the browser oracle's victim account
  username: victim
  seed: {service: web, command: [python, /app/zt_seed.py, victim]}   # password on stdin
  login: {method: POST, path: /login,
          headers: {Content-Type: application/x-www-form-urlencoded},
          body: "username={{username}}&password={{password}}"}
  check: {method: GET, path: /inbox}        # must answer 2xx when logged in
```

Tokens and the victim password are minted per run; nothing secret lives in
the file. Without canaries the canary oracle is disabled and the run is
partial; without a victim the victim browses anonymously.
`testdata/vulnapp/zerotrust.yaml` is a complete example, and
[`docs/design/interfaces.md`](docs/design/interfaces.md) is the full contract.

## Context modes

`--context-mode` sets how much the agents know before they start. It is the
variable of the experiment this project is built to run: does static analysis
help an attacking agent, or does reading the source suffice?

| mode                      | the agents get                                       |
| ------------------------- | ---------------------------------------------------- |
| `blackbox`                | only the running app                                 |
| `source`                  | plus read/search access to the source tree           |
| `source+static` (default) | plus routes, dangerous sinks and scanner leads       |
| `source+static+plan`      | plus an attack queue derived from that static signal |

## Architecture

```text
cmd/zerotrust/     CLI: run | doctor
internal/pipeline/ stage orchestration, harness spec, the run manifest
internal/sandbox/  compose rewrite, three internal networks, logging proxy, attacker toolbox,
                   out-of-band sink, victim Chrome, egress self-test, reset
internal/recon/    context pack per mode from the pinned scanners; confined code read/search
internal/agent/    provider factory (ADK Go), planner and specialist agents, typed tools,
                   call and USD budgets, fencing, scripted models for tests
internal/oracle/   canary, out-of-band, browser and replay oracles; the victim session
internal/report/   SARIF, Markdown, run.json
internal/core/     the types and interfaces the packages share
internal/e2e/      integration-tagged end-to-end tests with a scripted model
internal/itest/    shared skip-or-fail helper for the integration suites
testdata/vulnapp/  a small vulnerable Flask app with decoys, and its patched twin
```

## Limitations

- **Web applications only**, and only ones that boot from a compose file with
  a single HTTP entrypoint. Reverse engineering, binaries, mobile apps and
  network services are not covered.
- **Not supported yet:** https targets, WebSocket and h2c upgrades through
  the proxy, compose `include` and `extends.file`, and DNS out-of-band
  callbacks (HTTP callbacks only).
- **Five classes:** injection, XSS, SSRF, broken access control/IDOR and
  SSTI. A class counts as supported only once it has a deterministic oracle.
- **Oracles need to be told where the secrets are.** Data-exfiltration and
  IDOR findings are confirmable only through canaries the harness spec
  declares; stored XSS behind a login needs the victim login recipe.
- **Local-model quality.** A local model that fits on a laptop may miss
  vulnerabilities a hosted frontier model would find, or fail to produce a
  PoC the oracle accepts. Missed bugs are the expected failure mode;
  reporting unconfirmed ones is not.
- **No benchmark numbers yet.** Detection rate, false-report rate, cost and
  run time have not been measured on a public benchmark. Any number added
  here will come with the committed harness, raw data and environment that
  produced it.
- **Run output contains that run's secrets.** `proxy.jsonl` records each
  request and response that crossed the proxy, headers and bodies included
  (the logged copy of each body is cut at 4 MiB). That includes the victim's
  per-run password and session cookie, the canary values, and whatever data
  the target returned. The credentials are useless once the run is torn down. Even so,
  treat `runs/` as sensitive and do not publish it unredacted.
- **The victim Chrome runs without its own sandbox.** Its container already
  drops all capabilities, so Chrome cannot build one. Replacing the container
  at each phase and candidate bounds what a page that compromised Chrome
  could do, but within one phase such a page shares that container with the
  pages that follow. [`internal/sandbox/doc.go`](internal/sandbox/doc.go)
  describes this gap.
- Image builds have network access, and the isolation is container-level (see
  the safety model).

## Development

```sh
make build              # build/zerotrust
make test               # go test -race ./...
make test-integration   # Docker, scanners and Chrome; set ZT_REQUIRE_INTEGRATION=1 to fail instead of skip
make vet lint fmt-check
```

## License

See [LICENSE](LICENSE).
