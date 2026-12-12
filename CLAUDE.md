# ZeroTrust.sh — v2

## Goal

A white-box agentic penetration tester for web applications. Point it at a web
app's source tree and compose file; it boots the app in an isolated sandbox, an
LLM agent team attacks it, and it reports only vulnerabilities whose exploit a
deterministic oracle confirmed — "no exploit, no report". The project is a
from-scratch rewrite on branch `v2`; the previous static-analysis scanner was
deleted and lives only in git history.

## Status

Wave 1: the four pipeline slices exist, each built and tested in isolation
against the interfaces in `internal/core` and fakes. They are not wired
together yet, so `zerotrust run` still validates its flags and exits non-zero
with "not implemented". Wiring them into a run (Wave 2) is the next step.

## Architecture (as it exists today)

```text
cmd/zerotrust/     CLI (cobra): run (stub) | doctor
internal/core/     domain types + interfaces shared across the pipeline:
                   Target, Sandbox, Oracle, ContextPack/ContextMode, Finding,
                   PoC, SpecialistModule, ExperienceStore (+ no-op), RunManifest
internal/sandbox/  core.Sandbox/Harness on Docker: compose-go load confined to
                   the source tree, safety rewrite, two internal networks
                   bridged by a logging proxy (ztproxy), attacker toolbox
                   container, egress self-test before target code starts, reset
internal/oracle/   deterministic confirmation: canary, out-of-band (HTTP/DNS
                   listener), XSS (headless Chrome via chromedp, egress-confined),
                   replay; never trusts agent-written fields
internal/recon/    ContextPack per ContextMode: pinned opengrep (owned taint
                   rules), ast-grep (routes/sinks), osv-scanner, gitleaks;
                   code read/search confined to the source tree; a missing or
                   failing scanner becomes a Gap
internal/agent/    ADK Go v2: provider factory, planner, per-class specialist
                   modules, typed tools, call-count + USD budget, fencing of
                   untrusted content, scripted fake model for hermetic tests
tools/tools.lock   pinned scanner versions + sha256 (installed by `make tools`)
docs/design/       interfaces.md — package boundaries and ownership
```

`docs/design/interfaces.md` is the contract between the slices.

Known gaps carried into Wave 2:

- The OOB listener and the victim browser run on the host, but on Docker
  Desktop the host cannot route into the sandbox's internal networks (Send
  goes through `docker exec` in the attacker container). Both have to move
  inside the sandbox before those oracles work against a real target.
- The victim browser refuses https targets (its egress proxy does not tunnel
  CONNECT) and its session comes from an agent-supplied Cookie; the oracle
  should own the victim session.
- The sandbox refuses compose `include` and `extends.file`, and its proxy does
  not pass websocket/h2c upgrades.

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
                       # each skips when its dependency is absent

go run ./cmd/zerotrust doctor   # check Docker + external tools, fail loudly
go run ./cmd/zerotrust run DIR --provider ollama --model MODEL  # (stub)
```

## Rules

- **No restored legacy code.** The deleted v1 (Joern, Postgres, report/output
  renderers, webapp, site) stays deleted. Consult history for ideas; never
  re-import it wholesale.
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
