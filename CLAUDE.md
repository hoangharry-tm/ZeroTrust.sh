# ZeroTrust.sh — v2

## Goal

A white-box agentic penetration tester for web applications. Point it at a web
app's source tree and compose file; it boots the app in an isolated sandbox, an
LLM agent team attacks it, and it reports only vulnerabilities whose exploit a
deterministic oracle confirmed — "no exploit, no report". The project is a
from-scratch rewrite on branch `v2`; the previous static-analysis scanner was
deleted and lives only in git history.

## Status

Wave 0 scaffold. The command surface, core domain types/interfaces, and CI are
in place; the pipeline stages are stubs. `zerotrust run` validates its flags and
exits non-zero with "not implemented". The four pipeline slices
(`internal/sandbox`, `internal/oracle`, `internal/recon`, `internal/agent`) will
be built against the interfaces in `internal/core`; only the `internal/agent`
provider factory exists so far.

## Architecture (as it exists today)

```text
cmd/zerotrust/     CLI (cobra): run | doctor
internal/core/     domain types + interfaces shared across the pipeline:
                   Target, Sandbox, Oracle, ContextPack/ContextMode, Finding,
                   PoC, SpecialistModule, ExperienceStore (+ no-op), RunManifest
internal/agent/    LLM provider factory over ADK Go v2 (gemini, anthropic,
                   openai, ollama-via-openai-chat-completions); planner and
                   exploit agents land in Wave 1
docs/design/       interfaces.md — package boundaries and Wave-1 ownership
```

Planned Wave-1 packages (not yet present): `internal/sandbox` (compose
load/rewrite, two internal networks + logging proxy, attacker container,
lifecycle/reset), `internal/oracle` (canaries, OOB listener, victim browser,
replay validator), `internal/recon` (OpenGrep/ast-grep/osv/gitleaks static
context pack), and the rest of `internal/agent`. `docs/design/interfaces.md` is
the contract between them.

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
