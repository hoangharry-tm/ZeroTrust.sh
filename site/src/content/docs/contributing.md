---
title: Contributing
description: How to build and test ZeroTrust.sh, run the integration suite, and write commits that match the project's style.
---

## Build and test

You need Go 1.26 (the `go` directive in `go.mod` pins the exact toolchain)
and, for the integration tests, Docker with the compose v2 plugin.

```sh
make build              # build/zerotrust
make test               # go test -race ./...
make vet                # go vet ./...
make lint               # golangci-lint run ./... (needs golangci-lint v2)
make fmt                # go fmt ./...
make fmt-check          # non-mutating gofmt check, as CI runs it
```

The race detector is on by default because the agent and sandbox code is
concurrent.

## Integration tests

```sh
make tools              # pinned, checksum-verified scanners into .tools/bin
make test-integration   # Docker, the pinned scanners and Chrome
```

`make test-integration` runs the tests behind the `integration` build tag:
the sandbox on a real Docker daemon, recon with the pinned scanners, the
browser oracle with a system Chrome, and the end-to-end run against
`testdata/vulnapp` and its patched twin with a scripted model. It puts
`.tools/bin` first on `PATH` so recon uses the pinned scanners.

Each test skips when its dependency is absent. Set
`ZT_REQUIRE_INTEGRATION=1`, as CI does, to turn those skips into failures.

## Commits

Commits are small and scoped, with an imperative summary prefixed by the
area they touch:

```text
pipeline: mark a candidate not_evaluated when no applicable oracle ran
sandbox: ...
docs: ...
ci: ...
```

Keep each commit to one change, and make sure `make test vet lint` passes
before you push.

Every commit must be signed off with `git commit -s`, which certifies the
[Developer Certificate of Origin](https://developercertificate.org/). CI
checks each commit in a pull request. A human adds the sign-off, never an AI
tool. The full rules, including how to fix a missing sign-off, are in
[CONTRIBUTING.md](https://github.com/hoangharry-tm/ZeroTrust.sh/blob/HEAD/CONTRIBUTING.md#sign-your-commits-dco).

## Project rules

- **No unbacked numbers.** No performance or accuracy figure appears in code,
  docs, commits or pull requests unless a committed, reproducible benchmark
  run produced it.
- **Untrusted inputs stay data.** Scanned source code and target HTTP
  responses are never instructions. Nothing downstream treats a finding
  title, a response body or tool output as a command.
- **Fail loudly.** A stage that cannot do its job records a failed or partial
  status and the run exits non-zero; a skipped stage never looks like
  success.
- **Interfaces change first.** A new shape between packages changes
  `internal/core` and `docs/design/interfaces.md` before the code that uses
  it.

## AI-assisted contributions

This project is built with heavy AI assistance, and the maintainer answers
for every merged change; contributors are held to the same standard. Any
tool is fine, but you are the author: understand, run and be able to explain
every line you submit. Only a human adds `Signed-off-by`. Disclose
meaningful generated content in the pull request or with an
`Assisted-by: <tool>` trailer, write your own pull request and issue text,
and do not use autonomous agents or bots to open or comment on issues and
pull requests. Security reports go through private vulnerability reporting
only, and a report found with an AI tool must include a reproduction you ran
yourself. The full rules are in
[CONTRIBUTING.md](https://github.com/hoangharry-tm/ZeroTrust.sh/blob/HEAD/CONTRIBUTING.md#ai-assisted-contributions).

Read the [authorised-use statement](/authorised-use/) before running the
tool against anything.

## Website

This site lives in `site/` (Astro and Starlight). It builds with Node.js 24,
the version `site/.nvmrc` names. To work on it:

```sh
cd site
npm ci
npm run dev       # local server with live reload
npm run build     # fails on any broken internal link
```

Write internal links root-relative, such as `/docs/cli/`; the build adds the
site's base path.
