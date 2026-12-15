# Contributing to ZeroTrust.sh

Thanks for taking the time. This file covers how to build and test the
project, the rules a change has to follow, and how to get a change merged.
Everyone taking part is expected to follow the
[code of conduct](CODE_OF_CONDUCT.md). Security problems go through the
[security policy](SECURITY.md), not the issue tracker. If you use AI tools,
read [AI-assisted contributions](#ai-assisted-contributions) first. Please
also read the [authorised-use statement](README.md#authorised-use).

## What you need

- **Go 1.26.** `go.mod` names the exact toolchain; with the default
  `GOTOOLCHAIN=auto`, `go` downloads it on demand.
- **Docker Engine with the compose v2 plugin**, for the integration tests and
  for real runs. Development happens on Docker Desktop for macOS and CI runs
  native Docker on Ubuntu.
- **The pinned scanners** (opengrep, ast-grep, osv-scanner, gitleaks), for
  the recon and end-to-end integration tests. `make tools` downloads the
  versions in `tools/tools.lock` into `.tools/bin` and checks their sha256.
  It supports macOS on arm64 and Linux on amd64; elsewhere, install those
  versions yourself and point `ZT_OPENGREP`, `ZT_ASTGREP`, `ZT_OSV` and
  `ZT_GITLEAKS` at them.
- **Chrome or Chromium**, for the browser oracle's integration test.
- **golangci-lint v2**, for `make lint`. CI pins the version in
  `.github/workflows/ci.yml`.
- **Node.js 24**, only to build the documentation site in `site/`; the
  version is in `site/.nvmrc`. Run `npm ci` and then `npm run build` in
  `site/`; the build fails if a copied design file has drifted from
  `design/` or `docs/brand/`, or if an internal link is broken.

You do not need an LLM API key or a paid model to contribute. The unit tests
and the end-to-end tests drive the agents with scripted models and never call
a model provider. (The first integration run still needs network access to
build the harness images.)

## Building and testing

```sh
make build             # build/zerotrust
make test              # go test -race ./...
make vet               # go vet ./...
make lint              # golangci-lint run ./...
make fmt               # go fmt ./...
make tools             # pinned, checksum-verified scanners into .tools/bin
make test-integration  # the -tags integration suites
./build/zerotrust doctor
```

`make test` needs nothing beyond Go and should pass on any machine.

`make test-integration` builds with `-tags integration` and runs the tests
that drive real dependencies: Docker for the sandbox, pipeline and end-to-end
tests, the pinned scanners for recon, and Chrome for the browser oracle. It
puts `.tools/bin` first on `PATH`, so run `make tools` before it. A test whose
dependency is missing skips. Set `ZT_REQUIRE_INTEGRATION=1` and those skips
become failures instead (see `internal/itest`); CI sets it so that the
integration job cannot pass by skipping everything. Set it locally when you
want to be sure your change was actually exercised:

```sh
ZT_REQUIRE_INTEGRATION=1 make test-integration
```

The first integration run builds the harness images and takes noticeably
longer than later runs.

Before opening a pull request, run at least `make test`, `make vet` and
`make lint`. If your change touches `internal/sandbox`, `internal/oracle`,
`internal/recon`, `internal/pipeline` or `internal/e2e`, run
`make test-integration` too, and say in the pull request if you could not.

## Project rules

These apply to every change, including documentation.

- **No unbacked numbers.** No detection rate, false-positive rate, speed,
  cost or other performance or accuracy figure goes into code, comments,
  docs, commit messages or pull requests unless a committed, reproducible
  benchmark run produced it. "Faster" and "more accurate" count as claims
  too. If you have measured something, contribute the harness and raw data
  with the result.
- **Untrusted inputs are data.** Scanned source code, scanner output and the
  target's HTTP responses may have been written by an attacker. They reach
  the model only inside fenced data blocks, and nothing downstream treats a
  finding title, a response body or tool output as an instruction. An oracle
  decides from what it observed, never from fields the agent filled in.
- **Fail loudly.** A stage that cannot do its job records `partial` or
  `failed` and the run exits non-zero. A missing scanner becomes a recorded
  gap, a candidate that no applicable oracle could check is left
  `not_evaluated`, and a skipped step never looks like success.
- **Engine packages do not depend on presentation code.** The pipeline,
  sandbox, recon, agent, oracle, report and core packages must not import
  anything whose job is rendering output for people (`internal/ui` or a TUI
  library; depguard in `.golangci.yml` enforces this). Presentation depends
  on the engine, never the other way round.
- **Keys stay on the host.** No change may pass LLM credentials into a
  container, the agent's context or the run output.
- **Isolation is not optional.** Changes to the compose rewrite, the
  networks, the proxy or the egress self-test must not weaken them, and
  should come with a test that would fail if they did.

`docs/design/interfaces.md` is the contract between packages. If your change
alters a boundary described there, update the document in the same pull
request.

## Commits

- Imperative mood, scoped by package or area: `sandbox: refuse host network
  mode`, `oracle: reject canaries echoed from the request`,
  `docs: describe the victim recipe`.
- One logical change per commit. A refactor and a behaviour change are two
  commits.
- Keep the subject under about 72 characters; use the body to explain why,
  not to restate the diff.
- Run `make fmt` before committing. CI checks `go mod tidy`.

## AI-assisted contributions

This project is itself built with heavy AI assistance. Most commits carry a
`Co-Authored-By` trailer naming the model, and the maintainer reviews, tests
and answers for every merged change. Contributors are held to the same
standard.

- **Any tool is fine**, as long as you follow the rules below.
- **You are the author.** You must understand, have run and be able to
  explain every line you submit. Only a human adds `Signed-off-by`; an AI
  agent must never add it.
- **Disclose generated work.** When a meaningful part of a change, test, doc
  or issue text was generated, say so in the pull request description or with
  an `Assisted-by: <tool>` trailer. Spell-check and autocomplete do not
  count.
- **Write your own pull request and issue text**, and label any generated
  text you include. Autonomous agents and bots may not open or comment on
  issues or pull requests.
- **Security reports** go through private vulnerability reporting only (see
  [SECURITY.md](SECURITY.md)). A report found with an AI tool must say so,
  and must include a reproduction you ran yourself against a stated commit.
  "No exploit, no report" applies to reports about this project too.
  Unverified or fabricated reports are closed, and repeat offenders are
  blocked.
- **No unbacked numbers.** Do not paste model-generated performance or
  accuracy claims; the project rule above applies to them.
- **Know where code came from.** Do not submit generated code whose
  provenance or license you cannot vouch for.
- **Review cost counts.** Maintainers may close a contribution that costs
  more to review than it gives back.

## Sign your commits (DCO)

Every commit must carry a `Signed-off-by:` line. It certifies the
[Developer Certificate of Origin](https://developercertificate.org/): that you
wrote the change, or otherwise have the right to submit it under the
project's license. Add it with:

```sh
git commit -s
```

The trailer's email must match the commit's author email. CI checks every
commit in a pull request and lists the ones that fail. To fix a missing
sign-off:

```sh
git commit --amend -s              # the latest commit
git rebase --signoff <base>        # every commit since <base>, e.g. origin/main
git push --force-with-lease
```

Only a human can make this certification. An AI tool must never add
`Signed-off-by` for you, and you should not sign off a commit you have not
reviewed and taken responsibility for. See the
[AI-assisted contributions](#ai-assisted-contributions) section.

## Proposing larger changes

For anything beyond a bug fix or a small, self-contained improvement, such as
a new vulnerability class, a new oracle, a new provider, a change to the
sandbox topology or a new dependency, open an issue first and describe the
problem and the approach. A vulnerability class is supported only once it has
a deterministic oracle, so a proposal for a new class should say how its
findings would be confirmed.

## Pull requests

- Fill in the pull request template.
- Add or update tests for the behaviour you changed. Bug fixes should come
  with a test that fails without the fix.
- Keep pull requests focused; several small ones are easier to review than one large
  one.
- CI must pass. The maintainer may ask for changes or close a pull request
  that does not fit the project's direction; opening an issue first avoids
  that.

By contributing, you agree that your contribution is licensed under the
project's [Apache License 2.0](LICENSE).
