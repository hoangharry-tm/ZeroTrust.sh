---
title: Getting started
description: Build zerotrust, install the pinned scanners, check the environment, and run it against the bundled test app with a local model.
---

This page takes you from a clone to a first run against the bundled
vulnerable app, `testdata/vulnapp`, using a local model through Ollama. No API
key or paid account is needed.

## Requirements

- **Docker Engine with the compose v2 plugin.** Development and testing have
  been on Docker Desktop for macOS on Apple silicon; the CI workflow targets
  native Docker on Ubuntu. Other engines may work but are untested.
- **Go 1.26** to build the binary. The `go` directive in `go.mod` selects the
  exact toolchain; with the default `GOTOOLCHAIN=auto`, `go` fetches it on
  demand.
- **The pinned scanners**: opengrep, ast-grep, osv-scanner and gitleaks.
  `make tools` installs them (below). They are needed only in the static
  context modes, which include the default.
- **An LLM.** Local [Ollama](https://ollama.com) with a model that supports
  tool calling needs no key and costs nothing. On a smaller machine it needs
  a larger context window ([below](#run-it-with-a-local-model)). Hosted
  providers are covered in the [CLI reference](/docs/cli/#providers-and-cost-cap).

`make tools` uses `bash`, `curl`, `unzip`, `tar` and `sha256sum` or `shasum`.

## Build

From a clone of the repository, on the `v2` branch:

```sh
git clone https://github.com/hoangharry-tm/ZeroTrust.sh
cd ZeroTrust.sh
git switch v2

make tools                   # pinned scanners into .tools/bin
make build                   # build/zerotrust
./build/zerotrust doctor     # every line must say "ok"
```

`make tools` downloads the scanner versions listed in `tools/tools.lock` into
`.tools/bin` and verifies each against its pinned SHA-256. It knows macOS on
arm64 and Linux on amd64. On another platform, install the versions listed in
`tools/tools.lock` yourself and set `ZT_OPENGREP`, `ZT_ASTGREP`, `ZT_OSV` and
`ZT_GITLEAKS` to their absolute paths.

The binary looks for the scanners in the `.tools/bin` beside its own `build/`
directory (`<binary dir>/../.tools/bin`), never in the working directory, so
it can be run from anywhere. After that it tries the `ZT_*` variables, then
`PATH`. A binary started with `go run` lives in the build cache, so it sees
only the `ZT_*` variables and `PATH`.

`zerotrust doctor` checks the Docker daemon, the compose plugin and each
scanner, prints what it found, and exits non-zero if anything required is
missing, unusable or older than the pinned minimum.

## Releases

Tagged releases (`v0.x`) are published on the
[GitHub releases page](https://github.com/hoangharry-tm/ZeroTrust.sh/releases)
as a `tar.gz` archive for each of two platforms, Linux on amd64 and macOS on
arm64 (the platforms `tools/tools.lock` pins scanners for). Each archive holds
the `zerotrust` binary, `LICENSE` and `README.md`. Each release also carries
`checksums.txt` and an SBOM per archive. The binary is built with cgo disabled,
but it still needs Docker and the pinned scanners at run time, so
[build from a clone](#build) for `make tools`, or install the scanners
yourself.

A tag such as `v0.1.0` is published as a normal release; only a tag with a
suffix, such as `v0.1.0-rc.1`, is marked a pre-release.

`zerotrust --version` prints the version, commit and build date.

To verify a download, check its SHA-256 against `checksums.txt`, then check its
build provenance with the GitHub CLI:

```sh
sha256sum --check --ignore-missing checksums.txt   # shasum -a 256 -c on macOS
gh attestation verify zerotrust_<version>_<os>_<arch>.tar.gz \
  --repo hoangharry-tm/ZeroTrust.sh
```

The attestation is SLSA Build Level 2 provenance produced by GitHub artifact
attestations: it ties the archive to the workflow run and commit that built
it. It is not a signature by a person, and nothing else about the release is
signed. A release is only published from a commit on the default branch whose
CI run, including the Docker integration tests, succeeded.

Two caveats. The release is published before it is attested, so if the
attestation step fails the release exists without one until the job is re-run;
if `gh attestation verify` finds nothing for an archive, treat that archive as
unattested. And GitHub artifact attestations need the repository to be public,
or a GitHub plan that supports them on private repositories; until then a
release carries no attestation and the verify command will not work.

## Check the pipeline without a model

The end-to-end test drives a full run against the bundled vulnerable app with
a scripted stand-in for the model, so the result is deterministic. It expects
the seeded vulnerabilities to be confirmed, and every decoy endpoint and the
patched twin (`testdata/vulnapp-patched`) to produce nothing.
`ZT_REQUIRE_INTEGRATION=1` turns a missing dependency into a failure instead
of a skip:

```sh
ZT_REQUIRE_INTEGRATION=1 go test -tags integration -timeout 45m -run TestE2E -v ./internal/e2e/
```

## Run it with a local model

In a second terminal, start Ollama with a 16384-token context window (a
machine whose default window is already larger, see below, can run plain
`ollama serve`):

```sh
OLLAMA_CONTEXT_LENGTH=16384 ollama serve
```

If another Ollama server is already on port 11434, `ollama serve` fails with
"address already in use" and that server keeps its default window. On macOS
that is usually the Ollama app: quit it first, or set the context length in
the app's settings and keep the app running instead of `ollama serve`; a
server started by Homebrew stops with `brew services stop ollama`. On Linux
the install script usually starts a systemd service: stop it with
`sudo systemctl stop ollama`, or run `sudo systemctl edit ollama` and add
these lines between the comment markers it shows (text below them is
discarded):

```ini
[Service]
Environment="OLLAMA_CONTEXT_LENGTH=16384"
```

Then run `sudo systemctl restart ollama` instead of `ollama serve`.

Ollama's default context window depends on the machine's VRAM: Ollama's
[context length docs](https://docs.ollama.com/context-length) give 4k
tokens below 24 GiB, 32k at 24-48 GiB and 256k at 48 GiB or more. On a
smaller machine, such as the Ollama 0.30.10 install this was checked on
(4096 tokens), the agents' prompts (system prompt, tool definitions and
history) can grow larger than the default. Ollama drops the part of a prompt
that does not fit, without an error, and the agents can lose their
instructions and tool definitions. Once a model is loaded, the CONTEXT
column of `ollama ps` shows the window it is using: set 16384 if it shows
less; a machine whose default is already larger does not need it. zerotrust
talks to Ollama's OpenAI-compatible endpoint, which cannot set the window
per request, so it has to be set on the server. A custom model whose
Modelfile sets `PARAMETER num_ctx` is the alternative: it carries its own
window. A larger window uses more memory.

Then:

```sh
ollama pull qwen3:8b
./build/zerotrust run testdata/vulnapp --provider ollama --model qwen3:8b
```

`--provider` defaults to `ollama`, and `--model` is always required. Ollama is
reached at `http://localhost:11434/v1` unless `ZT_LLM_BASE_URL` says
otherwise.

The first run builds the harness images (ffuf and nuclei compiled from source,
plus sqlmap and Chromium from Debian), so it is slower than later runs, which
reuse the cached images.

The run prints each stage's status and the path of its output directory,
`runs/<id>/`. Expect a small local model to confirm few findings or none: the
end-to-end test above is what checks the pipeline; this step shows what one
model does with it. `report.html`, `report.md` and `run.json` show what the
model tried and why each candidate was or was not confirmed. See
[Run output](/docs/reports/).

`testdata/vulnapp/zerotrust.yaml` is a complete example of the harness spec
that tells the oracles where the app keeps its secrets and how its users log
in. To point zerotrust at your own app, read
[zerotrust.yaml](/docs/configuration/) next.

:::caution
`runs/<id>/proxy.jsonl` contains the victim account's per-run password and
session cookie, the canary values, and whatever data the target returned.
Treat `runs/` as sensitive and do not publish it unredacted.
:::
