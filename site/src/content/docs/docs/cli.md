---
title: CLI reference
description: Every zerotrust command, flag and default, the environment variables it reads, and its exit status.
---

```text
zerotrust run [target-dir] [flags]
zerotrust doctor
```

## `zerotrust run`

Boots the web application in `target-dir` from its compose file, runs the
full pipeline against it, and writes `runs/<id>/`. Only findings a
deterministic oracle confirmed are reported. See
[How a run works](/docs/concepts/).

Exactly one argument, the target's source directory, is required.

### Flags

| flag | default | meaning |
| --- | --- | --- |
| `--model` | none | Model name for the chosen provider. Required; there is no default. |
| `--provider` | `ollama` | LLM provider: `gemini`, `anthropic`, `openai` or `ollama`. |
| `--context-mode` | `source+static` | Static context given to the agent: `blackbox`, `source`, `source+static` or `source+static+plan`. See [context modes](/docs/concepts/#context-modes). |
| `--compose` | (discovered) | Path to the compose file, absolute or relative to the target directory; the sandbox accepts only a file inside the source tree. Without it, the first of `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `docker-compose.yml` found in the target directory is used. |
| `--harness` | (discovered) | Path to the harness spec. Without it, `zerotrust.yaml` in the target directory is used if present. See [zerotrust.yaml](/docs/configuration/). |
| `--entry-service` | none | Override the compose service of the target's HTTP entrypoint. |
| `--entry-port` | `0` | Override the container port of the target's HTTP entrypoint. `0` means not set; must be in `0`–`65535`. |
| `--out` | `runs` | Directory to write `<id>/` under. Must not resolve inside the target's source tree. |
| `--attack-timeout` | `30m0s` | Wall-clock cap on the attack stage (a Go duration such as `45m`). On expiry the attack stage is partial and confirmation still runs. |
| `--budget-usd` | `0` | Hard spend cap in USD. Required and greater than zero for every provider except `ollama`. |
| `--price-input-per-mtok` | `0` | Model price in USD per million input tokens. Required and greater than zero for every provider except `ollama`. |
| `--price-output-per-mtok` | `0` | Model price in USD per million output tokens. Required and greater than zero for every provider except `ollama`. |
| `--max-llm-calls` | `0` | Cap on LLM calls per agent invocation. `0` leaves the agent framework's default in place; negative values are rejected. |
| `--verbose` | `false` | Log stage events to stderr. |

### Providers and spend

- **`ollama`** runs locally and costs nothing. It needs no key, and
  zerotrust refuses `--price-input-per-mtok` or `--price-output-per-mtok`
  for it, since a price would put an invented cost in `run.json`. Its usage
  is not metered.
- **`gemini`, `anthropic`, `openai`** need an API key (`ZT_LLM_API_KEY`, or
  the provider SDK's own variable when that is unset) and an explicit spend
  cap: `--budget-usd` together with both `--price-*` flags, all greater than
  zero, taken from the provider's price list. There is no built-in price
  table; the run refuses to start without them, because the cap is computed
  from these prices and could not otherwise fire.
- **Any OpenAI-compatible endpoint**: use `--provider openai` and set
  `ZT_LLM_BASE_URL`. A custom endpoint requires an explicit key in
  `ZT_LLM_API_KEY`.

The USD cap is computed from the token usage the model reports. If a priced
model answers without reporting usage, the engine refuses the next call and
records the gap "USD cap cannot be enforced: the model reported no token
usage"; the attack stage is partial. Hitting the budget or the call cap also
makes the attack stage partial.

### Environment

| variable | meaning |
| --- | --- |
| `ZT_LLM_API_KEY` | API key for a hosted provider. Read on the host only; never passed into the sandbox. If it is unset, the provider SDK's own variable (for example `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GOOGLE_API_KEY`/`GEMINI_API_KEY`) is used; for a hosted provider, a custom `ZT_LLM_BASE_URL` requires `ZT_LLM_API_KEY` (Ollama needs no key). |
| `ZT_LLM_BASE_URL` | Overrides the provider endpoint. Defaults to `http://localhost:11434/v1` for `ollama`. Not supported for `gemini`. |
| `ZT_OPENGREP`, `ZT_ASTGREP`, `ZT_OSV`, `ZT_GITLEAKS` | Absolute paths to the scanners, consulted after the pinned tools directory and before `PATH`. A relative path is refused. |

### Preflight

Before any stage runs, `run` checks the target and output root, then resolves
Docker, docker compose and (in the static context modes) the scanners. It
refuses any tool binary that resolves into the target's source tree, whether
found in the pinned tools directory, a `ZT_*` variable or `PATH`, docker
included, so running zerotrust from inside an untrusted checkout cannot
execute code that checkout ships.

### Output

When the run ends, it prints the run ID, its overall status, the output
directory, each stage's status, and the number of confirmed findings out of
the candidates submitted. See [Run output](/docs/reports/) for the files.

## `zerotrust doctor`

Probes the dependencies zerotrust shells out to and prints one line for each:
the Docker daemon, the docker compose plugin, and the scanners opengrep,
ast-grep, osv-scanner and gitleaks. Each line starts with `ok` or `FAIL`,
names the dependency, and gives its version or the error.

Scanners are resolved from the pinned tools directory next to the binary
(`<binary dir>/../.tools/bin`, where `make tools` installs them for
`build/zerotrust`), then the `ZT_*` variable (an absolute path), then `PATH`;
never from the working directory.

`doctor` takes no arguments or flags. It exits non-zero if any required
dependency is missing, unusable, or older than the pinned minimum.

## Exit status

| status | `run` | `doctor` |
| --- | --- | --- |
| `0` | every stage completed | every required dependency is usable |
| `2` | the worst stage was partial | not used |
| `1` | a stage failed, the run could not start (including invalid flags or a failed preflight), or it panicked | a required dependency is missing, unusable or too old |

The first Ctrl-C or SIGTERM cancels the run; teardown still removes the
sandbox. A second signal kills the process.
