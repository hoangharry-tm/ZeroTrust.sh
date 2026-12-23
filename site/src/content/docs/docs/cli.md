---
title: CLI reference
description: Every zerotrust command, flag and default, the environment variables it reads, and its exit status.
---

```text
zerotrust run [target-dir] [flags]
zerotrust view RUN_DIR [flags]
zerotrust doctor
zerotrust --version
```

## `zerotrust run`

Boots the web application in `target-dir` from its compose file, runs the
full pipeline against it, and writes `runs/<id>/`. Only findings a
deterministic oracle confirmed are reported. See
[How a run works](/docs/concepts/).

Exactly one argument, the target's source directory, is required.

### Flags

<div class="flags">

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
| `--budget-usd` | `0` | Hard cost cap in USD, estimated from the `--price-*` flags. Required and greater than zero for every provider except `ollama`. `NaN`, `Inf` and negative values are refused. |
| `--price-input-per-mtok` | `0` | Model price in USD per million input tokens. Required and greater than zero for every provider except `ollama`. `NaN`, `Inf` and negative values are refused. |
| `--price-output-per-mtok` | `0` | Model price in USD per million output tokens. Required and greater than zero for every provider except `ollama`. `NaN`, `Inf` and negative values are refused. |
| `--max-llm-calls` | `0` | Cap on LLM calls per agent invocation. `0` leaves the agent framework's default in place; negative values are rejected. |
| `--max-run-calls` | `0` | Cap on the total LLM calls across the whole run, a model-neutral exploration budget that applies to priced and unpriced models alike. `0` means no cap; negative values are rejected. |
| `--trace` | `false` | Write the raw LLM request and response of every model call to `trace/llm.jsonl` in the run directory. Off by default because the transcript is sensitive; see [Run output](/docs/reports/#tracellmjsonl). |
| `--ui` | `auto` | How to show the run: `auto`, `tui`, `plain` or `none`. See [Display](#display). |
| `--verbose` | `false` | Log stage events to stderr. Not shown in the tui; see [Display](#display). |

</div>

### Providers and cost cap

- **`ollama`** runs locally and costs nothing. It needs no key, and
  zerotrust refuses `--price-input-per-mtok` or `--price-output-per-mtok`
  for it, since a price would put an invented cost in `run.json`. Its usage
  is not metered. If the server's default context window is smaller than
  16384 tokens, start it with 16384 or more (`OLLAMA_CONTEXT_LENGTH`, below);
  zerotrust cannot set it.
- **`gemini`, `anthropic`, `openai`** need an API key (`ZT_LLM_API_KEY`, or
  the provider SDK's own variable when that is unset) and an explicit cost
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
| `ZT_LLM_API_KEY` | API key for a hosted provider. Read on the host only; never passed into the sandbox. If it is unset, the provider SDK's own variable (for example <code>OPENAI_<wbr>API_<wbr>KEY</code>, <code>ANTHROPIC_<wbr>API_<wbr>KEY</code>, or <code>GOOGLE_<wbr>API_<wbr>KEY</code>/<wbr><code>GEMINI_<wbr>API_<wbr>KEY</code>) is used; for a hosted provider, a custom `ZT_LLM_BASE_URL` requires `ZT_LLM_API_KEY` (Ollama needs no key). |
| `ZT_LLM_BASE_URL` | Overrides the provider endpoint. Defaults to <code>http://<wbr>localhost:11434/<wbr>v1</code> for `ollama`. Not supported for `gemini`. |
| <code>OLLAMA_<wbr>CONTEXT_<wbr>LENGTH</code> | Not read by zerotrust: an Ollama server setting, the context window in tokens. Set it where the server starts, for example <code>OLLAMA_<wbr>CONTEXT_<wbr>LENGTH=16384 ollama serve</code>. The default depends on the machine's VRAM ([Ollama docs](https://docs.ollama.com/context-length)). Where it is small (4096 tokens on the Ollama 0.30.10 install this was checked on), it is smaller than the agents' prompts can grow, and Ollama drops the overflow without an error. Set 16384 if the CONTEXT column of `ollama ps` shows less for a loaded model; a larger default needs no change. |
| `ZT_OPENGREP`, `ZT_ASTGREP`, `ZT_OSV`, `ZT_GITLEAKS` | Absolute paths to the scanners, consulted after the pinned tools directory and before `PATH`. A relative path is refused. |

### Display

| `--ui` | behaviour |
| --- | --- |
| `auto` | `tui` when stdin and stdout are both terminals and `TERM` is not `dumb`; otherwise `plain`. |
| `tui` | Full-screen terminal UI. Fails before the run starts unless stdin and stdout are terminals and `TERM` is not `dumb`. |
| `plain` | One line per stage start and end, candidate, verdict, gap and warning on stdout. A stage that reports usage a minute or more after it started gets one budget line (estimated cost from the configured prices, LLM calls and tokens so far), and, if any usage was reported, a final budget line closes the output. Coloured only when stdout is a terminal, `TERM` is not `dumb` and `NO_COLOR` is unset or empty. |
| `none` | Nothing but the final summary. |

Every mode writes the same `runs/<id>/`, including `events.jsonl` and
`report.html`.

With `--verbose`, the stage log goes to stderr in `plain` and `none`. In the
tui it is discarded, since stderr lines would corrupt the full-screen view;
after the run, one stderr line points to the run's `events.jsonl`, which
records the same stage events.

In the tui, `q` or `ctrl+c` while the run is going cancels it, and so does a
`SIGINT`, `SIGTERM` or `SIGHUP` sent to the process (`SIGHUP` only when it
is not ignored; see [Exit status](#exit-status)). The tui then
keeps showing the run until the engine has stopped, sandbox teardown
included, and exits. When a run ends on its own, the tui shows the final
state until `q`. `?` lists the other keys.

Once the run is cancelled, the key bar shows `q leave view (teardown
continues)`: a further `q` or `ctrl+c`, or a second signal, leaves the view
without stopping teardown. The rest of the run is shown as plain lines, and
stderr gets:

```text
zerotrust: cancelled; tearing down the sandbox — ctrl+c again abandons cleanup
```

From that point a further `ctrl+c` is an ordinary interrupt: it kills the
process before teardown finishes, which can leave the sandbox's containers
behind, along with its per-run images: the proxy and toolbox images and any
images built from the target's compose file (see
[Cleaning up after a killed run](#cleaning-up-after-a-killed-run)).

If the tui fails, or exits early while the run is still going, the error
goes to stderr, the run continues with plain output, and the exit status is
`1`. The plain output opens with one line saying how far the tui got:

```text
                   tui            stopped; events up to #41 were shown there; events.jsonl has every event
```

It then prints, once each, the events after the last one the tui took into
its view. Whatever the tui drew leaves the screen with it, and an event the
tui itself dropped is not reprinted (the line then says so, and the closing
budget line reads `last`, not `final`), so `events.jsonl` in the run
directory is the complete record.

### Preflight

Before any stage runs, `run` checks the target and output root, then resolves
Docker, docker compose and (in the static context modes) the scanners. It
refuses any tool binary that resolves into the target's source tree, whether
found in the pinned tools directory, a `ZT_*` variable or `PATH`, docker
included, so running zerotrust from inside an untrusted checkout cannot
execute code that checkout ships.

### Output

Once the pipeline returns, `run` writes `report.html` into the run directory.
After the UI is done, it prints the run ID, its overall status, the output
directory, each stage's status, and the number of confirmed findings out of
the candidates submitted. A failure to write `report.html` is reported on
stderr and makes the exit status `1`; it never changes `run.json`. See
[Run output](/docs/reports/) for the files.

## `zerotrust view`

Replays a finished run from `RUN_DIR/events.jsonl`, in the tui or as plain
lines, with the run's own timing divided by `--speed`. With `--html` it
regenerates `RUN_DIR/report.html` instead.

Exactly one argument, an existing run directory, is required.

<div class="flags">

| flag | default | meaning |
| --- | --- | --- |
| `--ui` | `auto` | `auto`, `tui` or `plain`, chosen and coloured as for `run`. `none` is refused. |
| `--speed` | `1` | Replay speed multiplier, greater than zero. `1` is real time, `2` twice as fast, `inf` shows every event at once. Each wait between events is also capped after scaling: at 5 s in plain output, 3 s in the tui. |
| `--html` | `false` | Regenerate `RUN_DIR/report.html` from the files in `RUN_DIR`, print its path to stdout, and exit without a replay. |

</div>

`events.jsonl` must be a regular file and hold at least one event. A
symlink is refused rather than followed out of the run directory, a FIFO or
device is refused without waiting on it, and a file larger than 256 MiB is
an error rather than a shortened replay. If its last line is truncated, as
after an interrupted run, the events before it are shown and a warning goes
to stderr (after the tui exits, in tui mode).

A run directory with no `events.jsonl` at all is shown from `run.json` and
`pocs/` alone: every candidate with its verdict, oracle and evidence, and the
run's duration, each stage's status and duration, and the estimated cost and
budget as `run.json` records them, as `report.html` shows them. There are no
agents or tool calls and nothing to replay. A value `run.json` does not record
shows as `—`, as does a duration longer than a week, which only a corrupt time
gives. A stage the manifest lists twice shows twice, in every view. The tui's
key bar
reads `RESULTS` instead of `REPLAY`, and the tui's header and a plain replay say
`no events.jsonl in this run: results only, no replay`. `--speed` then has no
effect, and a warning says so if it was given. `run.json` must be present and
valid in that case; otherwise `view` fails with exit status 1.

In the tui replay, `space` pauses and resumes, `<` and `>` halve and double
the speed, and `q` or `ctrl+c` quits.

When three or more confirmed candidates share a class and a route, as the
benchmark scorer normalises them for counting duplicates (without a target
profile, so without the scorer's ground-truth class override), the tui's
candidates table shows them as one group row: `enter` or `→` opens it to list every
member under it, `←` or `enter` closes it, and a member's row opens its own
evidence like any other. A plain replay prints each group and every member,
with the class and route it recorded, after the confirmed count, and
`report.html` shows each group as a row that expands. See
[Candidate groups](/docs/reports/#candidate-groups).

`--html` writes the page to a temporary file in `RUN_DIR` and renames it into
place, with mode `0600`. It fails only if `run.json` is missing or invalid or
the page cannot be written; any other missing or unreadable input becomes a
note in the page. The same rules apply to every file the tui and `--html`
read from `RUN_DIR`: symlinks and FIFOs are refused, and a file over its size
cap is reported in a note, never cut short silently. Only `RUN_DIR` itself,
the path you name, may be a symlink; nothing inside it is followed, the
`pocs/` directory included.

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

## `zerotrust --version`

Prints one line: the version, then the commit and build date when known, such
as `zerotrust v0.1.0 (commit abc1234, built 2026-01-01T00:00:00Z)`. What it
shows depends on how the binary was built:

- A release archive carries the tag, commit and build date of its build.
- `go install github.com/hoangharry-tm/ZeroTrust.sh/cmd/zerotrust@v0.1.0`
  prints the module version (`zerotrust v0.1.0`) and no commit or date, because
  the Go toolchain records none for a module install.
- `go build` in a git clone prints the pseudo-version the toolchain derives
  from the commit (with `+dirty` if the tree has uncommitted changes), along
  with the commit and its time.
- `dev` appears only when the toolchain recorded no module version, for example
  when built outside a git checkout or with `-buildvcs=false`. A value that is
  not known is left out.

## Exit status

| status | `run` | `view` | `doctor` |
| --- | --- | --- | --- |
| `0` | every stage completed | success | every required dependency is usable |
| `2` | the worst stage was partial | not used | not used |
| `1` | a stage failed, the run could not start (including invalid flags or a failed preflight), it panicked, `report.html` could not be written, or the tui failed | any error | a required dependency is missing, unusable or too old |

A `report.html` or tui failure turns a `0` or `2` into `1`.

The first SIGINT (Ctrl-C), SIGTERM or SIGHUP cancels the run; teardown still
removes the sandbox. SIGHUP, which a closed terminal or a dropped ssh session
sends, is caught only when it is not already ignored, so a run started under
`nohup` keeps running when its terminal goes away. Without the tui, a second signal kills the process,
abandoning teardown, which can leave the sandbox's containers and per-run
images (see [Cleaning up after a killed run](#cleaning-up-after-a-killed-run))
behind. With the tui up, the second signal leaves the tui (teardown goes on,
shown as plain lines) and a third kills the process. In the tui, `ctrl+c` is a
key rather than a signal; see [Display](#display).

### Cleaning up after a killed run

`<RunID>` below is the run's directory name under `runs/`, which is also
printed in the closing `run <id>: <status>` line. A run killed before teardown
finishes (a `SIGKILL`, a power loss, a second signal without the tui or a
third with it) leaves its containers, networks and volumes, which carry the
label `com.docker.compose.project=run-<RunID>`. `docker ps -a`,
`docker network ls` and `docker volume ls` each accept
`--filter label=com.docker.compose.project=run-<RunID>`. Remove the matching
containers with `docker rm -f -v` (which also removes their anonymous
volumes, which the label filter may not find), then the networks with
`docker network rm` and any remaining labelled volumes with
`docker volume rm`.

Then remove the images, last, because Docker refuses to remove an image that
any container still uses. Each run tags its images with the run's compose
project. The proxy and toolbox images are `zerotrust-proxy:<hash>-run-<RunID>`
and `zerotrust-toolbox:<hash>-run-<RunID>`; images built from the target's
compose file are named `run-<RunID>-<service>`. Teardown of a run that
finishes removes that run's images; nothing removes them after a hard kill.
The harness sets no label on these images, so find them by reference:

```sh
docker image ls --filter 'reference=zerotrust-*:*-run-<RunID>'
docker image ls --filter 'reference=run-<RunID>-*'
docker image rm <image> ...
```
