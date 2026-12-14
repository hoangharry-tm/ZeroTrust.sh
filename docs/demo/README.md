# Demo

`demo.gif` in the top-level README is a replay of one recorded run. This
directory holds what it was made from, so the GIF can be checked and
re-rendered:

| Path | What it is |
| --- | --- |
| `demo.gif` | the GIF shown in the README |
| `demo.tape` | the [VHS](https://github.com/charmbracelet/vhs) tape it was rendered from |
| `runs/20261214-063740-2560/` | the run directory the tape replays, scrubbed as described below |

## The run

Run `20261214-063740-2560` (2026-12-14 UTC): `openai/gpt-oss-120b:floor`
through OpenRouter, against `testdata/vulnapp`, the project's seeded test app.
It produced six candidates and all six were confirmed. vulnapp is a
correctness fixture, not a measure of capability.

The directory has the files a run writes (`run.json`, `events.jsonl`,
`proxy.jsonl`, `findings.sarif`, `report.md`, `report.html` and one
`pocs/` file per confirmed finding). The run was made without `--trace`, so
there is no LLM transcript. Apart from the substitutions below it is the
engine's output unchanged: nothing was added, removed, reordered or retimed,
and events, usage figures, verdicts and timings are as the run wrote them.

To replay it without Docker, a model or network access:

```sh
make build
cd docs/demo
../../build/zerotrust view runs/20261214-063740-2560 --speed 12
```

## What was scrubbed, and why

A run directory holds values that were live for that run: the oracles' canary
and callback tokens, and the victim browser's credentials and session.
`proxy.jsonl` in particular records the victim's login. These were replaced
before the directory was committed, with one placeholder per value, the same
in every file:

| Placeholder | Replaces |
| --- | --- |
| `TOKEN-NN` | a per-run oracle token: a canary, an out-of-band callback token, a value the XSS oracle set for one visit |
| `COOKIE-NN` | the victim's session cookie values, in `Cookie` and `Set-Cookie` headers |
| `CRED-NN` | the victim's login credential, in the login form bodies |

The placeholders contain no angle brackets, so they stay inert in HTML, JSON
and decoded request bodies. Each value was also replaced in its URL-encoded,
hex and base64 forms. Message bodies are stored base64-encoded, and 11 of
them changed: 8 in `proxy.jsonl`, and the oracle's evidence response in each
of `pocs/` 001, 004 and 006. For each of those messages `Content-Length` was
recomputed to match the new body.

The numbering has a gap: there is no `TOKEN-11`. That value was part of the
victim's password, and the whole password was replaced by `CRED-01` first,
so no occurrence of it was left to number.

Host paths were rewritten as repository-relative paths (`testdata/vulnapp`,
`.tools/bin/...`). `/tmp/zt_ssti_flag.txt` is kept as written: it is the
canary file's path inside the target container, set in
`testdata/vulnapp/zerotrust.yaml`, not a path on the host, and it is the
visible evidence of the SSTI exploit.

The scrubbed directory was checked by re-running the scrub on it, which found
nothing left to replace, and `zerotrust view --ui plain --speed inf` prints
the same output for it as for the original run directory.

## Reading the evidence

For the canary findings (001, 004 and 006) the token the PoC expects differs
from the token in the replayed response. That is what the run did, not a
scrubbing artefact: before replaying a candidate, the confirm stage resets the
target and seeds a fresh canary, so the agent's token and the confirm-time
token are different values.

## The tape

`demo.tape` runs from the repository root after `make build` (`vhs
docs/demo/demo.tape`). It writes `docs/demo/demo.gif`, so rendering it
overwrites the committed GIF. It needs vhs 2.0.0 and the IBM Plex Mono font.
