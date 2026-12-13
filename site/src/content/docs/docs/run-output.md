---
title: Run output
description: The files a run writes under runs/<id>/, what each contains, and which ones hold secrets.
slug: docs/reports
---

Every run writes a directory `runs/<id>/` under the output root (`--out`,
default `runs`). The output root may not resolve inside the target's source
tree.

A failed or aborted run still writes this directory, so there is always a
record of what happened. Stages that never ran stay `pending`, and the
overall status reflects the worst stage.

| file | contents |
| --- | --- |
| `findings.sarif` | SARIF 2.1.0, confirmed findings only |
| `report.md` | human-readable summary |
| `run.json` | the run manifest, settings, versions and every unconfirmed candidate |
| `proxy.jsonl` | every request and response that crossed the logging proxy |
| `pocs/<finding-id>.json` | each confirmed finding's PoC and evidence |

:::danger[Run output contains that run's secrets]
`proxy.jsonl` contains the victim account's per-run password and session
cookie, the canary values, and whatever data the target returned. The
credentials are useless once the run is torn down. Even so, treat `runs/` as
sensitive and do not publish it unredacted.
:::

## `findings.sarif`

SARIF 2.1.0, containing confirmed findings only. Unconfirmed candidates never
appear here.

Locations are source-relative, percent-encoded URIs under
`uriBaseId: "SRCROOT"`. A file path that is absolute, escapes the source
tree, or is a URI with a scheme goes into the result's `reportedFile`
property instead of a location. The output is validated in a unit test
against the SARIF 2.1.0 JSON schema.

## `report.md`

A summary of the run: each confirmed finding with its oracle evidence and
PoC, the stage statuses, and any gaps.

Text supplied by the agent or the target is treated as untrusted: inline
values are escaped, and PoC requests sit in a code fence longer than any
backtick run they contain, so a crafted response cannot inject Markdown into
the summary.

## `run.json`

The machine-readable record of the run, written last so its manifest is
final. It contains:

- the manifest: each stage's status and timings, and the overall status;
- zerotrust, scanner and Docker versions, and the resolved scanner paths;
- provider, model and context mode;
- the run settings: target and harness paths, budget, token prices, call
  cap and attack timeout;
- token usage, LLM call count, cost in USD, and the stop reason;
- recon gaps and the engine's attack gaps;
- the changes the safety rewrite made to the compose file;
- candidate and confirmed counts, and a one-line summary of each confirmed
  finding;
- every unconfirmed candidate, with its verdict (`unconfirmed`, `error` or
  `not_evaluated`) and the oracles' notes.

Only `unconfirmed` means the check ran and the exploit did not reproduce. See
[Verdicts](/docs/concepts/#verdicts).

## `proxy.jsonl`

One JSON line for every request that crossed the logging proxy, with its
response: headers and bodies included, each logged body cut at 4 MiB. Agent
traffic, oracle traffic and the victim's login all cross the proxy, so this
file includes:

- the victim's per-run password and session cookie;
- the canary values;
- whatever data the target returned.

The agent is never shown this file.

## `pocs/`

One file per confirmed finding, `pocs/<finding-id>.json`, holding its full
PoC (the replayable request sequence) and the oracle's evidence.
