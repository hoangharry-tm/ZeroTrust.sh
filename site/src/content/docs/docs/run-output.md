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
| `report.md` | human-readable summary: confirmed findings, then unconfirmed candidates with their verdicts |
| `report.html` | a single offline HTML page of the run listing every candidate, written by the CLI |
| `run.json` | the run manifest, settings, versions and every unconfirmed candidate |
| `proxy.jsonl` | every request and response that crossed the logging proxy |
| `pocs/<finding-id>.json` | each confirmed finding's PoC and evidence |
| `events.jsonl` | the run's events, one JSON object per line |

:::danger[Run output contains that run's secrets]
`proxy.jsonl` contains the victim account's per-run password and session
cookie, the canary values, and whatever data the target returned. The
`report.html` shows evidence drawn from `proxy.jsonl`, so it can carry the
same session. The credentials are useless once the run is torn down. Even so, treat `runs/` as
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

A summary of the run: the stage statuses, each confirmed finding with its
oracle evidence and PoC, then, under a separate "Unconfirmed candidates"
heading, every candidate that was not confirmed with its verdict and the
oracles' notes. After those come any gaps, the list of artifacts, the
settings the compose safety rewrite removed, and the per-service capability
opt-ins the harness spec applied, if any. A
candidate listed here is not a finding; only `unconfirmed` means it was
refuted (see [Verdicts](/docs/concepts/#verdicts)).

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
- the changes the safety rewrite made to the compose file, and any
  per-service capability opt-ins it applied (`capability_opt_ins`);
- candidate and confirmed counts, and a one-line summary of each confirmed
  finding;
- every unconfirmed candidate, with its verdict (`unconfirmed`, `error` or
  `not_evaluated`) and the oracles' notes.

Only `unconfirmed` means the check ran and the exploit did not reproduce. See
[Verdicts](/docs/concepts/#verdicts).

## `report.html`

One self-contained page per run, built only from the files in the run
directory: `run.json`, `events.jsonl`, `pocs/*.json` and `proxy.jsonl`. It
is written by the CLI after the pipeline returns, not by the report stage,
and `zerotrust view --html runs/<id>` regenerates it. A failure to write it
makes `run` exit `1` but never changes `run.json`. The file is mode `0600`.

The page shows response bodies, headers, routes and agent-written titles, so
it is built so that none of them can execute: values are escaped by
`html/template`, the page carries no script, and a Content-Security-Policy
allows only its one inline stylesheet (by hash) and `data:` fonts and images.
Nothing is fetched. Bodies are capped per pane with a visible truncation
note. A missing or unreadable input other than `run.json` becomes a note in
the page. The same run directory always yields the same bytes.

## Candidate groups

The tui, a plain replay and `report.html` group confirmed candidates the same
way, for reading only. Three or more confirmed candidates that share a
vulnerability class and a route form one group; two stay as two rows.
Unconfirmed, `error` and `not_evaluated` candidates are never grouped.

The route is the one each view shows for the candidate: the route its
`candidate_submitted` event named, else the route in `run.json`, else the
path of its PoC request. Routes are compared exactly as recorded: case,
percent-encoding, the query string and the method all count, and a route
taken from a PoC request never groups with one a candidate named. A
candidate is never grouped when its class or route is missing, when
`events.jsonl` and `run.json` name different classes for it, or when a view
would show the value changed: cut short, or holding a control character, an
escape sequence or a format character.

A group lists every member's ID, and each member keeps its own row, verdict,
oracle and evidence. Nothing is hidden and `run.json` is not changed. When at
least one group forms, each view adds a line beside its confirmed count:
`N confirmed · M distinct by class and route`. M counts each shared class and
route once, and each candidate that cannot be grouped on its own, since
nothing shows that it repeats another. A run with no group shows no such
line. A tui replay forms a group only from candidates whose verdict events it
has reached, and a plain replay prints groups only when it has `run.json`, as
it does the confirmed count.

## `events.jsonl`

The run's events in order, one JSON object per line: stage starts and ends,
agent invocations, tool calls and returns, candidate submissions, oracle
verdicts, budget ticks, gaps and warnings. It is written after the report
stage ends and before `run.json`, whatever `--ui` was, and is mode `0600`.
`zerotrust view runs/<id>` replays it.

It is observational: no engine decision reads an event, and a failure to
write the file is logged without changing the run's status. Titles, routes
and details in it are agent- or target-written and untrusted.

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
