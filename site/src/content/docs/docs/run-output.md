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
| `trace/llm.jsonl` | only with `--trace`: the raw request and response of every model call |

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
- token usage, LLM call count, an estimated cost in USD (the tokens times
  the configured prices, not what the provider charged), and the stop reason;
- recon gaps and the engine's attack gaps;
- whether the run was traced (`trace.enabled`) and where the transcript is
  (`trace.path`);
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
way, for reading only, and on the same key the benchmark scorer uses to count
distinct findings (`bench/score`), except that the views have no target
profile, so the scorer's ground-truth class override is not applied (the
comparison with the scorer's count, further down, spells this out). Three
or more confirmed candidates with the same key form one group; two stay as two rows. Unconfirmed, `error` and
`not_evaluated` candidates are never grouped.

The key is a class and a route, both normalised for counting duplicates:

- the route is the candidate's recorded route, lowercased, with a leading
  method word, the query string and the fragment dropped, then any leading
  `scheme://host`, numeric path segments and whole-segment placeholders
  (`{note_id}`, `<id>`, `<int:note_id>`) replaced by `{id}` and a trailing
  slash removed. So `/items?id=1'` and `/Items/` are both `/items`,
  `/api/notes/1`, `/api/notes/{note_id}` and `/api/notes/<int:note_id>` are
  all `/api/notes/{id}` (a segment that only contains a placeholder, such as
  `x{id}`, is left alone), `GET /render`
  is `/render`, and `/fetch?url=http://…` is `/fetch`: a URL inside the query
  is dropped with the query, never taken for the route's host;
- with no recorded route, or one that normalises to nothing (a query alone,
  such as `?id=1`), the first path in the candidate's title is used;
  with none there either, and the recorded route field empty (a route that is
  there but normalises to nothing never reads the PoC), the route is the URL
  of the first request of the candidate's PoC file (the file `run.json`'s
  `poc_path` names; its victim page when it has no request), normalised the
  same way, and the member is listed with no route. A route is looked for in
  that order: recorded, title, PoC. When none gives one, the key falls back
  to the title, lowercased with its whitespace collapsed, and the group's
  route reads `title: …`;
- the class comes from the route when it is one of the known surfaces of the
  benchmark targets (`/items` is injection, `/reflect` xss, and so on), else
  from the title when it names a class, else it is the recorded class,
  lowercased. A candidate labelled `injection` on `/reflect` is counted as
  xss.

The values come from `run.json`'s confirmed entry once a view may show it.
Without a valid `run.json` (a live run, or a replay whose `run.json` is
missing or invalid) the tui uses the candidate's first `candidate_submitted`
event. The engine writes both from the same finding, so they differ only when
the files were cut short or changed; `run.json` wins once it can be shown.
The PoC route above needs `run.json`, so the live tui keys a finding with no
route and no path in its title on the title until the run ends, and its
groups can change then.

A group's row shows the normalised class and route. Its details say they are
normalised and list every member's ID with the class and route that member
recorded. Each member keeps its own row, verdict, oracle and evidence, nothing
is hidden, and `run.json` is not changed. When at least one group forms, each
view adds a line beside its confirmed count: `N confirmed · M distinct by
class and route`. A run with no group shows no such line. A tui replay forms
a group only from candidates whose verdict events it has reached, and a plain
replay prints groups only when it has `run.json`, as it does the confirmed
count.

M is the scorer's distinct count over the same confirmed findings, with the
caveat below and three differences.

The caveat: the views have no target profile. When the scorer is given one, it
first takes a finding's class from the profile's ground-truth surface at that
route, so a class mislabelled on a route the profile pins is counted under the
surface's class. The views do not apply that override, so two findings the
scorer merges that way can stay apart in M, which then exceeds the scorer's
count. M is exact only when no profile pins the route of any finding and none
of the three differences below applies.

Of those three, the first can make M larger than the scorer's count, the
second smaller, and the third either:

- a candidate is never grouped, and counts as its own distinct finding, when
  its recorded class, route or title would not be shown as recorded: cut by a
  view's length cap, with whitespace at either end, or holding a control
  character, an escape sequence or a format character. Two such values can
  read alike while differing in what is not shown, so the views do not count
  them as one where the scorer would. Each view then says how many confirmed
  candidates are counted on their own for this reason;
- the views count `run.json`'s confirmed list after the rules every view
  applies to it: an ID listed twice counts once, and an ID that is also in
  the unconfirmed list is not counted as confirmed. The scorer reads the list
  as written, so it counts those entries, and its N and M can both be higher;
- the PoC file for the route above is read only when `poc_path` is a relative
  `pocs/…` path with no `..`, empty segment or backslash, and no symlink on
  the way or at the end, even one that stays in the run directory (the scorer
  follows links and reads any path under the run directory), at most 16 MiB a
  file and 64 MiB for all of them. A PoC the views will not read, or cannot
  read (missing, over the cap, over the budget, not JSON of that shape),
  leaves the key on the title, silently: it is not counted in the note of the
  first difference, and the scorer says nothing of a file it cannot read
  either. That can merge findings the scorer keeps apart (two findings with
  one title whose PoCs are links to files with different URLs) or keep apart
  findings the scorer merges (one PoC the views read and one they do not).
  A PoC URL whose text would not be shown as recorded, as in the first
  difference, is never grouped on.

How the views read a PoC file, in detail:

- The `poc_path` must be relative, slash-separated, at least two segments
  long and start with `pocs`. A path with an empty segment, a `.` or `..`
  segment, a backslash or a NUL is refused, as is an absolute one.
- The file is opened through the run directory, so a path can never leave
  it, even by a link. Each directory on the way must be a real directory and
  the file a regular file; a symlink anywhere on the way or at the end is
  refused. On Unix the final open also uses `O_NOFOLLOW`. On other
  platforms the no-follow check is an `Lstat` before the open only, so a
  link swapped in between the check and the open is not caught by it (the
  open still cannot leave the run directory).
- The file is opened one directory at a time, which needs read permission on
  the run directory and on `pocs/`. If either can be searched but not read
  (mode `0311`, say) while `run.json` can still be read, no PoC route is
  found and nothing is reported: those findings are keyed on their title, as
  above. A run directory that cannot be searched at all fails earlier, with a
  permission error when `run.json` is read.

## `trace/llm.jsonl`

Written only with `--trace`. One JSON record per model call: the full request
(model, system instruction, whole conversation, offered tools and the
generation config, including the temperature) and the full response (content,
tool calls with their arguments, finish reason and token usage), untruncated.

The transcript is sensitive. It carries the fenced untrusted target content
verbatim and may echo tool results that include the victim's per-run
credentials and session. The engine scrubs nothing, by design, since the point
is a faithful record; capture it locally and scrub it before publishing.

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
