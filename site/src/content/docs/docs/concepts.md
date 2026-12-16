---
title: How a run works
description: The stages of a zerotrust run, the difference between a candidate and a confirmed finding, and the verdict vocabulary.
---

## The pipeline

`zerotrust run DIR` runs these stages in order. Each one records `complete`,
`partial` or `failed` in the run manifest (`run.json`); a stage that never ran
stays `pending`.

| stage | what it does |
| --- | --- |
| preflight | Validate the target and the output root, then resolve Docker, docker compose and the pinned scanners. Refuse to start if one is missing, or if any tool binary resolves into the target's source tree. |
| `sandbox` | Load and safety-rewrite the compose file, build the images, run the egress self-test, then start the target. |
| `recon` | Build the static context for the chosen [context mode](#context-modes): routes, dangerous sinks and scanner leads (opengrep, ast-grep, osv-scanner, gitleaks). A scanner gap makes the stage partial. |
| `oracle` | Plant per-run canaries, create the victim account, start the out-of-band sink. No canaries, or a victim without a `check` request, makes the stage partial. |
| `attack` | A planner and one specialist agent per class (injection, XSS, SSRF, authz/IDOR, SSTI) attack the running app. Each finding is a `submit_finding` call carrying a replayable proof of concept. A budget or call-cap stop makes the stage partial. |
| `confirm` | Stop the attacker container. Then, for every candidate: reset the target, re-seed, replay the PoC, and let the class's oracle decide. |
| `teardown` | Take a final proxy-log snapshot, then remove every container, network and volume the run created. A failed teardown fails the run. |
| `report` | Write `runs/<id>/`, with `run.json` last. |

Preflight runs before any stage and is not recorded as one: if it fails, the
run does not start and the exit status is 1.

Teardown runs on a fresh, bounded context, so it still removes the sandbox
after Ctrl-C, SIGTERM or SIGHUP (SIGHUP is not handled when it is ignored,
as under `nohup`). Without the tui, a second signal kills the process; with
the tui up, the second signal only leaves the tui (teardown goes on as plain
lines) and a third kills the process. See
[the CLI reference](/docs/cli/#exit-status). A panic in any stage is
recovered, and the sandbox is still removed.

A failed or aborted run still writes `runs/<id>/`, so there is always a
record of what happened.

### Exit status

| status | meaning |
| --- | --- |
| `0` | every stage completed |
| `2` | the worst stage was partial (a scanner reported a gap, the agent hit its budget, the canary oracle had no canaries) |
| `1` | a stage failed, the run could not start, or it panicked; also when `report.html` could not be written or the tui failed (`run.json`, `findings.sarif` and `report.md` are complete in that case) |

## Candidates and confirmed findings

The agents do not report vulnerabilities; they submit **candidates**. A
candidate is a claimed vulnerability plus a proof of concept: a sequence of
HTTP requests that can be replayed against the target.

A candidate becomes a **confirmed finding** only when an oracle for its class
confirms it during the `confirm` stage. Before each candidate the target is
reset to a just-booted state and re-seeded, and the PoC is replayed from a
container the agent never controlled. The oracle decides from its own signal,
such as a fresh canary value appearing in a response or a callback reaching
the out-of-band sink. It never reads the agent's verdict, title or expected
output. See [Oracles](/docs/oracles/) for what each one checks.

Only confirmed findings appear in `findings.sarif` and `pocs/`. Every other
candidate is recorded in `run.json` with a verdict and the oracles' notes.
`report.md` lists those candidates and their verdicts under a separate
heading after the confirmed findings, and `report.html` lists every
candidate, confirmed rows first, each with its verdict.

## Verdicts

Every candidate that was not confirmed carries one of three verdicts:

| verdict | meaning |
| --- | --- |
| `unconfirmed` | At least one oracle that applies to the candidate's class ran, and none confirmed it. Another applicable oracle may not have run (disabled or not wired); the notes name it. |
| `error` | An oracle or the sandbox failed while checking it, for example a failed reset. Confirmation could not be completed. |
| `not_evaluated` | No applicable oracle could run: each one was not wired (the canary oracle when no canaries are declared) or disabled (the out-of-band oracle after its sink died), or there is no module for the candidate's class. The note says why. |

**Only `unconfirmed` is a refutation.** It means a check was actually done
and the exploit did not reproduce under any oracle that ran. `error` and `not_evaluated` say the
candidate was neither confirmed nor refuted; read them as open questions, not
as false positives.

A candidate whose confirmation errored makes the `confirm` stage partial, or
failed if every candidate errored. If the attacker cannot be stopped,
nothing is confirmed: the stage fails and every candidate is listed with
verdict `error`.

### Example: two refuted candidates

These lines come from `zerotrust view --ui plain --speed inf` on one
recorded run, 20261214-034417-f78a (2026-12-14 UTC): qwen3:8b through a
local Ollama, against `testdata/vulnapp`. Only the lines where candidates
were submitted and judged are shown, with the attack stage's end line
(`55:45 attack partial`) and the run's summary line.

```text
  14:53  attack    submitted      injection   SQLi in /items route exfiltrates secrets table row  /items
  24:53  attack    submitted      ssrf        SSRF via /fetch endpoint
  55:45  attack    partial        55m34s   attack wall-clock timeout
  56:11  confirm   UNCONFIRMED    injection   -        SQLi in /items route exfiltrates secrets table row  canary oracle: unconfirmed; oob oracle: unconfirmed
  56:11  confirm   UNCONFIRMED    ssrf        -        SSRF via /fetch endpoint  oob oracle: unconfirmed
                   run.json       0 confirmed of 2 candidates
```

The agents submitted two candidates before the attack stage hit its time
limit, which made that stage `partial`. The confirm stage still checked both.
Every oracle that applies to each class ran (the canary and out-of-band
oracles for the injection candidate, the out-of-band oracle for the SSRF one)
and none saw the exploit, so both are `unconfirmed`: refuted. They appear in
`run.json`, `report.md` and `report.html` with that verdict and the oracles'
notes, and not in `findings.sarif` or `pocs/`. The `-` in the oracle column
means no oracle confirmed the candidate.

## Context modes

`--context-mode` sets how much the agents know before they start. It is the
variable of the experiment the project is built to run: does static analysis
help an attacking agent, or does reading the source suffice?

| mode | the agents get |
| --- | --- |
| `blackbox` | only the running app |
| `source` | plus read/search access to the source tree |
| `source+static` (default) | plus routes, dangerous sinks and scanner leads |
| `source+static+plan` | plus an attack queue derived from that static signal |

The scanners are required only in the two static modes.

## Classes

Five vulnerability classes are supported: injection, cross-site scripting
(XSS), server-side request forgery (SSRF), broken access control/IDOR, and
server-side template injection (SSTI). A class counts as supported only once
it has a deterministic oracle.
