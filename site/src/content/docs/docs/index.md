---
title: Overview
description: What ZeroTrust.sh is, what it reports, and where it stands today.
---

ZeroTrust.sh is a white-box penetration tester for web applications. You point
it at an application's source tree and compose file. It boots the application
inside an isolated Docker sandbox, a team of LLM agents attacks the running
app, and it reports only the vulnerabilities whose exploit a deterministic
check reproduced against a freshly reset copy of the app. A claim the agent
cannot back with a working, replayable proof of concept is never reported
as a finding: it stays out of `findings.sarif`, and `run.json`, `report.md`
and `report.html` list it separately as a candidate with its verdict.

## Status

This code is a from-scratch rewrite, called v2. `zerotrust run` works end to end:
it boots the target, runs the egress self-test, builds the static context,
seeds the oracles, lets the agents attack, stops the attacker, replays every
candidate against a reset target through its oracle, tears down and writes a
report. An end-to-end test drives this against a bundled vulnerable app and
its patched twin, with a scripted stand-in for the model.

It is early. There are no benchmark results yet, so these pages make no claims
about how many vulnerabilities it finds or how often it is wrong. See
[Benchmarks](/benchmarks/) and [Limitations](/docs/limitations/).

## Where to go next

- [Getting started](/docs/getting-started/): build the binary, install the
  pinned scanners, and run it against the bundled test app with a local model.
- [How a run works](/docs/concepts/): the pipeline stages, and the difference
  between a candidate and a confirmed finding.
- [Oracles](/docs/oracles/): what each deterministic check can and cannot
  confirm.
- [Sandbox and threat model](/docs/sandbox/): what is isolated, and what is
  not.
- [CLI reference](/docs/cli/) and [zerotrust.yaml](/docs/configuration/).
