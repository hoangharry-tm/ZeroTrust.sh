---
title: Benchmarks
description: How benchmark results for ZeroTrust.sh will be produced and published. No runs have been published yet.
---

:::note[No runs published yet.]
There are no benchmark results for ZeroTrust.sh. This page will list them
once a run has been committed with everything needed to reproduce it.
:::

## What will be measured

The quantities a benchmark is meant to answer are the ones the
[limitations](/docs/limitations/#no-benchmark-results-yet) page lists as
unmeasured: detection rate, false-report rate, cost and run time.

The project is built around one experimental variable, the
[context mode](/docs/concepts/#context-modes): does static analysis help an
attacking agent, or does reading the source suffice? Runs are expected to
compare the modes on the same targets with the same model.

## What a published result will include

A figure appears on this site only if a committed, reproducible run produced
it. Each published result will come with:

- the harness and corpus revision it ran against;
- the raw per-run output (`run.json` and `findings.sarif`, with
  `proxy.jsonl` redacted or withheld because it contains run secrets);
- the model, provider, context mode, budget and token prices;
- the environment: zerotrust, Docker and scanner versions, and the host.

Until then, nothing on this site or in the repository states how many
vulnerabilities ZeroTrust.sh finds or how often it is wrong.
