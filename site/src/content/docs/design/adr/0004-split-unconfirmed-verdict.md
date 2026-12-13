---
title: 'ADR 0004: Split the unconfirmed verdict'
description: Why a candidate refuted by an oracle that ran stays unconfirmed when another applicable oracle could not run, and what not_evaluated means now.
sidebar:
  label: '0004: Split the unconfirmed verdict'
  order: 4
---

**Status:** Accepted, 2026-12-12. Amends
[ADR 0002](/design/adr/0002-oracle-only-confirmation/). Implemented in the
`confirm` stage of `internal/pipeline` (`v2` commit `16c38a0`).

## Context

[ADR 0002](/design/adr/0002-oracle-only-confirmation/) gave a candidate that
was not confirmed one of three verdicts: `unconfirmed` when every applicable
oracle ran, `error` when the check failed, and `not_evaluated` when an
applicable oracle never ran.

A candidate's class can list more than one oracle kind. An injection
candidate, for example, can be confirmed by the canary oracle or the
out-of-band oracle. If the harness spec declares no canaries, the canary
oracle is not wired. Under the old rule, one skipped kind was enough to make
the verdict `not_evaluated`, even when the out-of-band oracle ran, replayed
the PoC against a reset target and saw no callback.

That lost a real refutation. The check was done and the exploit did not
reproduce, yet the verdict said nothing had been checked. Anyone reading
the verdicts would count fewer refutations than actually happened.

## Decision

The verdict turns on whether any applicable oracle ran, not on whether every
one did:

- **`unconfirmed`**: at least one applicable oracle ran and none confirmed.
  The notes name each applicable oracle that could not run (disabled or not
  wired), so a reader can see that the refutation came from a subset.
- **`not_evaluated`**: no applicable oracle could run. Every listed kind was
  disabled or not wired, or the class has no confirming oracle. The notes say
  why.
- **`error`**: unchanged. An oracle or the sandbox failed during the check,
  for example a failed reset, so no verdict was reached. It takes precedence
  over the other two.

## Consequences

- Only `unconfirmed` is a refutation. `error` and `not_evaluated` mean the
  candidate was neither confirmed nor refuted.
- An `unconfirmed` verdict can rest on fewer oracles than the class allows.
  The notes carry that, so every renderer shows them next to the verdict:
  `report.md`, `report.html`, the terminal UI and `run.json`.
- A refutation by one oracle is only as strong as that oracle's check. A
  candidate refuted by the out-of-band oracle might still have been confirmed
  by the canary oracle had canaries been declared. Declaring canaries in
  `zerotrust.yaml` is the way to get the stronger result.

## Alternatives considered

- **Keep the old rule.** Rejected: it hides refutations that did happen. The
  verdict counts come out wrong in the direction of less certainty than the
  evidence supports, which is the kind of error nobody notices.
