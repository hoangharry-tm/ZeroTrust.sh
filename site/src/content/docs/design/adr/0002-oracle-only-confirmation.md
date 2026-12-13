---
title: 'ADR 0002: Only deterministic oracles confirm findings'
description: Why a finding is reported only when Go code reproduces its exploit against a reset target, and why nothing the agent writes counts as evidence.
sidebar:
  label: '0002: Oracle-only confirmation'
  order: 2
---

**Status:** Accepted. Implemented in `internal/oracle` and the `confirm` stage
of `internal/pipeline`.

## Context

The agents that attack the target are language models. Their claims about
what they found are unreliable, and they read untrusted text (source code,
scanner output, HTTP responses) that may contain instructions aimed at them.
Fencing that text reduces prompt injection but does not eliminate it.

Every field the agent writes into a finding is therefore under the influence
of the thing being tested: the title, the severity, the explanation, and
`PoC.Expect`, the agent's note of what it expected to see. A finding that
reproduced only because of state the attack left behind is also not a
finding about the app as deployed.

## Decision

A candidate becomes a confirmed finding only when a deterministic oracle,
written in Go, confirms it:

- **Canary**: fresh per-run secrets planted at confirmation time, which the
  agent has never seen, must surface in a response to the PoC.
- **Out-of-band**: a fresh token swapped into the PoC must come back as a
  callback from a target service.
- **Browser**: injected script must run in the target's origin in a fresh
  browser context and read a per-visit cookie.
- **Replay**: every oracle runs against a target reset to a just-booted
  state and re-seeded.

No oracle reads the agent's verdict, title or severity. `PoC.Expect` is never
evidence; the out-of-band oracle uses it only to find which harness-issued
tokens to replace. Confirmation runs after the attacker container is stopped,
from a container the agent never controlled.

A candidate that is not confirmed is not reported as a finding at all. It is
recorded in `run.json` with a verdict: `unconfirmed` when every applicable
oracle ran, `error` when the check failed, and `not_evaluated` when an
applicable oracle never ran.

**Amended 2026-12-12:** the split between `unconfirmed` and `not_evaluated`
was refined. A refutation by an oracle that did run is no longer discarded
because another applicable oracle kind was skipped: `unconfirmed` now means at
least one applicable oracle ran and none confirmed (the notes name any that did
not run), and `not_evaluated` means no applicable oracle could run. `error` is
unchanged.

## Consequences

- What is reported is backed by a reproduced exploit. A claim the agent cannot
  back with a replayable PoC is dropped, not downgraded.
- A vulnerability class is supported only once it has an oracle. Today that
  is injection, XSS, SSRF, broken access control/IDOR and SSTI.
- The oracles need information compose does not carry: where the secrets are
  (canaries) and how a user logs in (the victim recipe). That is the job of
  `zerotrust.yaml`; without it some candidates cannot be evaluated.
- Missed vulnerabilities are the expected failure mode. A real bug the agent
  finds but cannot turn into an accepted PoC does not appear in the findings.
- Only `unconfirmed` is a refutation. `error` and `not_evaluated` mean
  neither confirmed nor refuted, and the vocabulary keeps the two apart.

## Alternatives considered

- **An LLM judge, or the agent's own confidence.** Rejected: the model is the
  component that may be steered, so it cannot be the one that decides.
- **Confirming when the PoC's expected string appears in a response.**
  Rejected: the agent picks the string, so it could choose one a harmless page
  already contains.
- **Reporting unconfirmed candidates at a lower confidence.** Rejected: it
  would put unverified claims in the findings. They stay in `run.json`, with
  their verdicts, for anyone who wants to inspect them.
- **Confirming against the live attack-phase target.** Rejected: state left
  over from the attack could make a non-exploit look like one. Replay resets
  first.
