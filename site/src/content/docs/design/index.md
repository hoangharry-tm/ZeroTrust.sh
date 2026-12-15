---
title: Design decisions
description: Architecture decision records for ZeroTrust.sh, describing the decisions the current code embodies and the alternatives considered.
---

These records describe decisions the current `v2` code embodies: what
problem each one answers, what was decided, what it costs, and what else was
on the table. They are written from the code and the design contract in
[`docs/design/interfaces.md`](https://github.com/hoangharry-tm/ZeroTrust.sh/blob/HEAD/docs/design/interfaces.md).

A record is changed by adding a new one that supersedes or amends it, not
by editing its decision. The older record's status then points to the newer
one.

| record | status |
| --- | --- |
| [ADR 0001: Three internal networks bridged by a logging proxy](/design/adr/0001-three-network-sandbox/) | Accepted |
| [ADR 0002: Only deterministic oracles confirm findings](/design/adr/0002-oracle-only-confirmation/) | Accepted; amended by ADR 0004 |
| [ADR 0003: Provider-agnostic LLM access, keys outside the sandbox](/design/adr/0003-provider-agnostic-llm/) | Accepted |
| [ADR 0004: Split the unconfirmed verdict](/design/adr/0004-split-unconfirmed-verdict/) | Accepted |
