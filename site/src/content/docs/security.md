---
title: Security
description: How to report a vulnerability in ZeroTrust.sh itself, what is in scope, and what is not.
---

This page is about vulnerabilities in ZeroTrust.sh itself. For what the tool
isolates and what it does not, see
[Sandbox and threat model](/docs/sandbox/).

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting on the
[repository](https://github.com/hoangharry-tm/ZeroTrust.sh/security). Do not
put the details of a security problem in a public issue.

:::note
Private vulnerability reporting will be enabled when the repository goes
public. Until then, open an ordinary issue that asks for a private contact,
and leave every detail of the problem out of it.
:::

Include what you can: the affected commit or version, the host platform and
Docker engine, a target and `zerotrust.yaml` that reproduce the problem, and
what you observed. If the problem involves run output, redact `proxy.jsonl`
before sharing it: it contains that run's victim credentials and session.

## In scope

- Any way for target code, or an agent steered by it, to reach the network,
  the host, cloud metadata or the operator's environment from inside a
  running sandbox.
- Any way to make an oracle confirm a finding without a working exploit, or
  to make the agent's own fields count as evidence.
- Any way for an LLM credential to reach the sandbox or the run output.
- Any way for a target's compose file, `.env` or harness spec to get around
  the safety rewrite or the runtime policy, or to make zerotrust execute a
  binary from the target's source tree.
- Escaping the fencing around untrusted text in a way that changes what the
  pipeline does, as opposed to what the model says.

## Out of scope

These are documented limitations, not vulnerabilities:

- Network access during image builds.
- Container escapes through the kernel or the container runtime.
- A compromised victim Chrome affecting other pages within the same phase.
- Secrets present in `proxy.jsonl` (see [Run output](/docs/reports/)).
- Missed vulnerabilities, or a model following injected instructions without
  any effect on what is confirmed or where traffic can go.

The full list is on the [Limitations](/docs/limitations/) page.
