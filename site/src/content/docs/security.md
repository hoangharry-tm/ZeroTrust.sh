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
This is the only channel. There is no email address for security reports.
Response is best effort, with an initial response targeted within 14
days; the project has one maintainer.
:::

If you found the problem with an AI tool, say so and include a reproduction
you ran yourself against a stated commit. Unverified reports are closed; see
[AI-assisted contributions](/contributing/#ai-assisted-contributions).

Include what you can: the affected commit or version, the host platform and
Docker engine, a target and `zerotrust.yaml` that reproduce the problem, and
what you observed. If the problem involves run output, redact `proxy.jsonl`
before sharing it: it contains that run's victim credentials and session.

## Supported versions

ZeroTrust.sh is pre-1.0 (releases are tagged v0.x). The latest release and
the head of the default branch are supported; older releases are not
patched. If there is no release yet, report against the head of the default
branch.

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

This policy covers ZeroTrust.sh itself, not the applications you scan with
it. For what you may point the tool at, see
[Authorised use](/authorised-use/).
