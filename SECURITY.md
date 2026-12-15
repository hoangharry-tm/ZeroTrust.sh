# Security policy

ZeroTrust.sh boots code you did not write and lets an LLM agent attack it. The
isolation around that, and the rule that only an oracle can confirm a finding,
are the parts of the project that most need outside scrutiny. Reports about
them are welcome.

## Supported versions

ZeroTrust.sh is pre-1.0 (releases are tagged v0.x). The latest release and
the head of the default branch are supported; older releases are not
patched. If there is no release yet, report against the head of the default
branch.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security**
tab and choose **Report a vulnerability**. That keeps the report private
between you and the maintainer until a fix is published.

This is the only channel. There is no email address for security reports, and
the details of a vulnerability must never go in a public issue, discussion or
pull request.

A useful report includes:

- the commit or release you tested;
- the OS, Docker Engine version and compose plugin version;
- the steps or a minimal target (source tree and compose file) that
  reproduces the problem;
- what you expected to stop you, and what happened instead.

Do not attach `runs/<id>/proxy.jsonl` to a public issue or discussion. It
records every request and response that crossed the sandbox proxy, including
the victim account's per-run password and session cookie, the canary values
and whatever data the target returned. If it matters to the report, send the
relevant lines through the private report and redact anything you would not
want published.

If you found the problem with an AI tool, say so in the report, and include a
reproduction you ran yourself against a stated commit. Reports without one
are closed; this is the project's own "no exploit, no report" rule (see
[AI-assisted contributions](CONTRIBUTING.md#ai-assisted-contributions)).

## Scope

In scope:

- **Sandbox escape or isolation failure.** Network egress from the attacker
  or target containers (internet, DNS, cloud metadata, the host), a path from
  a container to the host filesystem or host processes, a compose file that
  survives the safety rewrite with privileges or mounts it should have lost,
  or the Docker socket becoming reachable from any container the run creates.
- **LLM key leakage.** Provider credentials reaching the sandbox, a container's
  environment, the agent's context, or any file under `runs/`.
- **Oracle confirmation bypass.** A finding reported as confirmed without its
  oracle having confirmed it against a reset target, or an oracle that can be
  satisfied by values the agent wrote rather than by the exploit working.
- **Prompt injection that changes verdicts.** Text in a target's source code,
  scanner output or HTTP responses that makes a finding appear confirmed,
  hides a confirmed finding, or changes a stage's recorded status.
- **Injection into the run output.** Target-controlled content that is
  rendered as markup or script in a generated report, or that writes terminal
  escape sequences to the operator's terminal.

Out of scope:

- The deliberately vulnerable fixtures under `testdata/vulnapp`. Their bugs
  are the point.
- Vulnerabilities in the third-party scanners (opengrep, ast-grep,
  osv-scanner, gitleaks) or in Docker itself. Report those to their projects.
  If ZeroTrust.sh uses one of them in a way that turns its bug into one of the
  in-scope problems above, that part is in scope.
- Findings ZeroTrust.sh reports about the application you pointed it at.
  Those belong to that application's owner.
- Gaps already listed in the README's limitations, such as network access
  during image builds and container-level rather than VM-level isolation,
  unless you have found a way to make them worse than described.

## What to expect

This project is maintained by one person, so response is best effort. The
target is an initial response within 14 days. You should get an
acknowledgement, then a judgement on whether the report is in scope, then a
fix or an explanation of why there will not be one. Fixes are credited to the
reporter in the release notes or commit message unless you ask otherwise.

## Safe harbour

Good-faith security research on ZeroTrust.sh is welcome. If you test against
your own installation, avoid harming systems and data that are not yours, give
the maintainer reasonable time to fix a problem before disclosing it, and
follow this policy, the maintainer will not take or support legal action
against you for that research.
This covers ZeroTrust.sh itself only; it grants no permission to test anyone
else's systems, including applications you scan with it.
