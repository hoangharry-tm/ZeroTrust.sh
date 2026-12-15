---
title: Authorised use
description: What ZeroTrust.sh may be pointed at, what a run does on your machine, and who is responsible for it.
---

ZeroTrust.sh is an offensive security tool. Run it only against software you
own or have explicit written permission to test. It builds and runs the
target's code on your machine inside a container sandbox, and its agents
attack that running copy. Do not point it at code you do not trust to run on
your hardware, and do not use it to attack systems you do not control. The
sandbox is container-level isolation, not a virtual machine; see the
[limitations](/docs/limitations/). You are responsible for complying with the
law and with any agreements that apply to the software you test. The project
and its contributors accept no liability for misuse.

## What this means in practice

- **A run executes the target's code.** The target's Dockerfiles and compose
  file are built and started on your host's Docker engine. Image builds keep
  network access, so a hostile Dockerfile can reach the internet while the
  image is built. Only the running app is isolated. See
  [Sandbox and threat model](/docs/sandbox/).
- **The attack is real.** The agents send exploit traffic to the running copy
  and the oracles replay it against a reset one. The copy is yours, in a
  sandbox, but the exploits are genuine, and any data the target holds is
  exposed to them. Use test data.
- **It needs the source tree and a compose file.** ZeroTrust.sh builds and
  boots the app itself, so it cannot be pointed at a deployed site, and
  there is no mode that attacks a remote host.
- **Permission has to cover the software, not just the machine.** If the
  software you test is third-party or open source, check its licence, any
  agreement that governs testing it, and your organisation's or client's
  rules before you run it.
- **Isolation is not a guarantee.** A container escape through the kernel or
  the container runtime is out of scope for the sandbox. If the target code
  is not something you would run on this machine, do not run it here; use a
  dedicated machine or VM as the Docker host.

If you find a way for the sandbox to fail to contain a target, report it
through the [security policy](/security/).
