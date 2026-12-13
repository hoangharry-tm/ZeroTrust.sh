---
title: Oracles
description: The deterministic checks that decide whether a candidate is confirmed, what each can confirm, and what it cannot.
---

An oracle is Go code that decides whether a proof of concept actually worked.
None of them takes the model's word for anything: the agent's title,
severity, explanation and `PoC.Expect` field (its note of what it expected to
see) are never evidence. Each oracle confirms only on a signal the agent could
not have produced without exploiting the target.

At oracle level a verdict is only `confirmed` or `unconfirmed`. The pipeline
adds `error` and `not_evaluated` for candidates whose check failed or never
ran; see [Verdicts](/docs/concepts/#verdicts).

## Which oracle checks which class

During `confirm`, the pipeline tries the oracles of the candidate's class in
order until one confirms. Every one of them is wrapped in the replay oracle.

| class | oracles |
| --- | --- |
| injection | canary, out-of-band |
| XSS | browser |
| SSRF | out-of-band |
| broken access control / IDOR | canary |
| SSTI | canary, out-of-band |

## Canary

Used for injection, IDOR and SSTI.

The harness plants random per-run secrets in the target: a file, a database
row, another user's object. Where they go is declared in the `canaries`
section of [zerotrust.yaml](/docs/configuration/#canaries); compose cannot
say where an app keeps its secrets. At confirmation the oracle plants fresh
values the agent has never seen, replays the PoC, and confirms only if one of
them surfaces in a response.

A guard also refuses a value that was sent in the PoC's own requests,
literally or under an encoding an app commonly undoes before echoing it back
(case changes, percent encoding, base64 and base64url including JWT segments,
HTML entities, JSON and JavaScript string escapes). That guard is a backstop:
an agent can always invent an encoding it does not undo, which is why the
oracle relies on confirm-time values the agent cannot know.

**Can confirm:** that the PoC reads data it should not be able to read, from a
location the harness spec declared.

**Cannot confirm:**

- Anything without declared canaries. With no `canaries` section the canary
  oracle is not wired, candidates that no other oracle can check are
  `not_evaluated`, and the `oracle` stage is partial.
- Exfiltration of data the harness did not plant, even if the PoC clearly
  reaches it.
- Effects that do not surface in an HTTP response (blind injection needs the
  out-of-band oracle).

Seed commands re-run after every reset and at confirmation with fresh tokens,
so they must overwrite, not append.

## Out-of-band

Used for SSRF, blind injection and SSTI.

The agent asks the harness for a token and embeds it in a URL the target
should fetch. At confirmation the oracle swaps every listener-issued token the
PoC carries for a fresh one, replays, and confirms only if a target service
calls the sink back with it. The agent should list the tokens it embedded in
`PoC.Expect`; that is the only use any oracle makes of that field.

The callback sink, `zt-oob`, sits on the target network, where nothing but
target services can reach it, so a recorded callback was made by the target.

**Can confirm:** that the target made an HTTP request to an address the PoC
chose.

**Cannot confirm:**

- DNS callbacks. Only HTTP callbacks are supported.
- Anything about the callback's body: the sink records the request line and
  Host only.
- Any candidate after the sink has died. If the sink is down when the
  attacker is stopped, confirmation continues without the out-of-band oracle,
  candidates that no other oracle could check are `not_evaluated`, and the
  stage is partial.

## Browser (XSS)

Used for reflected and stored XSS.

A headless Chrome inside the sandbox (`zt-oracle`) loads the victim page in a
fresh browser context. If the harness spec declares a
[victim account](/docs/configuration/#victim), the oracle creates it with a
per-run password and logs in itself before each visit; otherwise the victim
browses anonymously. The agent never supplies the victim's cookies or
headers: every header of the PoC's victim request is dropped, and the page is
loaded with a plain GET.

Every visit sets a fresh, script-readable `zt_canary` cookie. The oracle
confirms only when both hold:

- the probe fired from the target's origin, so injected script ran there; and
- the probe's payload carried that visit's `zt_canary` value, so the script
  read the victim's cookie jar.

The second condition rules out reflection that never executes, and the app's
own code calling the probe (a same-origin JSONP endpoint with a
caller-chosen callback name can do that, but it cannot know the per-visit
cookie). XSS payloads must therefore pass `document.cookie` to the probe.

**Can confirm:** script execution in the target's origin with access to the
victim's cookies.

**Cannot confirm:**

- Stored XSS that is only reachable behind a login, without a victim recipe
  in the harness spec.
- Payloads that run but never read `document.cookie`, such as an alert box or
  a DOM change on its own.
- A victim login it cannot verify. A login that fails, answers outside
  2xx/3xx or sets no cookie is a harness error, not an `unconfirmed`
  verdict. Without a `check` request the login is unverified and the
  `oracle` stage is partial.

Chrome runs with `--no-sandbox` inside `zt-oracle`; see
[Sandbox](/docs/sandbox/#what-is-not-isolated).

## Replay

Replay has no detection logic of its own. It wraps each of the oracles above:
before confirming, the target is reset to a just-booted state and every
oracle's state is re-seeded, then the inner oracle decides. Each confirmation
resets the target once and re-seeds each oracle once.

**Can confirm:** nothing on its own. It guarantees that a confirmation does
not depend on state left over from the attack, such as data the agent
planted earlier or a session it opened.

**Cannot confirm:** anything the inner oracle cannot. It never reads
`PoC.Expect`: confirming on "this string appeared in a response" would let
the agent pick any string a harmless page already contains.

## Where confirmation runs

Confirmation is isolated from the agent:

- The attacker container is stopped before the `confirm` stage, so nothing
  the agent left running there survives into confirmation.
- `zt-oracle`, which holds the victim browser, is destroyed and recreated,
  and passes its egress checks again, before confirmation and before every
  candidate. Until that succeeds the oracle path refuses to run.
- Oracle traffic originates from `zt-oracle`, which the agent never controls.
