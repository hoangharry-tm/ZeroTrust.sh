---
title: zerotrust.yaml
description: Reference for the harness spec, the optional file that tells the oracles where the app's secrets are and how its users log in, and which services may re-gain capabilities.
---

Compose describes how to boot an app, not where its secrets are or how a user
logs in. The harness spec, `zerotrust.yaml`, fills that in. It is optional.

No secrets live in the file. Canary tokens and the victim password are minted
fresh for every run.

## Where it is read from

- `zerotrust.yaml` at the root of the target's source tree, if present. A
  missing default file is not an error: the run has no canaries and an
  anonymous victim.
- Or the path given with `run --harness PATH`. A file named this way must
  exist and parse.

Parsing is strict. An unknown key is an error, so a typo, or a field from a
newer version, fails the run instead of being ignored. A file that holds no
YAML document (empty, or only comments) is also an error.

## Complete example

```yaml
entry:                 # the HTTP entrypoint (--entry-service/--entry-port override)
  service: web
  port: 5000
canaries:              # per-run secrets for the canary oracle
  - service: web
    file: /srv/flag.txt                 # token written as the file's sole contents
  - service: web
    command: [python, /app/zt_seed.py, secret]   # token on stdin; must upsert
    where: "row in table secrets"       # note shown to the agent
victim:                # the browser oracle's victim account
  username: victim
  seed:                                 # optional; password on stdin; must upsert
    service: web
    command: [python, /app/zt_seed.py, victim]
  login:                                # {{username}} / {{password}} substituted
    method: POST
    path: /login
    headers: {Content-Type: application/x-www-form-urlencoded}
    body: "username={{username}}&password={{password}}"
  check: {method: GET, path: /inbox}    # optional; must answer 2xx (no redirect) once logged in
services:              # optional per-service hardening opt-in
  - name: db
    add_capabilities: [SETGID, SETUID, CHOWN, DAC_OVERRIDE, FOWNER]
```

`testdata/vulnapp/zerotrust.yaml` in the repository is a working example
against the bundled test app.

## `entry`

The target's HTTP entrypoint: the compose service and container port the
logging proxy forwards to.

| key | type | meaning |
| --- | --- | --- |
| `service` | string | compose service name |
| `port` | integer | container port |

The `--entry-service` and `--entry-port` flags override these. With neither
set, the sandbox uses the single service that publishes ports, and that
service's first published (else exposed) container port.

## `canaries`

A list of per-run secrets for the [canary oracle](/docs/oracles/#canary).
Each entry needs a `service` and exactly one of `file` or `command`.

| key | type | meaning |
| --- | --- | --- |
| `service` | string | required; the compose service to plant the canary in |
| `file` | string | path inside the container; the token is written as the file's sole contents |
| `command` | list of strings | argv run inside the container; the token arrives on stdin |
| `where` | string | optional note shown to the agent describing where the secret lives; defaults to a description of the command |

Canaries are planted again after every reset and at confirmation time, with
fresh tokens. A seed command must therefore overwrite (upsert), not append.

Without any canaries the canary oracle is not wired, candidates that no
other oracle can check are `not_evaluated`, and the `oracle` stage is partial.

## `victim`

The account the [browser oracle](/docs/oracles/#browser-xss) logs in as
before each visit. Without a `victim` section, the victim browses
anonymously.

| key | type | meaning |
| --- | --- | --- |
| `username` | string | letters, digits and `._@-` only |
| `seed` | object | optional; `service` and `command` that create or update the account |
| `login` | request | the login request |
| `check` | request | optional; a request that must answer 2xx once logged in |

A **request** has `method` (default `GET`), `path` (resolved against the
target's base URL), `headers` (a map of strings) and `body` (a string).

### Seed

The harness generates a random password for each run and writes it to the
seed command's stdin as its exact bytes, with no trailing newline.
`{{username}}` in the command's argv is replaced; `{{password}}` there is
rejected. Like canary commands, the seed re-runs after every reset, so it
must upsert.

### Login

`{{username}}` and `{{password}}` are substituted literally into the login
request. `{{password}}` may appear only in the body or in header values,
never in the path, which transport errors would repeat, and never in the
`check` request. Login and seed errors
are redacted before they can reach the agent.

A login that cannot be sent, answers outside 2xx/3xx, or sets no cookie is a
harness misconfiguration: it is reported as an error, not as an `unconfirmed`
verdict.

### Check

With a `check`, the oracle sends the check request with the login's cookies
and requires an exact 2xx; a redirect fails. This catches a failed login that
still redirects and sets a flash cookie. A failed check is also an error.

If the check's response changes the cookies it was sent (rotates, deletes,
empties or adds one), the oracle sends the check again with the changed
cookies, and that request must answer 2xx too. The cookies installed in the
victim's browser for the check URL are the ones the last successful check was
sent. Login cookies on paths outside the check URL are installed as the
login set them, unverified.

Without a `check`, the oracle accepts any login that answers 2xx/3xx and sets
a cookie, so it cannot tell a working session from a login page that sets a
tracking cookie. The run records "victim login unverified" and the `oracle`
stage is partial.

:::caution
The login request and its response cross the logging proxy, so
`proxy.jsonl` holds the victim's per-run password and session cookie. See
[Run output](/docs/reports/#proxyjsonl).
:::

## `services`

The one setting that weakens the sandbox's default hardening, and only for
the services it names. By default every target container runs with
`cap_drop: ALL` and `no-new-privileges`. Some stock images (database and web
server images, typically) start their entrypoint as root, change the
ownership of a data directory, and then drop to a service user; under that
default they exit at boot. An entry here lets such a service re-gain the
capabilities it needs.

| key | type | meaning |
| --- | --- | --- |
| `name` | string | required; a compose service (or job) of the target |
| `add_capabilities` | list of strings | required, non-empty; capabilities to re-grant, with or without the `CAP_` prefix, in any letter case |

Only these capabilities are accepted: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
`FSETID`, `KILL`, `NET_BIND_SERVICE`, `SETGID` and `SETUID`. Any other, such
as `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN` or `SYS_PTRACE`, fails the run, as do
a name that is not one of the target's services, a service listed twice, and
an empty list.

A service named here also runs without `no-new-privileges`. Nothing else
about it changes: it stays on the internal target network with no published
ports, no host or socket mounts, and its memory and process limits. The
runtime policy checks the created container against the same allowlist
before it starts, independently of the rewrite. Every grant is listed in
`run.json` (`capability_opt_ins`) and in `report.md`. See
[Sandbox](/docs/sandbox/#compose-is-rewritten-not-trusted).
