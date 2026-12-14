# events.jsonl fixtures — SYNTHETIC

Every file here is **synthetic fixture data, hand-written for tests**. None of
it was recorded from a real `zerotrust run`. Token counts, LLM call counts,
USD figures, budgets, durations, timestamps, run IDs, canary values and HTTP
responses are invented to look plausible; they are **not measurements** and
must never be quoted as performance, cost or accuracy figures.

The files follow the events contract v1 (`runs/<id>/events.jsonl`: one JSON
`Event` per line, in `seq` order). They drive the reader tests here and the
TUI / plain-renderer / HTML-report golden tests built on top of this package.

| File | What it models |
|------|----------------|
| `vulnapp-full.jsonl` | A full run against `testdata/vulnapp`: all seven stages, the planner and the five exploit specialists, typed tools, budget ticks, seven candidates. Verdicts cover every value: four `confirmed` (SQLi `/items`, reflected XSS `/reflect`, IDOR `/api/notes/<id>`, SSTI `/render`), one `unconfirmed` (the `/search` decoy), one `error` (stored XSS: the victim session check failed) and one `not_evaluated` (SSRF: the OOB sink went down when the attacker was stopped). Confirm ends `partial`. |
| `partial-failed.jsonl` | A degraded run: recon `partial` with two gaps, oracle `partial` (victim login), a tool transport failure (no `http_status`), the attack stopped `partial` on the USD budget, and confirm `failed` because the attacker could not be stopped, so the one candidate gets verdict `error`. |
| `adversarial.jsonl` | Untrusted fields (`route`, `title`, `detail`, `tool`) carrying terminal-escape injection (CSI clear screen, OSC 0 title, OSC 8 hyperlink spoof, OSC 52 clipboard write, DCS/APC/PM/SOS strings, 8-bit C1, bidi overrides and isolates, lone CR overwrite, BEL, BS, NUL, DEL, Unicode tag characters, U+2028), HTML/Markdown/template injection, a prompt-injection comment, a lone-surrogate JSON escape, a title that claims `[CONFIRMED]` on an unconfirmed candidate, and a near-2 KiB detail. |
| `stalled-agent.jsonl` | The shape of a local-model run that hit the attack wall-clock timeout: the planner and three sequential specialists, the last of which (`exploit-ssrf-2`) is invoked and then sends no event until the attack stage ends `partial` about 47 minutes later. Two candidates, one with a route (`/items`) and one without; both `unconfirmed`, with no `oracle` field and the per-oracle results only in the free-text `detail`, as the engine writes them. `../../tui/testdata/stalled-run/` holds a matching `run.json` and a `proxy.jsonl`, synthetic too. |
| `truncated.jsonl` | The first twelve lines of `vulnapp-full.jsonl` plus half of the thirteenth, as left by an interrupted writer. |

Invisible and control characters are stored as JSON `\u` escapes, never as
literal bytes, so the files are plain text and review safely in a terminal.
