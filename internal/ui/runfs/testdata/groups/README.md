# Candidate-group fixtures — SYNTHETIC

Hand-built run directories for the candidate-grouping tests in `runfs`,
`tui`, `plain` and `htmlreport` (runfs.CandidateGroupID, runfs.Groups). None
was produced by a real `zerotrust run`. Every ID, title, timestamp, route,
oracle detail and count in them is invented, and none of it may be quoted as
a performance, cost or accuracy figure.

| Directory  | What it covers |
|------------|----------------|
| `mixed`    | a group of three (interleaved), a pair that stays two rows, the same route under two classes, routes that differ only by query, encoding or case, a method that differs, confirmed candidates with no route, unconfirmed repeats |
| `hostile`  | routes and classes with escape sequences, a bidi control, trailing whitespace and over-cap length (never grouped), and a clean class and route made of HTML markup and a placeholder (grouped, and must render inert) |
| `many`     | 55 confirmed candidates whose route only the PoC request gives, and one more |
| `noevents` | `run.json` and `pocs/` only, no `events.jsonl` |
| `none`     | one confirmed candidate and three unconfirmed repeats: nothing groups |

Strings that carry control or bidi characters are stored as JSON `\u`
escapes; the files hold no raw control bytes.
