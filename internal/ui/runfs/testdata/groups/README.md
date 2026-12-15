# Candidate-group fixtures — SYNTHETIC

Hand-built run directories for the candidate-grouping tests in `runfs`,
`tui`, `plain`, `htmlreport` and `cmd/zerotrust` (runfs.CandidateGroupID,
runfs.Groups, and `view` with no `events.jsonl`). None
was produced by a real `zerotrust run`. Every ID, title, timestamp, route,
oracle detail and count in them is invented, and none of it may be quoted as
a performance, cost or accuracy figure.

| Directory  | What it covers |
|------------|----------------|
| `mixed`    | routes as models record them, keyed as the benchmark scorer keys them: a payload in the query, case, a trailing slash and a leading method word (one `/items` group of four); a mislabelled class taken from the route, on the group's first member (`/reflect`); a capitalised class on a group's first member (`/a%20b`); a decoy route (`/search`); `/api/notes/1`, `/2`, `/3/` as `/api/notes/{id}`; routes that differ only by encoding case; no route and no path in the title (keyed on the title); a pair that stays two rows; unconfirmed repeats. One candidate's event route differs from its `run.json` route, so its group forms only from `run.json` |
| `hostile`  | routes, classes and titles with escape sequences, a bidi control, whitespace at an end and over-cap length (never grouped, and counted in the views' note on them), and a clean class and route made of HTML markup (grouped, and must render inert) |
| `many`     | 55 confirmed candidates with no route, whose title names one, and one more on another route, with a method word in it |
| `noevents` | `run.json` and `pocs/` only, no `events.jsonl`; the manifest's stages and times and the usage and budget are what the views show instead |
| `none`     | one confirmed candidate and three unconfirmed repeats: nothing groups |

Strings that carry control or bidi characters are stored as JSON `\u`
escapes; the files hold no raw control bytes.
