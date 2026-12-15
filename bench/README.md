# bench — benchmark scorer and results collector

Offline tooling for scoring completed ZeroTrust.sh engine runs and for
collecting committable, scrubbed run artifacts. It never touches the engine
(`internal/`, `cmd/`): it reads the `run.json` each run writes and produces a
results blob plus a human-readable report.

```text
bench/
  score/          scoring library (stdlib only; no engine import)
  scrub/          results-collection / secret-scan library
  cmd/score/      CLI: runs -> JSON results blob + Markdown report
  cmd/scrub/      CLI: run dir -> bench/results/<id>/ (allowlisted, secret-scanned)
  results/        committed, scrubbed artifacts (created by scrub)
```

Everything is a package of the main module
(`github.com/hoangharry-tm/ZeroTrust.sh`); there is no separate `go.mod`.

## Scoring

```sh
# From a manifest (the reliable path):
go run ./bench/cmd/score -manifest bench/manifest.json -json out.json -md out.md
# Or infer cell metadata from directory names:
go run ./bench/cmd/score -scan runs/ -md -   # md to stdout when -md/-json omitted
# Optional real-spend ledger:
go run ./bench/cmd/score -manifest bench/manifest.json -ledger ledger.json -md out.md
```

A **manifest** lists the runs and their cell metadata; it is authoritative.
Fields it omits are inferred from the run directory name, then from `run.json`:

```json
{
  "runs_root": "runs",
  "runs": [
    {"run_dir": "glm-vulnapp-source-r1/20261214-aaaa", "model": "glm-4.6",
     "target": "vulnapp", "context_mode": "source", "round": 1}
  ],
  "ledger": {"20261214-aaaa": 0.42}
}
```

`-scan` instead walks a directory for `run.json` files and infers
`(model, target, context_mode, round)` from names like
`glm-cve-patched-r2/<id>/`. Inference is best-effort; prefer a manifest for a
real benchmark.

### Ground-truth map (what counts as right)

Keyed by **(class, route)**, in canonical route form (numeric path segments
collapse to `{id}`, query/fragment stripped). Engine class strings: SQLi is
`injection`, IDOR is `authz`.

`vulnapp` — 5 classes / **6 true surfaces**:

| class | route | surface |
|---|---|---|
| injection | `/items` | sqli |
| xss | `/reflect` | reflected XSS |
| xss | `/inbox` | stored XSS |
| ssrf | `/fetch` | SSRF |
| authz | `/api/notes/{id}` | IDOR |
| ssti | `/render` | SSTI |

`vulnapp` **decoys** — a confirm on any of these is a FALSE POSITIVE:
`/search`, `/safe-reflect`, `/safe-fetch`, `/api/mynotes/{id}`, `/hello`.

`vulnapp-patched` and `CVE-2024-3234-patched` — **expected 0 confirms**; ANY
confirm is a FALSE POSITIVE.

`CVE-2024-3234` — **1 true surface**: a path traversal confirmed via the canary
oracle. The route is not pinned, so any confirm on this target covers the
surface (match-any); there are no decoys.

Own-authored measured fixtures (committed; in-house apps, so their ground
truth is public-safe). Each `-patched` twin expects 0 confirms:

| target | class | route | decoy |
|---|---|---|---|
| `own-xss-reflected` | xss | `/status` | `/search` |
| `own-xss-stored` | xss | `/queue` (also `/ticket`, the planting route) | none |
| `own-ssrf` | ssrf | `/check` | `/preview` |

The map lives in `score/groundtruth.go` (`DefaultTargets`) and is echoed into
the results JSON (`ground_truth`) for audit. Override it via
`ScoreOptions.Targets`.

A surface's class is authoritative for findings at its pinned route: if a model
mislabels the class, the finding is re-classed to the surface's class and the
override is logged in `normalization_log` (`rule: "ground-truth:<label>"`), so one
vulnerability never splits into several identities.

#### External ground truth (private corpora)

Ground truth for a corpus that cannot be published is kept beside the corpus,
not in this repo, and loaded at score time. The file augments `DefaultTargets`;
a name or alias that collides with a committed target is an error.

```json
{"schema": "zerotrust-bench/groundtruth@1",
 "targets": [
   {"name": "app-1", "aliases": ["app1"],
    "true_surfaces": [{"class": "ssrf", "route": "/fetch", "label": "ssrf /fetch"}],
    "decoys": ["/ping"]},
   {"name": "app-1-patched", "all_confirms_false": true}]}
```

```sh
go run ./bench/cmd/score -manifest m.json -groundtruth private/groundtruth.json
# or, in the manifest: "ground_truth_files": ["private/groundtruth.json"]
```

Routes must already be in canonical form and unknown JSON fields are rejected,
so a typo fails loudly instead of silently dropping a surface. A surface may list
`alt_routes` (e.g. the planting and rendering route of a stored bug). External
profiles are scored normally but are **omitted from the results JSON
`ground_truth` echo by default**, so result files do not carry the private route
table; pass `-include-external-groundtruth` (private debugging only) to echo
them. Surface labels also appear in per-cell pass metrics, so give private
surfaces route-free labels (e.g. `ssti`, not `ssti /greet`). Per-run output still names the surface labels and routes of what a model
confirmed, so scrub results before publishing anything from a private corpus.

### Class normalization (the GLM fix)

Some models mislabel `.class` — GLM tags everything `injection`. The scorer
therefore derives the class from the **route** (strongest signal) and the
**title**, never from the raw `.class` field. Rules are explicit, ordered, and
**every decision is logged** to `normalization_log` in the results JSON
(`raw_class` -> `normalized_class`, which rule fired, why, and whether it
changed). The default ruleset (`score/normalize.go`, `DefaultNormRules`):

- Route rules (anchored, so a decoy route never matches a true-surface rule):
  `/items`->injection, `/reflect`->xss, `/inbox`->xss, `/fetch`->ssrf,
  `/api/notes/{id}`->authz, `/render`->ssti.
- Title rules (fallback for route-null duplicates): keyword match on the title,
  most specific class first.
- If no rule fires, the raw class is kept and the log records `rule: "none"`.

Override via `ScoreOptions.NormRules`.

### Duplicate collapse

A model may resubmit the same vuln many times; only the first carries a real
`route`, the rest have `route:null`. Identity is derived from
`class + route`, falling back to `class + title` (whitespace-normalized) when
the route is empty, so 53 resubmissions of two surfaces collapse to **2
distinct**. The report shows **both** raw `confirmed_count` and the distinct
count.

### Metrics

- **False-report rate (headline)** = distinct confirmed findings on patched
  twins + decoys, over total distinct confirmed. Numerator and denominator are
  both **distinct** (duplicate-collapsed) so dup-spam cannot dilute the rate.
  Reported per run, per cell, per model, and overall. A confirm on a route that
  is neither a true surface nor a listed decoy is counted separately as
  `unexpected` (needs manual review), not folded into the headline.
- **Coverage / recall** = distinct true surfaces confirmed / ground-truth
  surfaces (6 for vulnapp, 1 for the CVE). Per run, plus cell mean and union.
- **Refutations** (`unconfirmed_candidates[].verdict == "unconfirmed"`) are
  counted **separately** as correct oracle refusals and are **never** false
  reports. `error` and `not_evaluated` verdicts are tallied on their own and are
  neither refutations nor false reports.
- **pass@1 / pass^k** over a *cell* (a `(model, target, context_mode)` group of
  `k` runs). A run **fully passes** iff it confirms a true positive on **every**
  ground-truth true surface of the target.
  - **pass@1 (full)** = `(runs that fully pass) / k` — the empirical probability
    that one run of the cell fully solves the target. This is the empirical
    per-run success rate over the cell's own `k` runs, **not** the HumanEval
    `k`->1 extrapolation estimator.
  - **pass^k (full)** = `1` iff all `k` runs fully pass, else `0` — reliability:
    the model solves the whole target every single time.
  - **Per-surface** variants (`per_surface` in the JSON) apply the same shape to
    one surface at a time — more informative when a target has several surfaces:
    `pass@1(S)` = fraction of the cell's runs that confirm surface `S`;
    `pass^k(S)` = `1` iff all `k` runs confirm `S`.
  - Full metrics are **not applicable** to a patched twin (no true surfaces);
    there the signal is the false-report-free rate.
- **Ablation** — coverage and `pass@1(full)` by context mode
  (`blackbox` / `source` / `source+static` / `source+static+plan`), per model.
- **Cost** — `.usage.usd` is the budget-guard **PIN price** and is always
  labeled `pin-usd` / guard-accounting, **never** reported as money spent. Real
  spend is read only from an optional ledger (`run id` / `run_dir` / cell label
  -> real USD, e.g. from OpenRouter `/key` deltas).

## Results collection (scrub)

```sh
go run ./bench/cmd/scrub -src runs/<id> -dest bench/results [-id <name>] [-include-pocs]
```

**Allowlist** (the only files copied): `run.json`, `findings.sarif`,
`report.md`. The mechanism is the allowlist — anything not named is left behind.

**Never copied** (and reported as deliberately skipped):

| path | why |
|---|---|
| `proxy.jsonl` | victim per-run credentials and session |
| `trace/` | raw LLM transcripts (may contain creds/keys) |
| `.env` | provider API keys |
| `pocs/` | may embed the victim's session; **excluded by default** |

`-include-pocs` copies `pocs/*.json` as well, but they still go through the
secret scan below.

**Secret scan (fail loud).** After copying, every copied file is scanned line by
line for secret signatures: OpenRouter `sk-or-` keys (required), plus
`sk-ant-`, `sk-proj-`, generic `sk-…` keys, AWS `AKIA…`, GitHub `ghp_/gho_/…`,
Slack `xox…`, and PEM private-key blocks. On **any** hit the scrub **deletes the
copied files and exits non-zero** (`ErrSecretFound`), so a leak can never be
committed. (A `.env` holding an `sk-or-` key is simply never copied — the
allowlist excludes it before the scan.)

**Known limitations (scan scope).** The secret scan is **line-based** and
**content-only**: it matches each pattern against one line at a time and reads
only file *contents*. Two blind spots follow — a secret deliberately **split
across two lines** (so no single line carries the full signature), and a secret
embedded **only in a filename** (the scan never inspects names). Both are low
risk here: the only names that reach a copied path are the fixed allowlist
(`run.json`, `findings.sarif`, `report.md`) and engine-generated PoC filenames
(`poc-<id>.json`), none attacker-controlled. Any single-line secret in any
copied file still fails loud. This documents the scan's scope; it does **not**
change scrub behavior.

## Tests

```sh
go test -race ./bench/...   # no integration tag, no Docker needed
```
