# report.html fixtures — SYNTHETIC

`vulnapp-run/` is a **synthetic, hand-made run directory** for the HTML report
tests. It was not produced by a real `zerotrust run`.

- `events.jsonl` is a byte-for-byte copy of
  `internal/ui/events/testdata/vulnapp-full.jsonl` (a test keeps them equal).
- `run.json`, `pocs/*.json` and `proxy.jsonl` were written by hand to be
  consistent with that event stream: the same run ID, candidates, verdicts,
  stage statuses and timestamps.

Every token count, LLM call count, USD figure, price, budget, duration,
timestamp, version string, canary, cookie, session value and HTTP exchange in
these files is **invented**. None of it is a measurement, and none of it may be
quoted as a performance, cost or accuracy figure.

`golden/vulnapp-run.html` is the report rendered from `vulnapp-run/`. Refresh
it with `go test ./internal/ui/htmlreport -run TestGolden -update` and review
the diff.
