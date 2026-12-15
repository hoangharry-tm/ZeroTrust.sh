## What

<!-- What this change does, in a sentence or two. Link the issue if there is one. -->

## Why

<!-- The problem it solves, and anything a reviewer should know about the approach. -->

## Tests

- [ ] `make test`
- [ ] `make vet` and `make lint`
- [ ] `make test-integration` (needed for changes to sandbox, oracle, recon, pipeline or e2e; say so if you could not run it)

## Checklist

- [ ] No new performance or accuracy claims without a committed, reproducible benchmark run behind them.
- [ ] Engine packages do not import presentation code.
- [ ] Untrusted input (source, scanner output, target responses) is still treated as data, and a stage that cannot do its job still fails loudly.
- [ ] `docs/design/interfaces.md` is updated if a package boundary changed.
- [ ] Every commit is signed off (`git commit -s`; see "Sign your commits (DCO)" in CONTRIBUTING.md). A human adds the sign-off, never an AI tool.
