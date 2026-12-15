---
title: 'ADR 0003: Provider-agnostic LLM access, keys outside the sandbox'
description: Why zerotrust drives any of several LLM providers through one factory, keeps credentials on the host, and requires an explicit cost cap for hosted models.
sidebar:
  label: '0003: Provider-agnostic LLM'
  order: 3
---

**Status:** Accepted. Implemented in `internal/agent` and `cmd/zerotrust`.

## Context

The tool must run with a local model, which needs no key and costs nothing,
and with hosted models. Comparing runs across models only means something
if the rest of the pipeline is identical.

API keys are secrets, and the sandbox runs hostile code next to an agent that
may be prompt-injected. A hosted provider can also run up a real bill.

## Decision

- **One provider factory** over ADK Go v2 builds the model for `gemini`,
  `anthropic`, `openai` (including any OpenAI-compatible endpoint through
  `ZT_LLM_BASE_URL`) and `ollama`, which is served through the
  OpenAI-compatible Chat Completions surface. An unknown provider name is an
  error, not a fallback.
- **Keys stay on the host.** The key is read from `ZT_LLM_API_KEY` by the host
  process and used only by the model client there. It never enters the
  sandbox. If `ZT_LLM_API_KEY` is unset, the provider SDK's own variable (for
  example `OPENAI_API_KEY`) is used. For a hosted provider, a custom
  `ZT_LLM_BASE_URL` requires `ZT_LLM_API_KEY`, so a key the SDK picked up from
  the environment is not sent to a custom endpoint. The default OpenAI
  endpoint is pinned rather than read from the environment, and the Ollama
  client gets a dummy key so no real key is sent to it.
- **The agent acts only through typed tools**: HTTP request to the target, an
  allow-listed toolbox command, confined source read and search, the
  out-of-band token, the XSS check, and `submit_finding`.
- **Findings flow through a function tool**, `submit_finding`, not a
  structured response schema.
- **Estimated cost is capped from operator-supplied prices.** Every provider except
  `ollama` needs `--budget-usd`, `--price-input-per-mtok` and
  `--price-output-per-mtok`. There is no built-in price table. A priced model
  that reports no token usage stops the attack, because the cap could not be
  enforced.

## Consequences

- The same pipeline, oracles and report run unchanged whatever the model.
- A model must support tool calling.
- Hosted runs need three extra flags; the run refuses to start without them.
  Ollama runs are not metered, and prices for them are refused.
- A custom endpoint is not supported for `gemini`, and a custom endpoint for
  `openai` requires an explicit key.
- Model quality varies widely; a small local model may confirm nothing. The
  oracle design makes that visible as missed findings rather than false
  ones.

## Alternatives considered

- **Running the agent inside the sandbox.** Rejected: the key would then sit
  in an environment that runs hostile code.
- **A single-vendor SDK.** Rejected: the project is provider-agnostic from
  the start, so that local and hosted models can be compared on the same
  pipeline.
- **A structured-output schema for findings.** Rejected: structured output is
  unreliable on OpenAI-compatible endpoints; a function tool works across
  providers.
- **A built-in price table.** Not adopted. Prices come from the operator, taken
  from the provider's price list, and the cap is computed from them.
