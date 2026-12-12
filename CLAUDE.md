# ZeroTrust.sh

## Project

A white-box penetration-testing tool for web applications. It boots an application from its source and compose file inside an isolated sandbox, LLM agents attack it, and only vulnerabilities whose exploit a deterministic check confirms are reported.

## Status

Rewrite in progress on branch `v2`. There is no working code yet; the project scaffold is coming next.

## Stack intent

- Go
- Google ADK Go v2 for the agents
- Docker-based sandbox for running the target application

## Rules

- The previous implementation (Joern CPG engine, Postgres store, report renderers, webapp, website) was deliberately deleted. Do not restore any of it; it remains in git history for reference only.
- No performance or accuracy number may appear anywhere (code, docs, commits, PRs) unless it was produced by a committed, reproducible benchmark run.
- Never mention any employer.
