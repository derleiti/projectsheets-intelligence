# Changelog

## 0.3.0 — Slice 3 (2026-12-18, draft)
- Live GitHub/CI snapshot ingestion: token-free public API client
  (optional token only via named env var, never logged/stored),
  bounded pagination, rate-limit/404 structured errors, no half snapshots.
- Snapshot: repo metadata, open issues/PRs, workflow runs, latest release,
  default-branch head; every indicator timestamp + source; stale CI != green.
- Ingest into health + deduplicated tasks (evidence fingerprint, origin
  URLs, no auto merge/deploy). MCP tools `intel_github_snapshot` (read) and
  `intel_github_ingest` (write, repo must match project `github_url`).
- CLI: `python -m projectsheets_intelligence snapshot owner/repo [--ingest]`.

## 0.2.0 — Slice 2 (2026-12-18, draft)
- SQLite persistence with transactional snapshots, restart round-trip,
  optimistic locking after reload, schema-version guard.
- HTTP MCP transport (`POST /v1/mcp`, `GET /health`): bearer-token auth via
  environment variable, bounded bodies, structured errors, no CORS wildcard.
- CLI: `python -m projectsheets_intelligence serve|stdio` with `--db`,
  `--granted-projects`, `--seed-demo`.

## 0.1.0 — Slice 1 (2026-12-18)
- Phase Zero baseline from live production evidence (docs/BASELINE.md).
- Core: project memory, dependency graph, context packages, evidence
  lifecycle, agent matching, negotiation, health, impact analysis,
  deduplicated task generation, knowledge exchange.
- MCP stdio server with `intel_*` tools, authorization, structured errors.
- Unit + MCP contract + authorization tests; CI workflow (stdlib only).
