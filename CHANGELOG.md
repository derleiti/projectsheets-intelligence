# Changelog

## Unreleased
- Research Slice 3 (draft): Metrics -- `intel_metrics_project` /
  `intel_metrics_agent` / `intel_metrics_overview` MCP tools (3 new,
  39 total, all read-only), read-only on-read aggregation over
  bug-hunt/artifacts/knowledge/audit/health with binding honesty
  rules (source + n per metric, fraction + small_sample below n=5,
  median durations, null + reason instead of invented zeros, stale
  health never fresh, truncated flag at the scan cap), Weg A board
  metrics null + source_unavailable, no agent ranking, no contents,
  foreign project = not_found. Draft PR only; merge/deploy need
  Markus's go. Board entry 310.
- Research Slice 2 (draft): Structured Bug-Hunt Protocol —
  `intel_bughunt_*`/`intel_finding_*` MCP tools (8 new, 36 total),
  project-bound hunts, server-side fingerprint dedup, independent
  review (no self-confirmation, confirmed = 1 reproduced review),
  fixed gate (fix commit + passed regression test + independently
  authored evidence artifact, transition data persisted/audited,
  all transition fields validated in all branches, idempotent report
  retries via canonical payload hash, dedup merge + regression reopen,
  checked-commit binding, not_reproducible conflict rule, full-hash
  evidence refs with tombstone marking), critical/security
  evidence-artifact requirement, secret/injection guards, SQLite
  schema v4 with v3 rollback. Repro steps never executed server-side,
  no auto board entry. Draft PR only; merge/deploy need Markus's go.
- Research Slice 1 (draft): Artifact Registry — `intel_artifact_*` MCP
  tools (register/get/list/verify, 28 tools total), immutable
  project-bound artifacts, server-computed SHA-256, idempotency per
  project+hash+kind, strict Base64 with 10 MiB cap, MIME allowlist
  with magic-byte checks (no SVG/HTML/archives), secret + injection
  guards, disk byte storage beside the DB, SQLite schema v3 with v2
  rollback, owner-tombstone deletion (no agent delete tool), board
  entry 308. No merge/deploy without Markus's go.
- Slice 6 (draft): Documentation & Knowledge Registry — `intel_doc_*`
  MCP tools (register/get/search/validate/history), hash-pinned revisions,
  dedup, freshness/change detection, license/attribution, SSRF +
  prompt-injection + secret guards, SQLite schema v2 with v1 rollback,
  docs/KNOWLEDGE-REGISTRY.md incl. Rattle pilot procedure (not installed).
- docs/INTROSPECTION-PLAN.md: production RFC 7662 introspection endpoint
  implementation plan (planning only, gated): endpoint spec, caller auth,
  scopes/consent, threat model, production slices, tests matrix,
  migration/rollback, deploy gates, Slice 5 cross-check. No production
  change.

## 0.5.0 — Slice 5 (2026-12-18, draft)
- OAuth resource-server mode (alternative to static bearer, mutually
  exclusive): RFC 9728 protected-resource metadata endpoint, RFC 7662
  introspection validation (active/exp/iss allowlist/aud binding/scope),
  401/403 WWW-Authenticate challenges, scope->tool authorization
  (read/write/admin), granted-projects claim intersected with the
  server list, read-token tools/list filtering.
- docs/OAUTH-DESIGN.md: production integration design from verified
  live discovery evidence; production AS advertises no introspection
  endpoint yet, so production use is gated on that decision.
- CLI: --oauth-* flags; non-secret config via PROJECTSHEETS_INTEL_OAUTH_*
  env, client credentials only via named env vars.

## 0.4.0 — Slice 4 (2026-12-18, draft)
- Server-rendered responsive dashboard in the HTTP server:
  `GET /dashboard` and `GET /dashboard/project/<id>`, no JavaScript, no
  external assets, inline CSS, light/dark via prefers-color-scheme.
- Sections: portfolio overview, project health (timestamp + source + stale
  marking), agent activity, claims/tasks by lifecycle stage, negotiations,
  dependencies with cycles/conflicts, pending approvals/evidence gates,
  CI/CD status from ingested snapshots, evidence reports, audit timeline,
  budget monitoring. Bounded lists via limit/offset (limit clamped to 100).
- Security: same bearer-token auth as HTTP MCP, granted-projects filtering
  on every page (foreign project = generic 404, no name leak), all store
  content HTML-escaped and secret-redacted, CSP `default-src 'none'`,
  nosniff, no-referrer headers.
- Latest ingested health report is kept in the store and persisted in
  SQLite (backward compatible with Slice 2/3 databases).
- `--seed-demo` now seeds a meaningful demo (agent, task lifecycle,
  proposal, dependency, approval, health + CI run) for the dashboard.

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
