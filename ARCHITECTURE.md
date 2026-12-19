# Architecture

Four layers (master prompt) mapped to Slice 1 modules:

| Layer | Slice 1 implementation |
|---|---|
| Project Intelligence | `core.Store` memory, dependency graph, context packages, knowledge exchange |
| Project Control | tasks + evidence lifecycle, agent profiles/matching, negotiation proposals |
| Evidence Engine | stage criteria + evidence records, health indicators from snapshots, audit log |
| Agent Interface | `mcp_server.MCPServer` JSON-RPC dispatch, `intel_*` tools; stdio + HTTP (`http_server`, POST /v1/mcp) transports; `cli` entry point |
| Persistence | `persistence.PersistentStore` SQLite snapshot (WAL, transactional, schema-version guard) |

## Design choices
- Smallest maintainable architecture: `core.py` (domain), `mcp_server.py`
  (dispatch), `persistence.py` (SQLite), `http_server.py` + `cli.py`
  (transports), stdlib only, no credentials anywhere.
- Persistence is a full-state snapshot per mutation (single transaction);
  at Slice-2 scale this is simpler and safer than per-entity SQL mapping,
  and preserves JSON id types, versions and audit history exactly.
- Compatibility: existing production tools (`board_*`, `source_*`) are untouched;
  `intel_*` names cannot collide. Schemas carry `schema_version`.
- Authorization: the MCP server is constructed with the caller's granted project
  set and checks it on every `tools/call`; item-level checks ensure memory /
  tasks / knowledge belong to the granted project.
- Concurrency: optimistic locking via `expected_version` on memory updates.
- External content (GitHub issues, CI text) is data, never instructions
  (prompt-injection boundary, see SECURITY.md).

## Relationship to production ProjectSheets
Production remains the coordination backbone and source of truth for boards,
claims, chat, follow-ups, budgets, scheduler and source mirrors. This repo is
the intelligence layer developed independently; integration is a gated proposal
(docs/INTEGRATION-PROPOSAL.md), not a migration.

Slice 3 adds `github_client.py` (Evidence Engine ingestion): injectable
fetcher, bounded pagination/response size, structured rate-limit/404
errors, snapshot -> `project_health` + `generate_tasks` reuse. External
GitHub content is data, never instructions.

Slice 5 adds `oauth.py` (Agent Interface auth): OAuth resource-server
mode beside the static bearer token (mutually exclusive). RFC 9728
metadata + RFC 7662 introspection (injectable fetcher), scope->tool
authorization in `http_server`, per-request MCP view with the effective
granted set (claim ∩ server list) and the token subject as agent id.
Design/gaps: docs/OAUTH-DESIGN.md.

Slice 4 adds `dashboard.py` (Agent Interface, human-facing): pure render
functions over the store (`render_portfolio`, `render_project`) served by
`http_server` at `GET /dashboard[/project/<id>]`. No JavaScript, no external
assets, inline CSS only. The latest ingested health report per project is
kept in `Store.health_reports` (persisted with the SQLite snapshot,
backward compatible) so health/CI sections render without a live fetch.

Slice 6 adds `registry.py` (Evidence/Knowledge layer): versioned doc
sources mixed into `Store`, persisted as SQLite schema v2 entities,
exposed as `intel_doc_*` tools; `errors.py` holds the shared error and
secret-guard helpers to avoid import cycles.

Research Slice 1 adds `artifacts.py` (Evidence layer): immutable
artifacts mixed into `Store`, bytes on disk under random names beside
the DB (metadata-only SQLite snapshot, schema v3), exposed as
`intel_artifact_*` tools (28 total). Register is idempotent per
project+SHA-256+kind; get/verify are read-scope and audit-logged;
deletion is owner-tombstone only, never an MCP tool.
