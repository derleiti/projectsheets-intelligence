# ProjectSheets Intelligence

Autonomous project intelligence & coordination layer for the AILinux
ProjectSheets ecosystem. Stdlib-only Python core, MCP over stdio and HTTP, SQLite persistence. It complements — never replaces — the production board at
https://projectsheets.ailinux.me (39 `board_*`/`source_*` tools); new tools are
namespaced `intel_*` to avoid collisions.

## What Slice 1 implements
- Versioned project memory with provenance, confidence, verification status,
  optimistic locking; unverified items are never auto-promoted.
- Typed dependency graph: cycle detection, constraint conflicts, transitive
  impact reports.
- Bounded, credential-free `project_context` packages with section filters.
- Evidence lifecycle PLANNED → CLAIMED → IMPLEMENTED → TESTED → REVIEWED →
  MERGED → DEPLOYED → VERIFIED; each transition needs explicit evidence,
  failed/skipped tests stay distinct from passed, statements never complete.
- Agent profiles, permission-respecting task matching (recommendation only),
  multi-proposal negotiation (effort/risk/confidence/resources/strategy).
- Transparent project health from supplied GitHub/CI snapshots (timestamp +
  source per indicator; stale CI never counts as current).
- Impact analysis and deduplicated, origin-linked task generation
  (no auto-merge, no auto-deploy).
- Knowledge exchange with provenance; stays unverified until evidence.
- MCP stdio server: `initialize`, `tools/list`, `tools/call`, versioned
  schemas, pagination, structured errors, server-side authorization on every
  call, cross-project disclosure denied, audit log for sensitive operations.

## Slice 2: persistence + HTTP transport
- SQLite persistence (`persistence.PersistentStore`): full store state
  (projects, memory, tasks+evidence, agents, edges, proposals, knowledge,
  audit log) snapshotted transactionally after every mutation; versions,
  verification status and optimistic locking survive restarts; a
  schema-version guard rejects databases from newer code; secret-looking
  fields are never written.
- HTTP MCP transport: `POST /v1/mcp` JSON-RPC (same dispatch, authorization,
  pagination and structured errors as stdio) plus `GET /health`.
  Localhost by default; optional bearer token from an environment variable
  (constant-time compare, 401 on missing/wrong); bounded body size; JSON
  only; no CORS wildcard (exact origin or none).

## Run
```bash
python3 -m unittest discover -s tests -v
python3 -m projectsheets_intelligence stdio --seed-demo
PROJECTSHEETS_INTEL_TOKEN=... python3 -m projectsheets_intelligence serve \
  --db intel.db --host 127.0.0.1 --port 8765 --granted-projects 1 --seed-demo
curl localhost:8765/health
```

## Not yet
Dashboard UI, live GitHub sync, production integration, ProjectSheets import
(no MCP import tool exists in production; see docs/INTEGRATION-PROPOSAL.md).
Production changes require Markus's explicit approval.

License: MIT. No external dependencies (Python 3.11+ stdlib only).
