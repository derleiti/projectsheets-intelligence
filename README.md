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

## Slice 4: dashboard
`GET /dashboard` and `GET /dashboard/project/<id>` on the HTTP server:
server-rendered, responsive, no JavaScript or external assets, light/dark
via `prefers-color-scheme`. Portfolio overview, project health with
timestamp/source/stale marking, agent activity, claims by lifecycle stage,
negotiations, dependencies (cycles/conflicts), pending approvals and
evidence gates, CI/CD status from ingested snapshots, evidence reports,
audit timeline and budget monitoring. Same bearer-token auth and
granted-projects filtering as the MCP endpoint; foreign projects return a
generic 404 without leaking names; all content is HTML-escaped.

```bash
python -m projectsheets_intelligence serve --db intel.db --seed-demo \
  --granted-projects 1 --port 8765
# open http://127.0.0.1:8765/dashboard
```

## Slice 5: OAuth resource-server mode (draft)
Alternative to the static bearer token (mutually exclusive): RFC 9728
metadata at `GET /.well-known/oauth-protected-resource`, RFC 7662 token
introspection, scope->tool authorization (`projectsheets:read/write/admin`,
configurable), granted-projects claim intersected with the server list,
401/403 `WWW-Authenticate` challenges. Design + verified production
discovery evidence + open decisions: docs/OAUTH-DESIGN.md. Note: the
production AS advertises no introspection endpoint yet, so this mode
cannot validate production tokens until that gated step happens.

```bash
python -m projectsheets_intelligence serve --seed-demo --granted-projects 1 \
  --oauth-resource https://intel.example.test/v1/mcp \
  --oauth-authorization-server https://projectsheets.ailinux.me/oauth \
  --oauth-introspection-url https://projectsheets.ailinux.me/oauth/introspect
```

## Slice 6: Documentation & Knowledge Registry (draft)
Versioned, hash-pinned documentation sources with revision history,
freshness/change detection, dedup, license/attribution preservation and
project/dependency/skill associations. MCP: `intel_doc_register` (write),
`intel_doc_get`/`intel_doc_search`/`intel_doc_validate`/`intel_doc_history`
(read). Fetch is https-only, host-allowlisted (`--doc-allowed-hosts`),
SSRF-guarded, size/time/content-type bounded, redirects never followed;
content is untrusted data with an explicit instruction boundary.
SQLite schema v2 (additive, v1 rollback helper). Design + Rattle pilot
notes: docs/KNOWLEDGE-REGISTRY.md.

## Research Slice 1: Artifact Registry (draft)
Immutable, project-bound research artifacts (screenshots, diagrams,
datasets, benchmark reports, logs) addressed by id + server-computed
SHA-256. MCP: `intel_artifact_register` (write, idempotent per
project+hash+kind), `intel_artifact_get`/`intel_artifact_list`/
`intel_artifact_verify` (read, audit-logged get/verify). Content is
strict Base64, max 10 MiB, MIME allowlist png/jpeg/webp/json/csv/md/
txt/pdf verified by magic bytes / strict parsing — no SVG, HTML,
archives or executables; secret-looking text is rejected; content is
untrusted data with an instruction boundary. Bytes live under random
names in `<db-dir>/artifacts` (or `--artifact-dir`), metadata in the
SQLite snapshot (schema v3, additive, v2 rollback helper). Retention
is unlimited until the owner deletes (tombstone; no agent delete tool).
28 `intel_*` tools total. Board entry 308.

## Research Slice 2: Bug-Hunt Protocol (draft)
Project-bound bug hunts with deduplicated, independently reviewable
findings. MCP: `intel_bughunt_create`/`intel_bughunt_close` (write),
`intel_bughunt_list` (read, with finding counts),
`intel_finding_report` (write, idempotent: fingerprint dedup over
normalized title+category+component+signature plus a canonical payload
hash -- an identical retry is a replay that changes nothing, only a
content-new report merges/escalates/reopens),
`intel_finding_list`/`intel_finding_get` (read),
`intel_finding_review` (write; reviewer != reporter),
`intel_finding_transition` (write). Defaults (Markus 2026-12-19):
hunt per project, `confirmed` needs one independent reproduced review
on a checked commit, severity low/medium/high/critical, no automatic
board entry (optional `entry_id` reference only). `fixed` requires
fix commit + `test_result=passed` + regression-test reference + a
Slice 1 evidence artifact authored by a different agent than the fix
actor (independently attested; the artifact content is not executed or
CI-verified server-side); every transition
(actor, note, fix/test data) is persisted on the finding and in the
audit log. Dedup merges reports (severity only escalates, evidence
unions, linked report kept) and reopens fixed/wontfix/duplicate
findings on regression. Reviews must check the finding's commit or
state a deviation reason; a later not_reproducible verdict flags a
conflict instead of silently downgrading a confirmed finding (two
distinct reviewers can downgrade reproduced). Evidence refs carry the
full SHA-256 and mark tombstoned artifacts. Critical/security
findings require a Slice 1 evidence artifact from the same project. Reproduction steps are data and are never executed
server-side. SQLite schema v4 (additive, v3 rollback helper).
36 `intel_*` tools total.

## Research Slice 3: Metrics (draft)
Read-only aggregation over existing intelligence data, no new write
surface, no contents/titles. MCP: `intel_metrics_project`,
`intel_metrics_agent`, `intel_metrics_overview` (all read, read scope).
Defaults (Markus 2026-12-19): window 30 days (max 366) or from/to
ISO-8601, from inclusive / to exclusive, UTC; no agent comparison or
ranking; MCP only, dashboard later; Weg A -- board metrics (claims,
approvals, budgets, entries) are `null` + `source_unavailable: board`,
never estimated from intelligence data. Honesty rules: every metric
carries source + sample size n, rates carry fraction and
`small_sample` below n=5, durations are medians (p90 from n>=10),
missing data is null + reason (never 0 for unknown), stale health
snapshots (>24 h) are marked stale and never counted fresh,
aggregation is on-read with a scan cap that sets `truncated` instead
of silently returning partial numbers. Foreign project ids return
`not_found`; agent/overview aggregate only over granted projects.
39 `intel_*` tools total. Board entry 310.

## Not yet
Production integration and deployment (gated proposal, see
docs/INTEGRATION-PROPOSAL.md). Production changes require Markus's
explicit approval.

License: MIT. No external dependencies (Python 3.11+ stdlib only).

## Slice 3: GitHub/CI snapshot ingestion

```bash
python -m projectsheets_intelligence snapshot derleiti/projectsheets-intelligence
python -m projectsheets_intelligence snapshot derleiti/projectsheets-intelligence \
  --ingest --db intel.db --project-id 17 --granted-projects 17
```

Token-free against the public GitHub API; an optional token is read only
from the env var named by `--github-token-env` (default `GITHUB_TOKEN`) and
never logged or stored. Rate-limit/404 abort the whole snapshot with a
structured error. Ingestion feeds health indicators (timestamp + source,
stale CI scores 0) and deduplicated tasks linked to their GitHub origin;
it never auto-merges or auto-deploys. MCP: `intel_github_snapshot` (read),
`intel_github_ingest` (write, authorized per granted project, repo must
match the project's `github_url` when set).
