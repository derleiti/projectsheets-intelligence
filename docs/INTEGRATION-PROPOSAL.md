# Production Integration Proposal (gated on Markus)

Status: proposal only. Nothing here is deployed, merged or imported.

## Import this repo into ProjectSheets (Markus step, no MCP tool exists)
1. Open https://projectsheets.ailinux.me and log in as owner.
2. Use **Import from GitHub** (owner-only, idempotent) and select
   `derleiti/projectsheets-intelligence` — or create the project via the
   consent flow when connecting an AI.
3. Grant the agents that should work on it (per-project consent).
4. Click **Sync source mirror** for the project; verify with MCP
   `source_status` (project id from `board_whoami` readback).
5. Post the initialization message in the project group chat; create goals /
   milestones / dependency on production ProjectSheets as board entries.
Only after a `board_whoami`/`board_overview` readback shows the new project is
it "registered". Slice 1 does not claim this.

## Later integration slices (each needs Markus's go)
- Slice 2: persistence (SQLite) + HTTP MCP transport reusing production OAuth
  grants; read-only `intel_*` tools first.
- Slice 3: live GitHub/CI snapshot ingestion for health (webhooks or polling,
  external content treated as data).
- Slice 4: dashboard sections (health, dependencies, evidence, approvals)
  inside the existing UI/auth, respecting project ownership.
- Slice 5: production merge proposal with backup, rollback plan, live
  verification checklist. No auto-merge/deploy, ever.

## Rollback
This repo is independent; abandoning it leaves production untouched. Any future
production change ships with backup + revert path before deploy.
