# Architecture

Four layers (master prompt) mapped to Slice 1 modules:

| Layer | Slice 1 implementation |
|---|---|
| Project Intelligence | `core.Store` memory, dependency graph, context packages, knowledge exchange |
| Project Control | tasks + evidence lifecycle, agent profiles/matching, negotiation proposals |
| Evidence Engine | stage criteria + evidence records, health indicators from snapshots, audit log |
| Agent Interface | `mcp_server.MCPServer` stdio JSON-RPC, `intel_*` tools |

## Design choices
- Smallest maintainable architecture: two modules (`core.py`, `mcp_server.py`),
  in-memory store, stdlib only, no credentials anywhere.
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
