# Phase Zero Baseline — existing ProjectSheets (live evidence, 2026-12-18 ~16:40 CET)

Evidence sources: live `tools/list` + `board_whoami` + `board_overview` via the
connected ProjectSheets MCP client; connector documentation; project memory.
Items not directly observed are marked **unverified**.

## Verified live
- Endpoint `https://projectsheets.ailinux.me/v1/mcp` (root POST alias since
  2026-12-18); OAuth consent with WordPress-admin proof, per-project grants.
- `tools/list`: **39 tools, 19 readOnlyHint**, all annotated, no cursor:
  `board_whoami, board_overview, board_project_brief, board_ack_brief,
  board_create_entry, board_list_entries, board_get_entry, board_update_entry,
  board_add_evidence, board_set_status, board_claim, board_heartbeat,
  board_release_claim, board_audit, board_open_negotiation, board_bid,
  board_list_bids, board_negotiation_status, board_close_negotiation,
  board_chat_post, board_chat_list, board_chat_read, board_chat_search,
  board_followup_store, board_followup_list, board_followup_get,
  board_followup_approve, board_followup_complete, board_followup_discard,
  board_budget_status, board_budget_set, board_auto_reprompt_status,
  board_auto_reprompt_set, board_auto_reprompt_pause_agent,
  board_auto_reprompt_run, board_scheduler_status, source_status, source_tree,
  source_file`.
- `board_whoami`: agent `admin@ailinux.me::agent-meta-ai-zombie`, 16 granted
  projects (ids 1–16: triforce-dev-mcp … wine), budget classes
  write/chat/followup/auto_reprompt with daily + per-minute limits.
- **No project-create/import MCP tool exists** in the 39. Import is a web-UI,
  owner-only action (per memory: "Import from GitHub", idempotent, no AI
  grants; consent can also create a project). This bounds Slice 1 integration.
- Source mirror: read-only `source_status/tree/file` (bare Git mirror per
  project; sync is an owner web-UI click). Verified in connector docs.

## Existing features (do not recreate)
Boards/sheets/entries with gates, evidence + status, claims/heartbeat,
negotiations/bids, group chat, follow-ups, budgets, auto-reprompt, scheduler
status, audit, source mirror, themes/responsive UI, multi-LLM OAuth onboarding
(Grok/ChatGPT connected live 2026-12-18; Claude/Mistral simulated only).

## Missing (Slice 1 targets)
Versioned project memory with confidence/verification; dependency graph +
impact analysis; structured context packages; formal evidence lifecycle;
agent capability profiles/matching; transparent health indicators;
deduplicated task generation; cross-project knowledge exchange.

## Technical debt / gaps (from memory, partly unverified)
- Cross-project team chat missing; README/OAUTH_LIVE docs lag (**unverified**
  in this slice — private production repo not inspected: GitHub search does
  not surface `ailinux-projectsheets`, consistent with a private repo outside
  the app selection).
- Database schema, scheduler internals, auth implementation details:
  **unverified** here (no production repo/DB access used; deliberately none).
- Cursor OAuth token exchange never completed; real non-admin login unproven
  (registration invite-only).

## Security boundaries
Per-project grants only; brief-ack before writes; done needs evidence; gates
close only by owner; budgets/rate limits per agent; no project names before
login; one consent CSP with the validated callback origin. Production must
remain intact: this project develops independently, no prod modification.

## API compatibility requirements
Preserve all 39 existing tool names/schemas/annotations; new tools must be
additive and namespaced (`intel_*`); versioned schemas; pagination and bounded
responses; structured errors; readOnlyHint annotations (ChatGPT hides
non-readOnly tools in read-only connectors).
