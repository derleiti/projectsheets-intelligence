# Documentation & Knowledge Registry (Slice 6, draft)

Shared, versioned technical knowledge registry for the AILinuX ecosystem,
implemented in the intelligence layer (`intel_doc_*` MCP tools). Production
ProjectSheets (`board_*`/`source_*`) is untouched; integration/deploy is a
separate gated decision by Markus. No merge/deploy/release in this slice.

## Model

- **Source**: one documentation URL per owning project, associated with
  projects (`associated_project_ids`, all must be granted to the caller —
  no self-approve), dependencies and agent skills. Upstream `license` and
  `attribution` are mandatory and preserved on every revision.
- **Revision**: every content change appends a revision with SHA-256
  `content_hash`, `previous_hash`, version label, author and timestamp.
  Re-registering identical content deduplicates (no new revision, only
  `last_checked_at` moves). Retrieval can pin `revision` and/or
  `content_hash`; `pinned_ref` is `doc-<n>@r<rev>#<hash16>`, identical for
  every independent agent.
- **Freshness**: `fetched_at` + `fresh_ttl_seconds` (default 7 days) →
  `stale` flag on get/search/validate. `intel_doc_validate` re-checks URL,
  stored hash, license and freshness; upstream change detection never
  mutates the pinned copy — a new revision is registered explicitly.

## MCP tools

| Tool | Scope | Purpose |
|---|---|---|
| `intel_doc_register` | write | register/revise (inline `content` or SSRF-guarded `fetch`) |
| `intel_doc_get` | read | content + hash/license, optional pinned revision |
| `intel_doc_search` | read | terms / dependency / skill within granted project |
| `intel_doc_validate` | read | URL/hash/license/freshness checks (no fetch) |
| `intel_doc_history` | read | revision history (hashes, no content) |

## Security

- **SSRF**: https only, port 443, no URL credentials, host allowlist
  (built-in documentation hosts, operator override `--doc-allowed-hosts`),
  localhost/`*.local`/`*.internal` and non-public IP literals rejected,
  DNS results must all be public, redirects never followed.
- **Unbounded downloads**: 256 KiB cap, 10 s timeout, text/JSON/XML
  content-types only, binary rejected; inline content capped the same.
- **Prompt injection**: content is untrusted data. Get/search wrap it with
  `untrusted_data` + `instruction_boundary`; instruction-like markers are
  flagged in `injection_markers`, never executed or promoted.
- **Secrets**: secret-looking assignments in content are rejected at
  registration; nothing credential-shaped enters the registry or logs.
- **Authorization**: existing granted-project checks on every call;
  read/write scope mapping via `readOnlyHint` (OAuth mode) unchanged.

## Persistence / migration

SQLite schema v1 → v2 is additive (`doc_sources`, `doc_revisions`
entities); v1 databases load with an empty registry. Rollback:
`persistence.rollback_to_v1(path)` drops the Slice-6 entities and resets
the schema marker, preserving all v1 data (take a file backup first).
Newer-than-supported schemas are still refused.

## Rattle pilot (documentation only — NOT installed)

Verified 2026-12-19 (ProjectSheets entry 305): `anthropics/rattle` is the
official repository, Apache-2.0, unmaintained research preview, 0
releases/tags, known proof holes, not security-audited. x86-64 Linux +
AVX2 only. AnTT-only pilot ≈ 15 min / 9 GiB / pinned Rust nightly; full
bootstrap ≈ 32 GiB RAM, 4–6 h on 12 cores. Frontend Source→MIR is
trusted, the final executable is unverified, FFI contracts are axioms.

Blocker: the `rattle-engineering` v2 skill package is incomplete —
`references/sources.md`, `references/deployment.md` and
`scripts/preflight.sh` are missing, so the skill is not executable as-is.
They must be supplied or rewritten; they were not invented here.

Draft installation procedure (requires Markus's separate go per host):
1. Read-only preflight per host: arch/AVX2, RAM, disk, gcc/Bazelisk/Rust
   versions; record output as inventory, not approval.
2. Isolated, pinned checkout of `anthropics/rattle` at a recorded commit
   in a disposable directory/VM without production secrets.
3. AnTT-only pilot first on `zombie-pc` (32 GiB = bootstrap minimum;
   OOM risk alongside KDE — close heavy apps or use a VM).
4. `ailinux` (server) and `backup`: isolated pilot directory only after
   preflight; never share proof/build caches with untrusted jobs.
5. Rollback = delete the pilot directory; no system packages, no service,
   no production change. Register the pinned upstream docs
   (`skills/rattle/SKILL.md`, `skills/antt/SKILL.md`, `rattle/docs/GUIDE.md`,
   `antt/docs/primer.md`, Apache-2.0, attribution Anthropic) in this
   registry so all agents read the identical revision.
6. Coordinate shared learning in the AICoder ProjectSheets group chat
   (project 4); never assume another agent has read a message.
