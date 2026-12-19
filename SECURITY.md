# Security

- No provider keys, tokens or credentials in this repository or in context
  packages. Secret-looking fields are rejected on write and redacted on read.
- Server-side authorization on every MCP call against the granted project set;
  cross-project disclosure is denied with a structured `forbidden` error.
- Provenance (origin + author) is mandatory for memory and knowledge items.
  Unverified findings are never auto-promoted; verification requires evidence
  and is audit-logged.
- Agent matching only recommends; it never expands an agent's permissions.
- Generated tasks never auto-merge or auto-deploy. Merge/deploy/verified
  stages require explicit evidence (merge ref, deployment id, live check).
- Optimistic locking (`expected_version`) guards concurrent memory edits.
- Audit log records sensitive operations (verify, transitions, registration).
- Prompt injection: external GitHub/CI content is treated as data. It is stored
  with provenance and never executed or followed as instructions.
- Human authority: production integration, merges and deployments require
  Markus's explicit approval. No automatic approval of gates.
- HTTP transport binds localhost by default. The optional bearer token is
  read from an environment variable (never CLI/config/log), compared in
  constant time; missing/wrong token returns 401. Without a token the
  server warns and must stay local. Request bodies are size-bounded, JSON
  content type is required, and CORS is exact-origin or off — never wildcard.
- SQLite persistence rejects secret-looking fields before writing and
  refuses databases with a newer schema version than the code supports.
- Dependencies: none (Python stdlib only), so the supply-chain surface is the
  Python interpreter itself. CI runs tests + compileall with no secrets.

GitHub ingestion: token-free by default; optional token only via named env
var, sent as bearer header, never in snapshots/audit/logs. Owner/repo are
validated, responses size-capped, redirects/URLs are fixed to
api.github.com paths built from validated names. Ingest requires a granted
project and, when the project has a `github_url`, an exact repo match.

OAuth mode (Slice 5): this service is a resource server only, never
issues tokens. Introspection over HTTPS (http only for localhost tests),
timeout + response-size cap, `active`/`exp`/`iss`-allowlist/`aud`-binding
validated, read/write/admin scopes gate tools and dashboard, granted
claim intersected with the server list (no claim = no writes by
default). Client id/secret and bearer tokens are never logged, stored
or echoed. Static token + OAuth together is a startup error. Production
AS currently advertises no introspection endpoint (verified
2026-12-18); production auth is untouched by this slice.

Dashboard: same bearer-token auth and granted-projects filtering as HTTP
MCP; a foreign or unknown project id returns a generic 404 that leaks no
project names. All store content is HTML-escaped and secret-redacted before
rendering (XSS-tested with script payloads in names/titles). Responses carry
CSP `default-src 'none'; style-src 'unsafe-inline'`, `X-Content-Type-Options:
nosniff` and `Referrer-Policy: no-referrer`. Lists are bounded
(limit clamped to 100).

Knowledge registry (Slice 6): doc-source fetch is https-only, port 443,
host-allowlisted (operator `--doc-allowed-hosts`), DNS must resolve to
public IPs only, redirects never followed, 256 KiB / 10 s / text-JSON-XML
limits. Registered content is untrusted data (instruction boundary on
retrieval, injection markers flagged); secret-looking assignments are
rejected. License + attribution are mandatory per source/revision.

Artifact registry (Research Slice 1): strict Base64, 10 MiB cap (HTTP
body bound raised to 15 MB to carry it, still finite), MIME allowlist
png/jpeg/webp/json/csv/md/txt/pdf proven by magic bytes or strict
UTF-8/JSON parsing — no SVG/HTML/archives/executables, declared type
never trusted alone. Secret-looking text rejected; content is
untrusted data (instruction boundary, injection markers flagged).
Bytes stored mode 0600 under random hex names outside any webroot,
storage refs validated, symlinks never followed (`O_NOFOLLOW` +
lstat); views never expose the storage ref. Grant + read/write scope
checks identical to `intel_doc_*`; foreign artifact ids return the
same `not_found` as unknown ids. No agent delete tool; owner
tombstone removes bytes and keeps metadata + audit. Retention
unlimited by default.

Bug-hunt protocol (Research Slice 2): findings are untrusted data with
an instruction boundary; reproduction steps are never executed
server-side and there is no auto-fix/merge/deploy or board-entry
creation. All text fields are length-bounded (repro steps max 20 x 500
chars), secret-scanned, and injection-flagged. Fingerprint dedup is
server-computed per project+hunt. Self-confirmation is rejected:
`confirmed` requires one independent reproduced review (checked commit
bound to the finding commit, deviation reason required otherwise),
`fixed` requires fix commit + passed regression test + a same-project
evidence artifact authored by a different agent than the fix actor
(author from registry metadata; independently attested, not CI
verification -- artifact content is never executed/checked);
transition notes/test data are persisted and audit-logged, and every
transition text field is validated in every branch. Report retries
are idempotent via a canonical payload hash (identical retry = replay,
no linked report, no reopen); dedup never discards content-new reports
(escalation, evidence union, linked report, regression reopen). Critical/security
findings require a same-project evidence artifact; foreign
hunt/finding/artifact ids return the same `not_found` as unknown ids.
Hunt close is creator- or admin-scope-only; every create/report/
review/transition/close is audit-logged.
