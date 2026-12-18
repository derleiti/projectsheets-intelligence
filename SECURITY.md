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
- Dependencies: none (Python stdlib only), so the supply-chain surface is the
  Python interpreter itself. CI runs tests + compileall with no secrets.
