# Production Introspection Endpoint — Implementation Plan (draft, gated)

Status: **planning only**. Nothing here is implemented in production, deployed,
or merged. Every production step (code, client registration, consent change,
deploy) needs Markus's explicit go for that exact step. Companion:
`docs/OAUTH-DESIGN.md` (Slice 5 resource-server design).

## 1. Evidence (read-only, 2026-12-19, no credentials, no prod token)

Public discovery, re-verified live:

- `GET /.well-known/oauth-authorization-server` (and `/oauth/`-prefixed form)
  → 200, `Cache-Control: no-store`. Issuer
  `https://projectsheets.ailinux.me/oauth`; authorize/token/register/revoke
  under `/oauth/`; grants `authorization_code`, `refresh_token`; PKCE `S256`;
  token/revocation auth methods `none`, `client_secret_post`,
  `client_secret_basic`; scopes `projectsheets`, `mcp`;
  `authorization_response_iss_parameter_supported: true`;
  `client_id_metadata_document_supported: false`.
  **No `introspection_endpoint`, no `jwks_uri`, no
  `introspection_endpoint_auth_methods_supported`.**
- `GET /.well-known/oauth-protected-resource` → 200: resource
  `https://projectsheets.ailinux.me/v1/mcp`, authorization_servers
  `["https://projectsheets.ailinux.me/oauth"]`, scopes
  `projectsheets`/`mcp`, bearer header only.

Board/source evidence: `board_overview` lists 17 granted projects; **the
production ProjectSheets codebase is not itself a board project**, so no
source mirror of the production OAuth code is available through the
allowlisted `source_*` tools. Project 17's mirror
(`projectsheets-intelligence`) is synced but stale (commit `d4a4038`,
Slice 2; `main` is `7c29fa1`). Therefore all production file/module names
below are **generic placeholders**, to be mapped to the real layout by
whoever implements in the private production repo. Unverified: token format
(opaque vs JWT), token lifetimes, grant storage, whether an unadvertised
introspection route exists, login.ailinux.me/WordPress proof internals.
No production shell, env, secrets, or DB were touched for this plan.

## 2. Endpoint specification: `POST /oauth/introspect` (RFC 7662)

### Request
- `POST https://projectsheets.ailinux.me/oauth/introspect`,
  `Content-Type: application/x-www-form-urlencoded`, body ≤ 8 KB.
- Parameters: `token` (required), `token_type_hint` (optional;
  `access_token` | `refresh_token`; unknown hint ignored, never an error
  oracle). Duplicate parameters → `400 invalid_request` (matches the
  existing authorize behaviour of rejecting duplicates).
- Caller authentication is **mandatory** (see §4). Unauthenticated or
  public-client (`none`) callers are rejected — introspection must never be
  an anonymous token oracle.
- GET, query-string tokens, and tokens in URLs are rejected (`405`/`400`);
  tokens must never land in access logs via URL.

### Response — active token (`200`, `application/json`)
```json
{
  "active": true,
  "iss": "https://projectsheets.ailinux.me/oauth",
  "sub": "<stable subject id, see §5>",
  "client_id": "<client the token was issued to>",
  "aud": ["https://projectsheets.ailinux.me/v1/mcp"],
  "scope": "projectsheets:read",
  "exp": 0, "iat": 0, "nbf": 0,
  "token_type": "Bearer",
  "granted_projects": [17]
}
```
- `exp`/`iat`/`nbf`: NumericDate seconds. `exp` is **required** in the
  response (Slice 5 rejects missing `exp` by default).
- `aud`: JSON array of resource identifiers the token was issued for
  (RFC 8707 resource binding recorded at issuance). A token without a
  recorded resource must not silently gain one at introspection time.
- `scope`: space-separated string (RFC 7662), exactly the granted scopes.
- `granted_projects`: array of integer project ids the consent covers
  **at introspection time** (live grant lookup, so consent revocation is
  immediate). Empty array = granted nothing (distinct from claim absent).
- Optional later: `username`/agent display name — only if needed; keep the
  response minimal (data minimisation, §7).

### Response — inactive token (`200`)
Exactly `{"active": false}` and nothing else, for **every** inactive case:
unknown, expired, revoked, wrong type (refresh token presented where the
resource server expects access), malformed. No reason field, no differing
status code, no timing shortcut: unknown-token and revoked-token paths must
do comparable work (constant-shape response; hash-then-lookup so lookup cost
does not depend on token prefix). This is the anti-oracle rule.

### Errors (caller/request problems only, never token state)
| Case | Status | Body `error` |
|---|---|---|
| Missing/duplicate `token`, bad content type, oversized body | 400 | `invalid_request` |
| Caller auth missing/invalid/not an authorised resource server | 401 | `invalid_client` + `WWW-Authenticate: Basic realm="projectsheets-introspection"` |
| Caller authenticated but not allowlisted for introspection | 403 | `unauthorized_client` |
| Rate limit exceeded | 429 | `temporarily_unavailable` + `Retry-After` |
| Internal failure | 500 | `server_error` (no internals) |

Error bodies contain only `error` (+ optional static `error_description`
that never echoes the token or caller secret).

### Headers / caching
- `Cache-Control: no-store`, `Pragma: no-cache` on every response
  (matches existing discovery behaviour).
- `Content-Type: application/json`, `X-Content-Type-Options: nosniff`.
- Resource servers must not cache results beyond ≤ 30 s (Slice 5 caches
  nothing); document this in the client registration notes.

### Rate limiting & audit
- Per-caller-client limit (proposal: 600/min sustained, burst 60/s) plus a
  global ceiling; `429` above it. Limits are config, default conservative.
- Audit log per call: timestamp, caller `client_id`, result class
  (`active`/`inactive`/`error`), subject hash or id if active, latency.
  **Never log the token, its prefix, or the caller secret**; if correlation
  is needed, log a salted hash of the token id, not the token.
- Alert on inactive-rate spikes per caller (oracle probing signal).

## 3. AS metadata advertisement change

Add to both discovery documents, only once the endpoint is live behind the
flag (§9):
```json
"introspection_endpoint": "https://projectsheets.ailinux.me/oauth/introspect",
"introspection_endpoint_auth_methods_supported": ["client_secret_basic"]
```
(plus `client_secret_post` only if §4 decides to allow it).
Also add the new scopes to `scopes_supported` (§5) in the same change, and
the intelligence resource to protected-resource metadata if it gets its own
URL. Discovery is `no-store`, so no cache-invalidation step is needed;
still verify both metadata variants return identical issuer/endpoints
(known variant-drift risk class from TriForce discovery).

## 4. Caller (resource-server) authentication — options

1. **Confidential client, `client_secret_basic`** (recommended): the
   intelligence service is registered as its own confidential client with a
   dedicated `introspection` permission flag (not a scope a user consents
   to). Secret stored hashed server-side; value only in the service's env.
   Slice 5 already sends Basic when `PROJECTSHEETS_INTEL_OAUTH_CLIENT_ID`
   is set. Simple, matches existing token-endpoint methods.
2. `client_secret_post`: same client, secret in body. Slightly worse
   (body logging risk); allow only if a future caller cannot do Basic.
3. Bearer resource-server credential (separate static API key): one more
   credential type to rotate/audit; no advantage over (1). Not recommended.
4. mTLS / `private_key_jwt`: strongest, but new PKI/JWKS surface in
   production; revisit if a second external resource server appears.

Rules regardless of option: caller identity is checked against an explicit
introspection allowlist (client ids), unknown/public clients get `401/403`
above; a caller may introspect only tokens whose `aud` includes a resource
that caller is registered for (confused-deputy guard, §7) — other tokens
return `{"active": false}`, not an error.

## 5. Scopes, consent, subject, claim format

- New scopes: `projectsheets:read`, `projectsheets:write`,
  `projectsheets:admin` (admin reserved, no tool requires it yet).
  Legacy `projectsheets`/`mcp` keep working for the existing board MCP.
- **No silent mapping** of legacy scopes onto new ones (that would widen
  old consents). Recommendation: fresh consent per agent for the new
  scopes, consent UI shows read vs write plainly, project selection as
  today. A time-boxed mapping is possible only as an explicit Markus
  decision, documented and expiring.
- `sub`: stable, non-reassignable subject. Proposal:
  `admin@ailinux.me::agent-<name>`-style agent identity already used on the
  board, or an opaque id with the agent name in a separate claim — decide
  before first issuance, changing it later breaks audit continuity.
  Slice 5 uses `sub` (fallback `client_id`) as the agent id.
- `granted_projects`: JSON array of ints (Slice 5 also tolerates
  space/comma string and string ids, but production should emit ints).
  Source of truth = live consent/grant store at introspection time.
- Token lifetimes (proposal, confirm against current production values):
  access ≤ 1 h, refresh rotation with reuse detection, consent revocation
  kills refresh + makes introspection return inactive immediately.

## 6. Resource-server registration, rotation, revocation

- Registration is an owner/admin action (not dynamic client registration):
  name, resource URL(s), allowed scopes ceiling, introspection allowlist
  entry. DCR-registered public clients never get introspection rights.
- Secret rotation: two active secrets during overlap (old+new), rotate on
  schedule and on suspicion; rotation is a config change, no redeploy of
  the AS. Slice 5 reads the secret from a named env var, so rotation =
  env update + service restart on the resource-server side.
- Revocation paths, all effective immediately via introspection:
  token revoke (`/oauth/revoke`, existing), consent withdrawal in UI,
  caller-client disable (introspection returns `401` for that caller),
  scope/grant reduction (next introspection reflects it).
- Break-glass: feature flag off (§9) disables introspection and its
  advertisement without touching board OAuth.

## 7. Threat model

| Threat | Mitigation in this plan |
|---|---|
| Token oracle / enumeration | Caller auth + allowlist mandatory; uniform `{"active": false}`; comparable-work lookup; rate limits; inactive-spike alerting |
| Timing side channel | Hash-then-lookup, constant-shape responses, no early-exit reason leaks |
| Confused deputy | Caller may introspect only tokens for its registered resource(s); `aud` binding checked again resource-side (Slice 5) |
| Replay | Short access lifetimes; introspection over TLS only; no token in URL/logs; `no-store` |
| Credential leakage | Secrets hashed at rest, env-only on caller, never logged/echoed; audit without token |
| SSRF | Endpoint takes no URLs/callbacks; nothing to fetch — n/a by design, keep it that way |
| Privilege widening via legacy scopes | No legacy→new scope mapping without explicit, expiring decision; fresh consent |
| Grant staleness | `granted_projects` resolved live per introspection; resource-side cache ≤ 30 s (Slice 5: none) |
| DoS | Body cap, per-caller + global rate limits, cheap inactive path |
| Metadata drift | Both discovery variants verified identical in tests + live smoke |

## 8. Implementation slices (production repo, generic modules)

Each slice = own PR + tests + Markus go; no slice deploys itself.

1. **P1 — endpoint core**: route `POST /oauth/introspect` behind flag
   `INTROSPECTION_ENABLED` (default off), caller auth (Basic + allowlist),
   active/inactive semantics, headers, rate limit, audit. Generic modules:
   oauth routes, token/grant store read path, client registry.
2. **P2 — claims**: `aud` from issuance-time resource binding (backfill =
   none; pre-existing tokens introspect with their recorded resource or
   inactive for new resources), `granted_projects` live lookup, `sub`
   format frozen.
3. **P3 — scopes + consent**: new scopes in AS + consent UI copy,
   fresh-consent flow, legacy scopes untouched.
4. **P4 — discovery**: advertise endpoint + auth methods + scopes (§3),
   both metadata variants, contract tests against §2/§3 of this plan.
5. **P5 — resource-server onboarding**: register intelligence service as
   confidential client (owner action), configure Slice 5 env, read-only
   verification, then write, per agent.

This repo's side is already done (Slice 5); only config values change.

## 9. Migration, rollback, deploy gates

- Additive only: new endpoint + new scopes + new client type flag.
  Existing board clients, tokens, and consents are unaffected at every step.
- Feature flag default **off**; endpoint returns `404` while off and is not
  advertised. Enable order: deploy dark → register caller → enable flag →
  advertise in discovery → onboard agents read-only → write.
- Rollback: flag off (+ remove advertisement) restores today's behaviour;
  no data migration to undo. Caller secret/registration can stay dormant.
- Deploy gates checklist (each needs Markus's go, in order):
  1. Plan approved (this doc) + open decisions §11 answered.
  2. P1–P4 PRs reviewed, CI green, security tests (§10) passing.
  3. Production deploy with flag off; board OAuth regression smoke
     (existing agent `board_whoami` still works).
  4. Caller registration + secret handover via env (never chat/repo).
  5. Flag on; live smoke with a Markus-approved test token (§10).
  6. Discovery advertisement verified live (both variants).
  7. Per-agent fresh consent, read first, then write.
  8. Legacy-scope mapping decision revisited only after step 7 evidence.

## 10. Tests matrix

- Unit: active/inactive shaping, claim formatting (ints, empty array),
  duplicate-param rejection, body cap, header set, error table §2.
- Integration: token issued → introspect active; revoke → inactive;
  consent grant removed → `granted_projects` shrinks; expired → inactive;
  refresh token → inactive for access expectation; wrong-resource token →
  inactive for that caller.
- Security: unauthenticated caller `401`; public/DCR client `403`;
  unknown vs revoked token indistinguishable (body, status, coarse timing);
  token/secret absent from logs and error bodies (grep test); rate-limit
  `429` + `Retry-After`; GET/query token rejected.
- Contract: discovery documents match §3 exactly; Slice 5 fake-introspection
  fixtures updated to production response shape and re-run (66 tests).
- Live smoke (only with Markus-approved test token + caller secret via env):
  metadata shows endpoint; test token introspects active with expected
  scope/aud/grants; after revoke, inactive; existing board agent unaffected.

## 11. Open decisions (recommendation + default if unanswered)

1. Caller auth: **Basic confidential client** (default) vs post/bearer/mTLS.
2. Resource URL for intelligence: own URL (recommended) vs under
   `projectsheets.ailinux.me/v1/mcp`. Default: decide before P5; plan works
   for either, `aud` value changes.
3. Fresh consent for new scopes (recommended/default) vs legacy mapping.
4. `sub` format: board-style agent identity (default) vs opaque id.
5. Access-token lifetime ≤ 1 h (default) vs current production value.
6. Introspection cache tolerance resource-side: none (Slice 5 default),
   ≤ 30 s only if latency evidence demands it.
7. Dashboard auth: bearer (current) vs browser OIDC session later.

## 12. Cross-check vs Slice 5 `oauth.py` expectations

Aligned: endpoint path `/oauth/introspect`; form body `token` +
`token_type_hint=access_token`; Basic caller auth from env-named vars;
`active` must be JSON `true`; `exp` required NumericDate; `iss` exact
allowlist match (`https://projectsheets.ailinux.me/oauth`); `aud` string or
array containing the configured resource; `scope` space-separated string
(array tolerated); scopes `projectsheets:read/write/admin` with
write⇒read, admin⇒write; claim name `granted_projects`; `sub`→agent id
(fallback `client_id`); non-200/oversized/non-JSON → `503 auth_unavailable`
resource-side (fail closed); response cap 64 KB (plan response ≪ cap);
5 s timeout.

Mismatches / gaps to fix on one side before P5:
- **Inactive shape**: production must return `200 {"active": false}`;
  Slice 5 treats any non-200 as `503`, so an AS returning `401` for
  inactive tokens would break it — plan §2 already mandates `200`.
- **`nbf` tolerance**: Slice 5 allows 60 s clock skew; production should
  not emit future `nbf` beyond that. No change needed, note only.
- **Missing-claim semantics**: Slice 5: no `granted_projects` claim →
  reads use server list, writes denied. Production plan always emits the
  claim (possibly `[]`), which is stricter and correct; keep Slice 5
  fallback for other ASes, do not rely on it in production.
- **`aud` for legacy tokens**: tokens issued before resource binding may
  lack `aud`; Slice 5 rejects missing `aud` by default
  (`--oauth-allow-missing-aud` exists). Plan: do not enable that flag in
  production; legacy tokens simply are not valid for the new resource.
- **`token_type`**: Slice 5 ignores it; plan emits `"Bearer"` for RFC
  completeness. No conflict.
- **Error codes**: Slice 5 maps all introspection HTTP errors to `503`;
  plan's `401/403/429` caller errors therefore surface as
  `auth_unavailable` to agents — acceptable fail-closed behaviour, but
  alerting should watch AS-side audit, not agent-visible errors.
