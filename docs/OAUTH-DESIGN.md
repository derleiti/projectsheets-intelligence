# OAuth Production Integration Design (Slice 5, draft — gated)

Status: design + working resource-server implementation in this repo.
**Nothing here is deployed; production ProjectSheets/TriForce auth is
untouched.** Every production step needs Markus's explicit go.

## Verified live evidence (read-only, 2026-12-18, no credentials)

`GET https://projectsheets.ailinux.me/.well-known/oauth-protected-resource`
→ 200:
```json
{"resource": "https://projectsheets.ailinux.me/v1/mcp",
 "authorization_servers": ["https://projectsheets.ailinux.me/oauth"],
 "scopes_supported": ["projectsheets", "mcp"],
 "bearer_methods_supported": ["header"],
 "resource_name": "AILinux ProjectSheets"}
```

`GET https://projectsheets.ailinux.me/.well-known/oauth-authorization-server`
(and the `/oauth/`-prefixed form) → 200:
- issuer `https://projectsheets.ailinux.me/oauth`
- authorize/token/register/revoke endpoints under `/oauth/`
- grants: `authorization_code`, `refresh_token`; PKCE `S256`
- token/revocation auth methods: `none`, `client_secret_post`,
  `client_secret_basic`
- scopes: `projectsheets`, `mcp`
- **no `introspection_endpoint` advertised** ← key gap, see below
- no JWKS endpoint advertised either

Unauthenticated `GET /v1/mcp` → 401 with
`WWW-Authenticate: Bearer resource_metadata="https://projectsheets.ailinux.me/.well-known/oauth-protected-resource/v1/mcp", scope="projectsheets"`.

Unverified (private production repo): token format (opaque vs JWT), token
lifetimes, how grants are stored, whether an introspection endpoint exists
but is unadvertised, login.ailinux.me / WordPress-admin proof internals.

## Roles

- Authorization server: existing `projectsheets.ailinux.me/oauth`
  (consent + WordPress-admin proof via login.ailinux.me stays as-is).
- Resource server: this intelligence service (MCP `POST /v1/mcp` +
  dashboard). It never issues tokens and never sees user passwords.
- Clients: MCP-capable AIs Markus consents to, same as today.

## The introspection gap (decision needed)

This slice validates tokens via RFC 7662 introspection. Production cannot
serve that today (not advertised). Options, in preference order:

1. **Add `POST /oauth/introspect` to production** (gated production slice):
   authenticated resource-server client, returns `active, sub, iss, aud,
   exp, scope, granted_projects`. Revocation is then immediate.
2. In-process integration: intelligence code runs inside production and
   reads the grant store directly (no HTTP introspection). Tighter coupling.
3. JWT + JWKS validation if tokens turn out to be JWTs (unverified);
   revocation then lags until expiry — needs short lifetimes + denylist.

Until one is chosen and shipped, OAuth mode here works only against an AS
that offers introspection (tests use a fake). Static bearer remains the
local-dev path. This is stated plainly so nobody mistakes Slice 5 for
"production OAuth done".

## Scopes → tools

Proposed new scopes (production today only has `projectsheets`/`mcp`;
adding scopes is a production consent-UI change, gated):

| Scope | Grants |
|---|---|
| `projectsheets:read` | readOnly `intel_*` tools, dashboard GET, tools/list (read tools only) |
| `projectsheets:write` | + write `intel_*` tools (implies read) |
| `projectsheets:admin` | reserved: future admin tools (implies write); no tool requires it yet |

Scope names are configurable (`--oauth-read-scope` etc.), so a transition
mapping (e.g. legacy `projectsheets` = write) is possible — but that would
silently widen old consents; recommendation: **do not** map legacy scopes,
require fresh consent for the new scopes. Markus decides.

Insufficient scope → `403` + `WWW-Authenticate: Bearer …, error="insufficient_scope", scope="<required>"`.
Missing/invalid/expired token → `401` + `resource_metadata` challenge.

## Audience / resource binding

- Resource identifier for this service must be its own canonical MCP URL
  (e.g. `https://projectsheets.ailinux.me/v1/mcp` if integrated there, or a
  distinct intelligence URL if standalone — open decision).
- Tokens must carry `aud` containing exactly that resource; wrong/missing
  `aud` → 401 (missing only tolerated with explicit
  `--oauth-allow-missing-aud`, not recommended for production).
- `iss` must be on the configured allowlist; `exp` required and checked
  (`--oauth-allow-missing-exp` exists for AS quirks, off by default).

## Granted projects: claim vs lookup

Implemented: introspection claim (default `granted_projects`, configurable
name) ∩ server-side `--granted-projects` list. Intersection means neither
side alone can widen access. No claim → reads use the server list, writes
are denied unless `--oauth-allow-server-granted-without-claim` is set.

Alternative: server-side lookup keyed by `sub` against production grants
(fresher revocation, more coupling). Recommendation: claim from
introspection (AS is source of truth at token-check time) + server list as
deployment ceiling.

## Revocation & lifetimes (proposal, Markus/AS decide)

- Access token ≤ 1 h, refresh token rotation with reuse detection
  (unverified what production does today).
- Revocation via existing `/oauth/revoke`; introspection makes it effective
  immediately for this resource server. No token caching in Slice 5
  (every request introspects; add a ≤30 s cache only if latency demands).
- Consent revocation in the production UI must invalidate refresh tokens.

## Migration from static bearer

1. Ship introspection endpoint in production (gated, own PR + tests).
2. Register this service as a confidential client; client id/secret only
   via env vars (`--oauth-client-id-env/--oauth-client-secret-env` name
   them; values never in repo/config/logs).
3. Deploy intelligence service with OAuth config; static token env unset
   (both set = startup error, by design).
4. Fresh consent per agent for the new scopes; verify read-only first,
   then write, per agent.
5. Remove static-token deployments; keep stdio transport for local dev.

## Rollback

- This repo: unset OAuth config → static/localhost behaviour returns;
  no data migration involved.
- Production: disable/remove the introspection endpoint and the client
  registration; existing board OAuth is unaffected because scopes/clients
  are additive. Board production must stay functional throughout.

## Open decisions for Markus

1. Introspection endpoint in production vs in-process integration vs JWT?
2. Standalone intelligence URL/resource vs integrated under
   projectsheets.ailinux.me?
3. New scopes + fresh consent (recommended) vs legacy-scope mapping?
4. Granted-projects claim in introspection response (name/format) vs
   server-side lookup by subject?
5. Token lifetimes + introspection caching tolerance?
6. Dashboard: same OAuth bearer (API-style) or browser session/OIDC login
   for humans? (Slice 5 dashboard accepts the bearer token only.)

## Implemented in Slice 5 (this repo)

`oauth.py` (config, RFC 9728 metadata, RFC 7662 client with injectable
fetcher, HTTPS-or-localhost only, timeout/size cap, secret hygiene),
HTTP integration (metadata endpoint incl. path-inserted form, 401/403
challenges, scope→tool authorization, claim intersection, read-token
tools/list filtering), CLI flags/env, mutually-exclusive auth modes.
Fake-introspection tests cover the matrix; no production token was used.
