"""OAuth 2.0 resource-server auth (Slice 5, stdlib only).

This server is a *resource server*: it never issues tokens. In OAuth mode it
validates bearer tokens via RFC 7662 introspection against a configured
authorization server and publishes RFC 9728 protected-resource metadata.

Honest production note (verified 2026-12-18, see docs/OAUTH-DESIGN.md): the
live ProjectSheets authorization server discovery document does NOT advertise
an ``introspection_endpoint`` yet, so this mode cannot validate production
tokens until that endpoint exists (or an equivalent in-process/shared-store
integration is chosen). Nothing here touches production auth.

Secrets: the introspection client id/secret are read only from environment
variables named in the config; bearer tokens and client secrets are never
logged, stored, or echoed in errors/responses.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

MAX_INTROSPECTION_BYTES = 64_000
# Explicit UA: the urllib default ("Python-urllib/x.y") is blocked by
# Cloudflare (error 1010) in front of the production introspection
# endpoint, which made every gateway intel_* call fail auth_unavailable
# (live-verified 2026-12-19).
USER_AGENT = "projectsheets-intelligence/0.5.0"


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass
class OAuthConfig:
    resource: str                       # e.g. https://host/v1/mcp
    authorization_servers: list         # issuer URLs (allowlist)
    introspection_url: str
    read_scope: str = "projectsheets:read"
    write_scope: str = "projectsheets:write"
    admin_scope: str = "projectsheets:admin"
    granted_claim: str = "granted_projects"
    client_id_env: str = "PROJECTSHEETS_INTEL_OAUTH_CLIENT_ID"
    client_secret_env: str = "PROJECTSHEETS_INTEL_OAUTH_CLIENT_SECRET"
    allow_server_granted_without_claim: bool = False
    allow_missing_exp: bool = False
    allow_missing_aud: bool = False
    timeout: float = 5.0
    fetcher: object = None              # injectable for tests
    clock: object = None                # injectable for tests

    def __post_init__(self):
        if not self.resource or not self.introspection_url:
            raise ValueError("oauth resource and introspection_url are required")
        if not self.authorization_servers:
            raise ValueError("at least one authorization server is required")
        for url in [self.resource, self.introspection_url,
                    *self.authorization_servers]:
            _require_https_or_localhost(url)
        scopes = [self.read_scope, self.write_scope, self.admin_scope]
        if len(set(scopes)) != 3 or not all(scopes):
            raise ValueError("read/write/admin scopes must be distinct")

    @property
    def scopes_supported(self):
        return [self.read_scope, self.write_scope, self.admin_scope]

    @property
    def metadata_url(self) -> str:
        """RFC 9728 metadata URL for this resource (path-inserted form)."""
        parts = urllib.parse.urlsplit(self.resource)
        path = "/.well-known/oauth-protected-resource" + (
            parts.path if parts.path not in ("", "/") else "")
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, path, "", ""))

    def metadata(self) -> dict:
        return {"resource": self.resource,
                "authorization_servers": list(self.authorization_servers),
                "scopes_supported": self.scopes_supported,
                "bearer_methods_supported": ["header"]}

    def www_authenticate(self, scope: str | None = None,
                         error: str | None = None) -> str:
        parts = [f'resource_metadata="{self.metadata_url}"']
        if scope:
            parts.append(f'scope="{scope}"')
        if error:
            parts.append(f'error="{error}"')
        return "Bearer " + ", ".join(parts)


@dataclass
class Principal:
    subject: str
    scopes: set = field(default_factory=set)
    granted_claim: set | None = None    # None = claim absent
    config: OAuthConfig | None = None

    def has(self, level: str) -> bool:
        if self.config is None:         # static/no-auth local principal
            return True
        c = self.config
        if level == "read":
            return bool(self.scopes & {c.read_scope, c.write_scope,
                                       c.admin_scope})
        if level == "write":
            return bool(self.scopes & {c.write_scope, c.admin_scope})
        if level == "admin":
            return c.admin_scope in self.scopes
        return False

    def effective_granted(self, server_granted: set, level: str) -> set:
        """Claim ∩ server list; no claim -> server list for reads only,
        writes denied unless explicitly configured."""
        if self.config is None:
            return set(server_granted)
        if self.granted_claim is not None:
            return set(server_granted) & self.granted_claim
        if level == "read" or self.config.allow_server_granted_without_claim:
            return set(server_granted)
        return set()


def _require_https_or_localhost(url: str):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        return
    if parts.scheme == "http" and parts.hostname in (
            "127.0.0.1", "localhost", "::1"):
        return
    raise ValueError(f"URL must be https (http only for localhost): {url}")


def _default_fetcher(url, body: bytes, headers: dict, timeout: float):
    headers = {**headers, "User-Agent": headers.get("User-Agent")
               or USER_AGENT}
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_INTROSPECTION_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(MAX_INTROSPECTION_BYTES + 1)


def _parse_granted(value):
    if value is None:
        return None
    if isinstance(value, str):
        items = value.replace(",", " ").split()
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise AuthError(401, "invalid_token", "granted claim has bad type")
    out = set()
    for item in items:
        if isinstance(item, bool) or not isinstance(item, (int, str)):
            raise AuthError(401, "invalid_token", "granted claim has bad item")
        out.add(int(item) if str(item).lstrip("-").isdigit() else item)
    return out


class IntrospectionClient:
    def __init__(self, config: OAuthConfig):
        self.config = config

    def authenticate(self, token: str) -> Principal:
        c = self.config
        if not token:
            raise AuthError(401, "invalid_token", "missing bearer token")
        body = urllib.parse.urlencode(
            {"token": token, "token_type_hint": "access_token"}).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded",
                   "Accept": "application/json",
                   "User-Agent": USER_AGENT}
        client_id = os.environ.get(c.client_id_env)
        client_secret = os.environ.get(c.client_secret_env)
        if client_id:
            creds = f"{client_id}:{client_secret or ''}".encode()
            headers["Authorization"] = "Basic " + \
                base64.b64encode(creds).decode()
        fetcher = c.fetcher or _default_fetcher
        try:
            status, raw = fetcher(c.introspection_url, body, headers,
                                  c.timeout)
        except Exception:
            raise AuthError(503, "auth_unavailable",
                            "token introspection unavailable") from None
        if len(raw) > MAX_INTROSPECTION_BYTES:
            raise AuthError(503, "auth_unavailable",
                            "introspection response too large")
        if status != 200:
            raise AuthError(503, "auth_unavailable",
                            f"introspection endpoint returned {status}")
        try:
            claims = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise AuthError(503, "auth_unavailable",
                            "introspection response not JSON") from None
        if not isinstance(claims, dict) or claims.get("active") is not True:
            raise AuthError(401, "invalid_token", "token is not active")
        now = (c.clock or time.time)()
        exp = claims.get("exp")
        if exp is None:
            if not c.allow_missing_exp:
                raise AuthError(401, "invalid_token", "token has no exp")
        elif not isinstance(exp, (int, float)) or exp <= now:
            raise AuthError(401, "invalid_token", "token expired")
        nbf = claims.get("nbf")
        if isinstance(nbf, (int, float)) and nbf > now + 60:
            raise AuthError(401, "invalid_token", "token not yet valid")
        iss = claims.get("iss")
        if iss not in c.authorization_servers:
            raise AuthError(401, "invalid_token", "issuer not allowlisted")
        aud = claims.get("aud")
        audiences = [aud] if isinstance(aud, str) else \
            list(aud) if isinstance(aud, list) else []
        if c.resource not in audiences and not (
                not audiences and c.allow_missing_aud):
            raise AuthError(401, "invalid_token",
                            "token audience does not include this resource")
        scope_raw = claims.get("scope") or ""
        scopes = set(scope_raw.split()) if isinstance(scope_raw, str) \
            else set(scope_raw) if isinstance(scope_raw, list) else set()
        subject = str(claims.get("sub") or claims.get("client_id")
                      or "oauth-client")
        return Principal(subject=subject, scopes=scopes,
                         granted_claim=_parse_granted(
                             claims.get(c.granted_claim)),
                         config=c)
