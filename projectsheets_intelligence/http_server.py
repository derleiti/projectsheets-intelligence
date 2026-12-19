"""HTTP MCP transport (stdlib http.server only).

POST /v1/mcp   JSON-RPC 2.0: initialize, ping, tools/list, tools/call,
               dispatched to the same MCPServer as the stdio transport, so
               authorization, pagination and structured errors are identical.
GET  /health   {"ok": true, "version": ...}
GET  /dashboard[/project/<id>]  server-rendered HTML (Slice 4), same auth,
               granted-projects filtering, escaped content, security headers

Security defaults:
- Binds localhost unless told otherwise.
- Optional bearer token: the token value comes from an environment variable
  (named via CLI, never hardcoded, never logged); compared in constant time.
  When configured, missing/wrong token -> 401. When not configured, the
  server warns loudly and should stay on localhost.
- Bounded request size, JSON content type required, structured errors.
- No CORS wildcard: an exact allowed origin may be configured; otherwise no
  CORS headers are sent at all.
"""
from __future__ import annotations

import hmac
import json
import sys
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__
from .dashboard import render_portfolio, render_project
from .mcp_server import MCPServer, TOOLS
from .oauth import AuthError, IntrospectionClient, OAuthConfig, Principal

READ_ONLY_TOOLS = {t["name"] for t in TOOLS
                   if t["annotations"]["readOnlyHint"]}

# 10 MiB artifact as Base64 is ~14 MB on the wire; bound stays finite.
MAX_BODY_BYTES = 15_000_000
MCP_PATH = "/v1/mcp"


def make_handler(mcp: MCPServer, token: str | None = None,
                 allowed_origin: str | None = None,
                 max_body: int = MAX_BODY_BYTES,
                 oauth: OAuthConfig | None = None):
    if token is not None and oauth is not None:
        raise ValueError("static bearer token and OAuth mode are mutually "
                         "exclusive")
    introspection = IntrospectionClient(oauth) if oauth else None
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "projectsheets-intelligence"

        def log_message(self, fmt, *args):  # keep stderr, never log headers
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

        # -- helpers -------------------------------------------------------
        def _send_json(self, status: int, payload: dict | None, extra=None):
            body = b"" if payload is None else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            # One request per connection: unread bodies (413/404/401) can
            # never be misparsed as the next request on a kept-alive socket.
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.close_connection = True
            origin = self.headers.get("Origin")
            if allowed_origin and origin == allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _error(self, status: int, code: str, message: str, extra=None):
            self._send_json(status, {"error": {"code": code,
                                               "message": message}},
                            extra=extra)

        def _auth_error(self, exc: AuthError, scope=None):
            extra = {}
            if oauth is not None and exc.status in (401, 403):
                extra["WWW-Authenticate"] = oauth.www_authenticate(
                    scope=scope or (oauth.read_scope if exc.status == 401
                                    else None),
                    error="insufficient_scope" if exc.status == 403
                    else "invalid_token")
            self._error(exc.status, exc.code, exc.message, extra=extra)

        def _principal(self) -> Principal:
            """Authenticate; raises AuthError. Static/no-auth -> full local
            principal (localhost dev behaviour unchanged)."""
            if oauth is None:
                if token is not None and not self._authorized():
                    raise AuthError(401, "unauthorized",
                                    "missing or invalid bearer token")
                return Principal(subject=mcp.agent_id)
            header = self.headers.get("Authorization", "")
            presented = header[7:] if header.startswith("Bearer ") else ""
            return introspection.authenticate(presented)

        def _authorized(self) -> bool:
            if token is None:
                return True
            header = self.headers.get("Authorization", "")
            presented = header[7:] if header.startswith("Bearer ") else ""
            return bool(presented) and hmac.compare_digest(presented, token)

        def _send_html(self, status: int, text: str):
            body = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.close_connection = True
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; "
                             "base-uri 'none'; form-action 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        # -- routes ----------------------------------------------------------
        def do_GET(self):
            parsed = urlparse(self.path)
            if oauth is not None and parsed.path in (
                    "/.well-known/oauth-protected-resource",
                    "/.well-known/oauth-protected-resource/v1/mcp"):
                self._send_json(200, oauth.metadata())
                return
            if parsed.path == "/health":
                self._send_json(200, {"ok": True, "version": __version__})
                return
            if parsed.path == "/dashboard" or parsed.path.startswith("/dashboard/project/"):
                try:
                    principal = self._principal()
                except AuthError as exc:
                    self._auth_error(exc)
                    return
                if not principal.has("read"):
                    self._auth_error(AuthError(
                        403, "insufficient_scope",
                        "read scope required for dashboard"),
                        scope=oauth.read_scope if oauth else None)
                    return
                query = parse_qs(parsed.query)
                try:
                    limit = min(100, max(1, int(query.get("limit", ["50"])[0])))
                    offset = max(0, int(query.get("offset", ["0"])[0]))
                except ValueError:
                    self._error(400, "invalid", "limit/offset must be integers")
                    return
                effective = principal.effective_granted(mcp.granted, "read")
                granted = sorted(effective, key=str)
                if parsed.path == "/dashboard":
                    self._send_html(200, render_portfolio(
                        mcp.store, granted, limit=limit, offset=offset))
                    return
                raw = parsed.path.rsplit("/", 1)[-1]
                pid = int(raw) if raw.lstrip("-").isdigit() else raw
                if pid not in effective or pid not in mcp.store.projects:
                    # Generic 404: never leak whether a foreign project exists.
                    self._send_html(404, "<!DOCTYPE html><title>Not found</title>"
                                         "<p>Not found.</p>")
                    return
                self._send_html(200, render_project(
                    mcp.store, pid, limit=limit, offset=offset))
                return
            self._error(404, "not_found", f"unknown path: {parsed.path}")

        def do_OPTIONS(self):
            origin = self.headers.get("Origin")
            if allowed_origin and origin == allowed_origin:
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Access-Control-Allow-Methods", "POST, GET")
                self.send_header("Access-Control-Allow-Headers",
                                 "Content-Type, Authorization")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._error(403, "forbidden", "CORS not enabled for this origin")

        def _drain(self, length: int):
            """Discard an already-announced body (bounded) before an error
            response, so the client is not still sending when we close
            (that races into BrokenPipe on the client side)."""
            remaining = min(length, 4 * max_body)
            try:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except OSError:
                pass

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._error(400, "invalid", "bad Content-Length")
                return
            if self.path != MCP_PATH:
                self._drain(length)
                self._error(404, "not_found", f"unknown path: {self.path}")
                return
            try:
                principal = self._principal()
            except AuthError as exc:
                self._drain(length)
                self._auth_error(exc)
                return
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if ctype != "application/json":
                self._drain(length)
                self._error(415, "unsupported_media_type",
                            "Content-Type must be application/json")
                return
            if length > max_body:
                self._drain(length)
                self._error(413, "too_large",
                            f"request body exceeds {max_body} bytes")
                return
            raw = self.rfile.read(length) if length else b""
            try:
                request = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"jsonrpc": "2.0", "id": None,
                                      "error": {"code": -32700,
                                                "message": "parse error"}})
                return
            if not isinstance(request, dict):
                self._send_json(400, {"jsonrpc": "2.0", "id": None,
                                      "error": {"code": -32600,
                                                "message": "invalid request"}})
                return
            if oauth is not None:
                level, required = "read", oauth.read_scope
                if request.get("method") == "tools/call":
                    name = (request.get("params") or {}).get("name")
                    if name not in READ_ONLY_TOOLS:
                        level, required = "write", oauth.write_scope
                if not principal.has(level):
                    self._auth_error(AuthError(
                        403, "insufficient_scope",
                        f"{level} scope required"), scope=required)
                    return
                effective = principal.effective_granted(mcp.granted, level)
                view = MCPServer(mcp.store, granted_projects=effective,
                                 agent_id=principal.subject,
                                 github_client=mcp.github,
                                 is_owner=principal.has("admin"))
                if request.get("method") == "tools/list" and \
                        not principal.has("write"):
                    tools = [t for t in TOOLS
                             if t["name"] in READ_ONLY_TOOLS]
                    self._send_json(200, {"jsonrpc": "2.0",
                                          "id": request.get("id"),
                                          "result": {"tools": tools}})
                    return
                response = view.handle(request)
            else:
                response = mcp.handle(request)
            if response is None:  # notification
                self._send_json(202, None)
            else:
                self._send_json(200, response)

    return Handler


def serve(mcp: MCPServer, host: str = "127.0.0.1", port: int = 8765,
          token: str | None = None, allowed_origin: str | None = None,
          max_body: int = MAX_BODY_BYTES,
          oauth: OAuthConfig | None = None) -> ThreadingHTTPServer:
    if token is not None and oauth is not None:
        raise ValueError("static bearer token and OAuth mode are mutually "
                         "exclusive")
    if token is None and oauth is None:
        print("WARNING: no bearer token configured; keep this server on "
              "localhost only.", file=sys.stderr)
    if host not in ("127.0.0.1", "localhost", "::1") and \
            token is None and oauth is None:
        print("WARNING: binding non-localhost without a bearer token.",
              file=sys.stderr)
    httpd = ThreadingHTTPServer(
        (host, port),
        make_handler(mcp, token, allowed_origin, max_body, oauth=oauth))
    return httpd
