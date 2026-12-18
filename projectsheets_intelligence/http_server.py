"""HTTP MCP transport (stdlib http.server only).

POST /v1/mcp   JSON-RPC 2.0: initialize, ping, tools/list, tools/call,
               dispatched to the same MCPServer as the stdio transport, so
               authorization, pagination and structured errors are identical.
GET  /health   {"ok": true, "version": ...}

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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__
from .mcp_server import MCPServer

MAX_BODY_BYTES = 1_000_000
MCP_PATH = "/v1/mcp"


def make_handler(mcp: MCPServer, token: str | None = None,
                 allowed_origin: str | None = None,
                 max_body: int = MAX_BODY_BYTES):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "projectsheets-intelligence"

        def log_message(self, fmt, *args):  # keep stderr, never log headers
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

        # -- helpers -------------------------------------------------------
        def _send_json(self, status: int, payload: dict | None):
            body = b"" if payload is None else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            # One request per connection: unread bodies (413/404/401) can
            # never be misparsed as the next request on a kept-alive socket.
            self.send_header("Connection", "close")
            self.close_connection = True
            origin = self.headers.get("Origin")
            if allowed_origin and origin == allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _error(self, status: int, code: str, message: str):
            self._send_json(status, {"error": {"code": code, "message": message}})

        def _authorized(self) -> bool:
            if token is None:
                return True
            header = self.headers.get("Authorization", "")
            presented = header[7:] if header.startswith("Bearer ") else ""
            return bool(presented) and hmac.compare_digest(presented, token)

        # -- routes ----------------------------------------------------------
        def do_GET(self):
            if self.path == "/health":
                self._send_json(200, {"ok": True, "version": __version__})
            else:
                self._error(404, "not_found", f"unknown path: {self.path}")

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
            if not self._authorized():
                self._drain(length)
                self._error(401, "unauthorized", "missing or invalid bearer token")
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
            response = mcp.handle(request)
            if response is None:  # notification
                self._send_json(202, None)
            else:
                self._send_json(200, response)

    return Handler


def serve(mcp: MCPServer, host: str = "127.0.0.1", port: int = 8765,
          token: str | None = None, allowed_origin: str | None = None,
          max_body: int = MAX_BODY_BYTES) -> ThreadingHTTPServer:
    if token is None:
        print("WARNING: no bearer token configured; keep this server on "
              "localhost only.", file=sys.stderr)
    if host not in ("127.0.0.1", "localhost", "::1") and token is None:
        print("WARNING: binding non-localhost without a bearer token.",
              file=sys.stderr)
    httpd = ThreadingHTTPServer((host, port),
                                make_handler(mcp, token, allowed_origin, max_body))
    return httpd
