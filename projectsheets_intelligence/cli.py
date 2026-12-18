"""CLI: `python -m projectsheets_intelligence serve|stdio`.

serve  HTTP MCP transport on POST /v1/mcp + GET /health.
stdio  line-delimited JSON-RPC on stdin/stdout (Slice 1 transport).

Both accept --db for SQLite persistence and --granted-projects for the
server-side authorization set. The bearer token is read from an environment
variable (--token-env names it); token values never appear on the command
line, in config files, or in logs.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .core import Agent, Project, Store
from .http_server import serve as http_serve
from .mcp_server import MCPServer
from .persistence import PersistentStore


def _parse_granted(raw: str) -> list:
    granted = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        granted.append(int(part) if part.lstrip("-").isdigit() else part)
    return granted


def _build_store(db: str | None, seed_demo: bool):
    store = PersistentStore(db) if db else Store()
    if seed_demo and 1 not in store.projects:
        store.add_project(Project(
            id=1, name="projectsheets-intelligence",
            description="Demo project (seeded)"))
        store.register_agent(Agent(id="demo-agent", capabilities=["python"],
                                   permissions=[1]))
    return store


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="projectsheets-intelligence")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="HTTP MCP server (POST /v1/mcp)")
    p_serve.add_argument("--db", help="SQLite database path (persistence)")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--granted-projects", default="1",
                         help="comma-separated project ids this server may access")
    p_serve.add_argument("--token-env", default="PROJECTSHEETS_INTEL_TOKEN",
                         help="env var holding the bearer token (optional)")
    p_serve.add_argument("--allowed-origin",
                         help="exact CORS origin to allow (default: none)")
    p_serve.add_argument("--agent-id", default="http-agent")
    p_serve.add_argument("--seed-demo", action="store_true",
                         help="create demo project 1 if absent")

    p_stdio = sub.add_parser("stdio", help="stdio JSON-RPC server")
    p_stdio.add_argument("--db", help="SQLite database path (persistence)")
    p_stdio.add_argument("--granted-projects", default="1")
    p_stdio.add_argument("--agent-id", default="stdio-agent")
    p_stdio.add_argument("--seed-demo", action="store_true")

    args = parser.parse_args(argv)
    granted = _parse_granted(args.granted_projects)
    store = _build_store(args.db, args.seed_demo)
    server = MCPServer(store, granted_projects=granted, agent_id=args.agent_id)

    if args.command == "stdio":
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError:
                print(json.dumps({"jsonrpc": "2.0", "id": None,
                                  "error": {"code": -32700,
                                            "message": "parse error"}}),
                      flush=True)
                continue
            response = server.handle(request)
            if response is not None:
                print(json.dumps(response, default=str), flush=True)
        return 0

    token = os.environ.get(args.token_env) or None
    httpd = http_serve(server, host=args.host, port=args.port, token=token,
                       allowed_origin=args.allowed_origin)
    print(f"projectsheets-intelligence listening on "
          f"http://{args.host}:{args.port}/v1/mcp "
          f"(granted={granted}, auth={'token' if token else 'none'}, "
          f"db={args.db or 'in-memory'})", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if isinstance(store, PersistentStore):
            store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
