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
import time

from .core import Agent, IntelligenceError, Project, Store
from .github_client import GitHubClient, ingest_snapshot
from .http_server import serve as http_serve
from .mcp_server import MCPServer
from .oauth import OAuthConfig
from .persistence import PersistentStore


def _parse_granted(raw: str) -> list:
    granted = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        granted.append(int(part) if part.lstrip("-").isdigit() else part)
    return granted


def _build_store(db: str | None, seed_demo: bool, artifact_dir=None):
    if db:
        store = PersistentStore(db, artifact_dir=artifact_dir)
    else:
        store = Store(artifact_dir=artifact_dir)
    if seed_demo and 1 not in store.projects:
        store.add_project(Project(
            id=1, name="projectsheets-intelligence",
            description="Demo project (seeded): autonomous project intelligence",
            goals=["Verified knowledge", "Evidence-based completion"],
            approvals=[{"id": "demo-approval", "title": "Approve demo deploy",
                        "status": "pending"}],
            required_tests=["python3 -m unittest discover -s tests"],
            github_url="https://github.com/derleiti/projectsheets-intelligence"))
        store.register_agent(Agent(
            id="demo-agent", capabilities=["python", "mcp"], technologies=["python"],
            permissions=[1], budget=100.0, workload=1,
            history=[{"task": "seed", "result": "success"}]))
        store.add_dependency(1, "projectsheets-production", "mcp", ">=1.0")
        task = store.add_task(1, "Demo evidence lifecycle", origin="seed-demo")
        store.transition(task.id, "CLAIMED", {"agent": "demo-agent"}, actor="demo-agent")
        store.transition(task.id, "IMPLEMENTED",
                         {"implementation_ref": "seed"}, actor="demo-agent")
        store.propose(task.id, "demo-agent", 2.0, "low", 0.9, ["python"],
                      "smallest maintainable slice")
        store.add_memory(1, "decision", "Stdlib only", "No external dependencies.",
                         origin="seed-demo", author="demo-agent", confidence=0.9)
        health = store.project_health(1, {
            "open_issues": 1, "open_pull_requests": 0,
            "ci": {"status": "success", "finished_at": time.time() - 60,
                   "source": "seed-demo"},
            "timestamp": time.time(), "source": "seed-demo"})
        store.record_health(1, health, {"repository": "derleiti/projectsheets-intelligence",
                                        "workflow_runs": [{
                                            "name": "CI", "status": "completed",
                                            "conclusion": "success",
                                            "head_sha": "seeddemo",
                                            "updated_at": time.time() - 60,
                                            "html_url": "https://github.com/derleiti/projectsheets-intelligence/actions"}]})
    return store


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="projectsheets-intelligence")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="HTTP MCP server (POST /v1/mcp)")
    p_serve.add_argument("--db", help="SQLite database path (persistence)")
    p_serve.add_argument("--artifact-dir",
                         help="artifact byte storage dir "
                              "(default: <db-dir>/artifacts)")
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
    p_serve.add_argument("--doc-allowed-hosts",
                         help="comma-separated doc-source host allowlist "
                              "(default: built-in documentation hosts)")
    # Slice 5 OAuth resource-server mode (alternative to static token).
    # Non-secret config may come from PROJECTSHEETS_INTEL_OAUTH_* env vars;
    # client id/secret only via the env vars named by the *-env flags.
    p_serve.add_argument("--oauth-resource",
                         help="resource identifier, e.g. https://host/v1/mcp")
    p_serve.add_argument("--oauth-authorization-server", action="append",
                         default=[], help="issuer URL (repeatable)")
    p_serve.add_argument("--oauth-introspection-url",
                         help="RFC 7662 introspection endpoint")
    p_serve.add_argument("--oauth-client-id-env",
                         default="PROJECTSHEETS_INTEL_OAUTH_CLIENT_ID")
    p_serve.add_argument("--oauth-client-secret-env",
                         default="PROJECTSHEETS_INTEL_OAUTH_CLIENT_SECRET")
    p_serve.add_argument("--oauth-read-scope", default="projectsheets:read")
    p_serve.add_argument("--oauth-write-scope",
                         default="projectsheets:write")
    p_serve.add_argument("--oauth-admin-scope",
                         default="projectsheets:admin")
    p_serve.add_argument("--oauth-granted-claim", default="granted_projects")
    p_serve.add_argument("--oauth-allow-server-granted-without-claim",
                         action="store_true",
                         help="allow writes when token has no granted claim")
    p_serve.add_argument("--oauth-allow-missing-exp", action="store_true")
    p_serve.add_argument("--oauth-allow-missing-aud", action="store_true")

    p_stdio = sub.add_parser("stdio", help="stdio JSON-RPC server")
    p_stdio.add_argument("--db", help="SQLite database path (persistence)")
    p_stdio.add_argument("--artifact-dir",
                         help="artifact byte storage dir "
                              "(default: <db-dir>/artifacts)")
    p_stdio.add_argument("--granted-projects", default="1")
    p_stdio.add_argument("--agent-id", default="stdio-agent")
    p_stdio.add_argument("--seed-demo", action="store_true")
    p_stdio.add_argument("--doc-allowed-hosts",
                         help="comma-separated doc-source host allowlist")

    p_snap = sub.add_parser("snapshot", help="live GitHub/CI snapshot owner/repo")
    p_snap.add_argument("repository", help="owner/repo")
    p_snap.add_argument("--ingest", action="store_true",
                        help="ingest into health + deduped tasks")
    p_snap.add_argument("--db", help="SQLite database path (persistence)")
    p_snap.add_argument("--project-id", default="1")
    p_snap.add_argument("--granted-projects", default="1")
    p_snap.add_argument("--github-token-env", default="GITHUB_TOKEN",
                        help="env var holding an optional GitHub token")
    p_snap.add_argument("--agent-id", default="cli-agent")
    p_snap.add_argument("--seed-demo", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "snapshot":
        owner, _, repo = args.repository.partition("/")
        client = GitHubClient(token_env=args.github_token_env)
        try:
            snap = client.snapshot(owner, repo)
            if not args.ingest:
                print(json.dumps(snap, indent=2, default=str))
                return 0
            granted = _parse_granted(args.granted_projects)
            pid = int(args.project_id) if str(args.project_id).lstrip("-").isdigit() \
                else args.project_id
            if pid not in granted:
                raise IntelligenceError("forbidden", "project not in --granted-projects")
            store = _build_store(args.db, args.seed_demo)
            if pid not in store.projects:
                store.add_project(Project(
                    id=pid, name=repo,
                    github_url=f"https://github.com/{owner}/{repo}"))
            out = ingest_snapshot(store, pid, snap, actor=args.agent_id)
            if isinstance(store, PersistentStore):
                store.close()
            print(json.dumps(out, indent=2, default=str))
            return 0
        except IntelligenceError as exc:
            print(json.dumps({"error": {"code": exc.code, "message": exc.message}}),
                  file=sys.stderr)
            return 2
    granted = _parse_granted(args.granted_projects)
    store = _build_store(args.db, args.seed_demo,
                         artifact_dir=getattr(args, "artifact_dir", None))
    doc_hosts = ([h.strip().lower() for h in
                  args.doc_allowed_hosts.split(",") if h.strip()]
                 if getattr(args, "doc_allowed_hosts", None) else None)
    server = MCPServer(store, granted_projects=granted, agent_id=args.agent_id,
                       doc_allowed_hosts=doc_hosts)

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
    oauth = None
    resource = args.oauth_resource or os.environ.get(
        "PROJECTSHEETS_INTEL_OAUTH_RESOURCE")
    introspection = args.oauth_introspection_url or os.environ.get(
        "PROJECTSHEETS_INTEL_OAUTH_INTROSPECTION_URL")
    issuers = args.oauth_authorization_server or [
        x for x in os.environ.get(
            "PROJECTSHEETS_INTEL_OAUTH_AUTHORIZATION_SERVERS",
            "").split(",") if x]
    if resource or introspection or issuers:
        if not (resource and introspection and issuers):
            print(json.dumps({"error": {"code": "invalid_config",
                  "message": "OAuth mode needs --oauth-resource, "
                  "--oauth-introspection-url and at least one "
                  "--oauth-authorization-server"}}), file=sys.stderr)
            return 2
        if token:
            print(json.dumps({"error": {"code": "invalid_config",
                  "message": "static bearer token and OAuth mode are "
                  "mutually exclusive"}}), file=sys.stderr)
            return 2
        try:
            oauth = OAuthConfig(
                resource=resource, authorization_servers=issuers,
                introspection_url=introspection,
                read_scope=args.oauth_read_scope,
                write_scope=args.oauth_write_scope,
                admin_scope=args.oauth_admin_scope,
                granted_claim=args.oauth_granted_claim,
                client_id_env=args.oauth_client_id_env,
                client_secret_env=args.oauth_client_secret_env,
                allow_server_granted_without_claim=(
                    args.oauth_allow_server_granted_without_claim),
                allow_missing_exp=args.oauth_allow_missing_exp,
                allow_missing_aud=args.oauth_allow_missing_aud)
        except ValueError as exc:
            print(json.dumps({"error": {"code": "invalid_config",
                  "message": str(exc)}}), file=sys.stderr)
            return 2
    httpd = http_serve(server, host=args.host, port=args.port, token=token,
                       allowed_origin=args.allowed_origin, oauth=oauth)
    print(f"projectsheets-intelligence listening on "
          f"http://{args.host}:{args.port}/v1/mcp "
          f"(granted={granted}, "
          f"auth={'oauth' if oauth else 'token' if token else 'none'}, "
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
