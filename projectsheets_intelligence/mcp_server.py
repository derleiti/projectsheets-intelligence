"""Stdio JSON-RPC MCP server for ProjectSheets Intelligence (stdlib only).

Implements initialize, ping, tools/list, tools/call. Every tools/call is
authorized server-side against the caller's granted project set; cross-project
access is denied with a structured error. Tool names are namespaced to avoid
colliding with the existing production ProjectSheets tools (board_*, source_*).
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict

from .core import SCHEMA_VERSION, Agent, IntelligenceError, Project, Store
from .github_client import GitHubClient, check_repo_match, ingest_snapshot

PROTOCOL_VERSION = "2024-11-05"


def _tool(name, description, properties, required, read_only):
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties,
                            "required": required, "additionalProperties": False},
            "annotations": {"title": name, "readOnlyHint": read_only,
                            "destructiveHint": False, "idempotentHint": read_only,
                            "openWorldHint": False}}


PID = {"project_id": {"type": ["integer", "string"]}}
PAGE = {"limit": {"type": "integer", "minimum": 1, "maximum": 200},
        "offset": {"type": "integer", "minimum": 0}}

TOOLS = [
    _tool("intel_project_context", "Structured, bounded, credential-free context package.",
          {**PID, "sections": {"type": "array", "items": {"type": "string"}},
           "max_chars": {"type": "integer", "minimum": 500}}, ["project_id"], True),
    _tool("intel_memory_add", "Add versioned knowledge (starts unverified).",
          {**PID, "kind": {"type": "string"}, "title": {"type": "string"},
           "body": {"type": "string"}, "origin": {"type": "string"},
           "author": {"type": "string"}, "confidence": {"type": "number"}},
          ["project_id", "kind", "title", "body", "origin", "author"], False),
    _tool("intel_memory_list", "List knowledge items (paginated).",
          {**PID, "kind": {"type": "string"}, **PAGE}, ["project_id"], True),
    _tool("intel_memory_verify", "Verify knowledge with evidence (audited).",
          {**PID, "item_id": {"type": "string"}, "evidence": {"type": "string"}},
          ["project_id", "item_id", "evidence"], False),
    _tool("intel_dependency_add", "Add typed dependency edge.",
          {**PID, "source": {}, "target": {}, "kind": {"type": "string"},
           "constraint": {"type": "string"}}, ["project_id", "source", "target", "kind"], False),
    _tool("intel_dependency_graph", "Edges, cycles, conflicts.",
          dict(PID), ["project_id"], True),
    _tool("intel_dependency_impact", "Transitive dependents of a target.",
          {**PID, "target": {}}, ["project_id", "target"], True),
    _tool("intel_impact_analysis", "Impact of a proposed change.",
          {**PID, "proposed_change": {"type": "object"}},
          ["project_id", "proposed_change"], True),
    _tool("intel_task_generate", "Generate deduplicated tasks from findings (no auto merge/deploy).",
          {**PID, "findings": {"type": "array"}}, ["project_id", "findings"], False),
    _tool("intel_evidence_transition", "Advance task stage with required evidence.",
          {**PID, "task_id": {"type": "string"}, "to_stage": {"type": "string"},
           "evidence": {"type": "object"}},
          ["project_id", "task_id", "to_stage", "evidence"], False),
    _tool("intel_agent_match", "Recommend agents (never expands permissions).",
          {**PID, "required_capabilities": {"type": "array", "items": {"type": "string"}}},
          ["project_id", "required_capabilities"], True),
    _tool("intel_negotiation_propose", "Submit a negotiation proposal.",
          {**PID, "task_id": {"type": "string"}, "agent": {"type": "string"},
           "effort_hours": {"type": "number"}, "risk": {"type": "string"},
           "confidence": {"type": "number"}, "resources": {"type": "array"},
           "strategy": {"type": "string"}},
          ["project_id", "task_id", "agent", "effort_hours", "risk", "confidence", "strategy"],
          False),
    _tool("intel_negotiation_list", "List proposals for a task (paginated).",
          {**PID, "task_id": {"type": "string"}, **PAGE}, ["project_id", "task_id"], True),
    _tool("intel_project_health", "Transparent health indicators from a snapshot.",
          {**PID, "snapshot": {"type": "object"}}, ["project_id", "snapshot"], True),
    _tool("intel_knowledge_publish", "Publish a finding (stays unverified).",
          {**PID, "title": {"type": "string"}, "body": {"type": "string"},
           "origin": {"type": "string"}, "author": {"type": "string"}},
          ["project_id", "title", "body", "origin", "author"], False),
    _tool("intel_knowledge_list", "List shared knowledge (paginated).",
          {**PID, **PAGE}, ["project_id"], True),
    _tool("intel_knowledge_verify", "Verify shared knowledge with evidence (audited).",
          {**PID, "knowledge_id": {"type": "string"}, "evidence": {"type": "string"}},
          ["project_id", "knowledge_id", "evidence"], False),
    _tool("intel_github_snapshot", "Live GitHub/CI snapshot for owner/repo (read-only).",
          {**PID, "owner": {"type": "string"}, "repo": {"type": "string"}},
          ["project_id", "owner", "repo"], True),
    _tool("intel_github_ingest", "Ingest GitHub/CI snapshot into health + deduped tasks (no auto merge/deploy).",
          {**PID, "owner": {"type": "string"}, "repo": {"type": "string"}},
          ["project_id", "owner", "repo"], False),
]


class MCPServer:
    def __init__(self, store: Store, granted_projects, agent_id="anonymous", github_client=None):
        self.github = github_client or GitHubClient()
        self.store = store
        self.granted = set(granted_projects)
        self.agent_id = agent_id

    def handle(self, request: dict) -> dict | None:
        method, rid = request.get("method"), request.get("id")
        if rid is None:  # notification
            return None
        try:
            if method == "initialize":
                result = {"protocolVersion": PROTOCOL_VERSION,
                          "capabilities": {"tools": {}},
                          "serverInfo": {"name": "projectsheets-intelligence",
                                         "version": SCHEMA_VERSION}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = request.get("params") or {}
                result = self._call(params.get("name"), params.get("arguments") or {})
            else:
                return self._error(rid, -32601, f"method not found: {method}")
        except IntelligenceError as exc:
            result = {"isError": True,
                      "structuredContent": {"error": {"code": exc.code, "message": exc.message}},
                      "content": [{"type": "text", "text": f"{exc.code}: {exc.message}"}]}
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    @staticmethod
    def _error(rid, code, message):
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": code, "message": message,
                          "data": {"schema_version": SCHEMA_VERSION}}}

    def _authorize(self, args: dict):
        pid = args.get("project_id")
        if pid is None:
            raise IntelligenceError("invalid", "project_id is required")
        if pid not in self.granted:
            raise IntelligenceError("forbidden",
                                    "project not granted to this agent; cross-project "
                                    "disclosure denied")

    def _call(self, name, args):
        known = {t["name"] for t in TOOLS}
        if name not in known:
            raise IntelligenceError("not_found", f"unknown tool: {name}")
        self._authorize(args)  # server-side authorization on every call
        s, pid = self.store, args["project_id"]
        page = {"limit": min(int(args.get("limit", 50)), 200),
                "offset": int(args.get("offset", 0))}
        if name == "intel_project_context":
            out = s.project_context(pid, args.get("sections"), int(args.get("max_chars", 20000)))
        elif name == "intel_memory_add":
            out = asdict(s.add_memory(pid, args["kind"], args["title"], args["body"],
                                      args["origin"], args["author"],
                                      args.get("confidence", 0.5)))
        elif name == "intel_memory_list":
            out = s.list_memory(pid, kind=args.get("kind"), **page)
        elif name == "intel_memory_verify":
            item = s.memory.get(args["item_id"])
            if item is None or item.project_id != pid:
                raise IntelligenceError("forbidden", "item does not belong to granted project")
            out = asdict(s.verify_memory(args["item_id"], self.agent_id, args["evidence"]))
        elif name == "intel_dependency_add":
            if args["source"] != pid and args["target"] != pid:
                raise IntelligenceError("forbidden", "edge must touch the granted project")
            out = s.add_dependency(args["source"], args["target"], args["kind"],
                                   args.get("constraint", ""))
        elif name == "intel_dependency_graph":
            out = s.dependency_graph(pid)
        elif name == "intel_dependency_impact":
            out = s.impact_report(args["target"])
        elif name == "intel_impact_analysis":
            out = s.impact_analysis(pid, args["proposed_change"])
        elif name == "intel_task_generate":
            out = s.generate_tasks(pid, args["findings"])
        elif name == "intel_evidence_transition":
            task = s.tasks.get(args["task_id"])
            if task is None or task.project_id != pid:
                raise IntelligenceError("forbidden", "task does not belong to granted project")
            out = asdict(s.transition(args["task_id"], args["to_stage"], args["evidence"],
                                      actor=self.agent_id))
        elif name == "intel_agent_match":
            out = {"recommendations": s.match_agents(pid, args["required_capabilities"])}
        elif name == "intel_negotiation_propose":
            out = s.propose(args["task_id"], args["agent"], args["effort_hours"], args["risk"],
                            args["confidence"], args.get("resources", []), args["strategy"])
        elif name == "intel_negotiation_list":
            out = s.list_proposals(args["task_id"], **page)
        elif name == "intel_project_health":
            out = s.project_health(pid, args["snapshot"])
        elif name == "intel_knowledge_publish":
            out = s.publish_knowledge(pid, args["title"], args["body"], args["origin"],
                                      args["author"])
        elif name == "intel_knowledge_list":
            out = s.list_knowledge(pid, **page)
        elif name in ("intel_github_snapshot", "intel_github_ingest"):
            project = s.projects.get(pid)
            if project is not None:
                check_repo_match(project, args["owner"], args["repo"])
            snap = self.github.snapshot(args["owner"], args["repo"])
            out = snap if name == "intel_github_snapshot" else \
                ingest_snapshot(s, pid, snap, actor=self.agent_id)
        elif name == "intel_knowledge_verify":
            item = s.knowledge.get(args["knowledge_id"])
            if item is None or item["project_id"] != pid:
                raise IntelligenceError("forbidden", "knowledge does not belong to granted project")
            out = s.verify_knowledge(args["knowledge_id"], self.agent_id, args["evidence"])
        else:  # pragma: no cover
            raise IntelligenceError("not_found", f"unimplemented tool: {name}")
        return {"isError": False, "structuredContent": out,
                "content": [{"type": "text", "text": json.dumps(out, default=str)}]}


def demo_store() -> Store:
    store = Store()
    store.add_project(Project(id=1, name="projectsheets-intelligence",
                              description="Slice 1 demo project"))
    store.register_agent(Agent(id="demo-agent", capabilities=["python"], permissions=[1]))
    return store


def main() -> int:  # stdio transport, one JSON-RPC message per line
    server = MCPServer(demo_store(), granted_projects=[1], agent_id="stdio-demo")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            print(json.dumps({"jsonrpc": "2.0", "id": None,
                              "error": {"code": -32700, "message": "parse error"}}), flush=True)
            continue
        response = server.handle(request)
        if response is not None:
            print(json.dumps(response, default=str), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
