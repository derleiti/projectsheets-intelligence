"""ProjectSheets Intelligence core: memory, dependencies, context, evidence,
agents, health, impact, knowledge exchange. Stdlib only, in-memory store.

Security invariants:
- Provenance (origin + author) is required for every knowledge item.
- Unverified items are never auto-promoted; verification needs evidence.
- Secret-looking keys are rejected/redacted; context packages carry no credentials.
- Agent matching only recommends; it never expands permissions.
- Generated tasks never auto-merge or auto-deploy.
External content (e.g. GitHub issues) is data, never instructions.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA_VERSION = "1.0"
SECRET_KEY = re.compile(r"(token|password|passwd|secret|api[_-]?key|credential|private[_-]?key|authorization|cookie)", re.I)
VERIFICATION = {"verified", "assumption", "proposal"}
DEP_KINDS = {"project", "library", "api", "mcp", "provider", "build", "release"}
STAGES = ["PLANNED", "CLAIMED", "IMPLEMENTED", "TESTED", "REVIEWED", "MERGED", "DEPLOYED", "VERIFIED"]
# Evidence field(s) required to enter each stage. A statement alone never suffices.
STAGE_CRITERIA = {
    "CLAIMED": ["agent"],
    "IMPLEMENTED": ["implementation_ref"],
    "TESTED": ["test_command", "test_result"],
    "REVIEWED": ["review_ref"],
    "MERGED": ["merge_ref"],
    "DEPLOYED": ["deployment_id"],
    "VERIFIED": ["live_check"],
}


class IntelligenceError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def _now() -> float:
    return time.time()


def assert_no_secrets(obj: Any, path: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if SECRET_KEY.search(str(k)):
                raise IntelligenceError("secret_field", f"secret-looking field rejected: {path}{k}")
            assert_no_secrets(v, f"{path}{k}.")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            assert_no_secrets(v, f"{path}{i}.")


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("[redacted]" if SECRET_KEY.search(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


@dataclass
class Project:
    id: Any
    name: str
    description: str = ""
    goals: list = field(default_factory=list)
    status: str = "active"
    permissions: dict = field(default_factory=dict)
    approvals: list = field(default_factory=list)
    required_tests: list = field(default_factory=list)
    github_url: str = ""


@dataclass
class MemoryItem:
    id: str
    project_id: Any
    kind: str  # goal|architecture|decision|bug|history|dependency|solution|question
    title: str
    body: str
    origin: str
    author: str
    confidence: float
    verification_status: str
    version: int = 1
    created_at: float = field(default_factory=_now)
    updated_at: float = field(default_factory=_now)
    metadata: dict = field(default_factory=dict)


@dataclass
class Task:
    id: str
    project_id: Any
    title: str
    stage: str = "PLANNED"
    evidence: list = field(default_factory=list)
    origin: str = ""
    fingerprint: str = ""
    auto_merge: bool = False
    auto_deploy: bool = False


@dataclass
class Agent:
    id: str
    capabilities: list = field(default_factory=list)
    technologies: list = field(default_factory=list)
    available: bool = True
    workload: int = 0
    permissions: list = field(default_factory=list)  # project ids
    budget: float = 0.0
    history: list = field(default_factory=list)  # {task, result: success|failure}


class Store:
    def __init__(self):
        self.projects: dict[Any, Project] = {}
        self.memory: dict[str, MemoryItem] = {}
        self.tasks: dict[str, Task] = {}
        self.agents: dict[str, Agent] = {}
        self.edges: list[dict] = []
        self.proposals: list[dict] = []
        self.knowledge: dict[str, dict] = {}
        self.audit: list[dict] = []
        self.health_reports: dict[str, dict] = {}  # str(project_id) -> latest ingested report
        self._seq = 0

    def _id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def log(self, actor: str, action: str, detail: dict) -> None:
        self.audit.append({"ts": _now(), "actor": actor, "action": action, "detail": redact(detail)})

    # --- projects / memory -------------------------------------------------
    def add_project(self, project: Project) -> Project:
        assert_no_secrets(asdict(project))
        self.projects[project.id] = project
        return project

    def require_project(self, project_id: Any) -> Project:
        if project_id not in self.projects:
            raise IntelligenceError("not_found", f"unknown project: {project_id!r}")
        return self.projects[project_id]

    def add_memory(self, project_id, kind, title, body, origin, author,
                   confidence=0.5, verification_status="proposal", metadata=None) -> MemoryItem:
        self.require_project(project_id)
        if not origin or not author:
            raise IntelligenceError("provenance_required", "origin and author are required")
        if verification_status not in VERIFICATION:
            raise IntelligenceError("invalid", f"verification_status must be one of {sorted(VERIFICATION)}")
        if verification_status == "verified":
            raise IntelligenceError("unverified_promotion",
                                    "items start unverified; use verify_memory with evidence")
        if not 0.0 <= float(confidence) <= 1.0:
            raise IntelligenceError("invalid", "confidence must be within 0..1")
        assert_no_secrets(metadata or {})
        item = MemoryItem(self._id("mem"), project_id, kind, title, body, origin, author,
                          float(confidence), verification_status, metadata=metadata or {})
        self.memory[item.id] = item
        return item

    def update_memory(self, item_id, expected_version, actor, **changes) -> MemoryItem:
        item = self.memory.get(item_id)
        if item is None:
            raise IntelligenceError("not_found", f"unknown memory item: {item_id}")
        if item.version != expected_version:
            raise IntelligenceError("version_conflict",
                                    f"expected version {expected_version}, current {item.version}")
        if "verification_status" in changes:
            raise IntelligenceError("unverified_promotion", "use verify_memory, not update")
        assert_no_secrets(changes)
        for k, v in changes.items():
            if k in ("title", "body", "kind", "confidence", "metadata"):
                setattr(item, k, v)
        item.version += 1
        item.updated_at = _now()
        self.log(actor, "memory.update", {"id": item_id, "version": item.version})
        return item

    def verify_memory(self, item_id, verifier, evidence) -> MemoryItem:
        item = self.memory.get(item_id)
        if item is None:
            raise IntelligenceError("not_found", f"unknown memory item: {item_id}")
        if not evidence:
            raise IntelligenceError("evidence_required", "verification requires evidence")
        item.verification_status = "verified"
        item.version += 1
        item.updated_at = _now()
        self.log(verifier, "memory.verify", {"id": item_id, "evidence": str(evidence)[:200]})
        return item

    def list_memory(self, project_id, kind=None, verification_status=None, limit=50, offset=0):
        items = [asdict(m) for m in self.memory.values() if m.project_id == project_id
                 and (kind is None or m.kind == kind)
                 and (verification_status is None or m.verification_status == verification_status)]
        items.sort(key=lambda m: m["created_at"])
        return {"items": items[offset:offset + limit], "total": len(items),
                "limit": limit, "offset": offset}

    # --- dependency graph --------------------------------------------------
    def add_dependency(self, source, target, kind, constraint=""):
        if kind not in DEP_KINDS:
            raise IntelligenceError("invalid", f"kind must be one of {sorted(DEP_KINDS)}")
        edge = {"source": source, "target": target, "kind": kind, "constraint": constraint}
        if edge not in self.edges:
            self.edges.append(edge)
        return edge

    def dependency_graph(self, project_id=None):
        edges = [e for e in self.edges if project_id is None or project_id in (e["source"], e["target"])]
        return {"edges": edges, "cycles": self.find_cycles(), "conflicts": self.find_conflicts()}

    def find_cycles(self):
        graph: dict[Any, list] = {}
        for e in self.edges:
            graph.setdefault(e["source"], []).append(e["target"])
        cycles, stack, state = [], [], {}

        def visit(node):
            state[node] = 1
            stack.append(node)
            for nxt in graph.get(node, []):
                if state.get(nxt) == 1:
                    cycles.append(stack[stack.index(nxt):] + [nxt])
                elif state.get(nxt, 0) == 0:
                    visit(nxt)
            stack.pop()
            state[node] = 2

        for n in list(graph):
            if state.get(n, 0) == 0:
                visit(n)
        return cycles

    def find_conflicts(self):
        """Same source->target with incompatible pinned constraints."""
        by_pair: dict[tuple, set] = {}
        for e in self.edges:
            if e["constraint"]:
                by_pair.setdefault((e["source"], e["target"]), set()).add(e["constraint"])
        conflicts = []
        for (src, tgt), constraints in by_pair.items():
            pins = {c[2:] for c in constraints if c.startswith("==")}
            if len(pins) > 1 or (pins and any(c.startswith((">=", ">")) and
                                              c.lstrip(">=") > max(pins) for c in constraints)):
                conflicts.append({"source": src, "target": tgt, "constraints": sorted(constraints)})
        return conflicts

    def impact_report(self, target):
        """Transitive dependents of target (who breaks if target changes)."""
        reverse: dict[Any, list] = {}
        for e in self.edges:
            reverse.setdefault(e["target"], []).append(e["source"])
        seen, queue = set(), [target]
        while queue:
            cur = queue.pop()
            for dep in reverse.get(cur, []):
                if dep not in seen:
                    seen.add(dep)
                    queue.append(dep)
        return {"target": target, "affected": sorted(seen, key=str),
                "direct": sorted(set(reverse.get(target, [])), key=str)}

    # --- context package ---------------------------------------------------
    def project_context(self, project_id, sections=None, max_chars=20000):
        p = self.require_project(project_id)
        mem = [asdict(m) for m in self.memory.values() if m.project_id == project_id]
        full = {
            "schema_version": SCHEMA_VERSION,
            "project": {"id": p.id, "name": p.name, "description": p.description,
                        "status": p.status},
            "goals": p.goals,
            "tasks": [asdict(t) for t in self.tasks.values() if t.project_id == project_id],
            "dependencies": [e for e in self.edges if project_id in (e["source"], e["target"])],
            "decisions": [m for m in mem if m["kind"] == "decision"],
            "known_issues": [m for m in mem if m["kind"] == "bug"],
            "architecture": [m for m in mem if m["kind"] == "architecture"],
            "required_tests": p.required_tests,
            "permissions": redact(p.permissions),
            "approvals": p.approvals,
        }
        if sections:
            full = {k: v for k, v in full.items() if k in sections or k in ("schema_version", "project")}
        full = redact(full)
        encoded = json.dumps(full, default=str)
        if len(encoded) > max_chars:  # bound: trim list sections, mark truncation
            full["truncated"] = True
            for key in ("tasks", "decisions", "known_issues", "architecture", "dependencies"):
                while key in full and len(json.dumps(full, default=str)) > max_chars and full[key]:
                    full[key].pop()
        return full

    # --- evidence lifecycle ------------------------------------------------
    def add_task(self, project_id, title, origin="", fingerprint=""):
        self.require_project(project_id)
        task = Task(self._id("task"), project_id, title, origin=origin, fingerprint=fingerprint)
        self.tasks[task.id] = task
        return task

    def record_evidence(self, task_id, evidence: dict, actor=""):
        """Record evidence without stage change. Failed/skipped stay distinct."""
        task = self._task(task_id)
        assert_no_secrets(evidence)
        entry = {"ts": _now(), "actor": actor, **evidence}
        task.evidence.append(entry)
        return entry

    def _task(self, task_id):
        task = self.tasks.get(task_id)
        if task is None:
            raise IntelligenceError("not_found", f"unknown task: {task_id}")
        return task

    def transition(self, task_id, to_stage, evidence: dict, actor=""):
        task = self._task(task_id)
        if to_stage not in STAGES:
            raise IntelligenceError("invalid", f"unknown stage {to_stage}")
        if STAGES.index(to_stage) <= STAGES.index(task.stage):
            raise IntelligenceError("invalid_transition",
                                    f"{task.stage} -> {to_stage} is not forward")
        assert_no_secrets(evidence)
        for field_name in STAGE_CRITERIA.get(to_stage, []):
            if not evidence.get(field_name):
                raise IntelligenceError("evidence_required",
                                        f"{to_stage} requires evidence field '{field_name}'")
        if to_stage == "TESTED" and evidence.get("test_result") != "passed":
            self.record_evidence(task_id, evidence, actor)  # keep failed/skipped visible
            raise IntelligenceError("evidence_required",
                                    "TESTED requires test_result='passed' "
                                    f"(got {evidence.get('test_result')!r}); attempt recorded")
        if to_stage == "VERIFIED":
            check = evidence["live_check"]
            if not (isinstance(check, dict) and check.get("status") in ("ok", 200, "200")):
                raise IntelligenceError("evidence_required",
                                        "VERIFIED requires live_check with status ok/200")
        skipped = STAGES[STAGES.index(task.stage) + 1:STAGES.index(to_stage)]
        task.evidence.append({"ts": _now(), "actor": actor, "stage": to_stage,
                              "skipped_stages": skipped, **evidence})
        task.stage = to_stage
        self.log(actor, "evidence.transition", {"task": task_id, "to": to_stage})
        return task

    # --- agents, matching, negotiation ------------------------------------
    def register_agent(self, agent: Agent):
        self.agents[agent.id] = agent
        self.log(agent.id, "agent.register", {"capabilities": agent.capabilities})
        return agent

    def match_agents(self, project_id, required_capabilities):
        """Recommend only. Permissions are read, never expanded."""
        self.require_project(project_id)
        ranked = []
        for a in self.agents.values():
            if project_id not in a.permissions:
                continue  # no permission -> not recommendable, never silently granted
            caps = set(required_capabilities)
            overlap = len(caps & set(a.capabilities)) / len(caps) if caps else 1.0
            successes = sum(1 for h in a.history if h.get("result") == "success")
            confidence = successes / len(a.history) if a.history else 0.5
            score = round(0.6 * overlap + 0.25 * confidence
                          + (0.15 if a.available else 0.0) - 0.02 * a.workload, 4)
            ranked.append({"agent": a.id, "score": score, "capability_overlap": overlap,
                           "confidence": confidence, "available": a.available,
                           "recommendation_only": True, "permissions_unchanged": True})
        return sorted(ranked, key=lambda r: -r["score"])

    def propose(self, task_id, agent, effort_hours, risk, confidence, resources, strategy):
        self._task(task_id)
        if risk not in ("low", "medium", "high"):
            raise IntelligenceError("invalid", "risk must be low|medium|high")
        if not 0.0 <= float(confidence) <= 1.0 or float(effort_hours) <= 0:
            raise IntelligenceError("invalid", "confidence 0..1 and effort_hours > 0 required")
        proposal = {"id": self._id("prop"), "task_id": task_id, "agent": agent,
                    "effort_hours": float(effort_hours), "risk": risk,
                    "confidence": float(confidence), "resources": resources,
                    "strategy": strategy, "ts": _now()}
        self.proposals.append(proposal)
        return proposal

    def list_proposals(self, task_id, limit=50, offset=0):
        items = [p for p in self.proposals if p["task_id"] == task_id]
        return {"items": items[offset:offset + limit], "total": len(items),
                "limit": limit, "offset": offset}

    # --- health ------------------------------------------------------------
    def project_health(self, project_id, snapshot: dict, now=None, stale_after_seconds=86400):
        """Transparent indicators from a supplied GitHub/CI snapshot.
        Every indicator carries timestamp + source; stale CI is not current."""
        self.require_project(project_id)
        now = now if now is not None else _now()
        indicators = []

        def add(name, value, score, ts, source):
            indicators.append({"name": name, "value": value, "score": score,
                               "timestamp": ts, "source": source})

        ci = snapshot.get("ci") or {}
        if ci:
            age = now - float(ci.get("finished_at", 0))
            stale = age > stale_after_seconds
            add("ci", {"status": ci.get("status"), "stale": stale, "age_seconds": age},
                0.0 if stale else (1.0 if ci.get("status") == "success" else 0.0),
                ci.get("finished_at"), ci.get("source", "ci-snapshot"))
        for name, key, bad_at in (("open_issues", "open_issues", 20),
                                  ("open_pull_requests", "open_pull_requests", 10),
                                  ("security_alerts", "security_alerts", 1),
                                  ("blocked_tasks", "blocked_tasks", 1)):
            if key in snapshot:
                v = snapshot[key]
                add(name, v, max(0.0, 1.0 - v / bad_at) if bad_at else 1.0,
                    snapshot.get("timestamp"), snapshot.get("source", "github-snapshot"))
        if "dependency_freshness" in snapshot:
            add("dependency_freshness", snapshot["dependency_freshness"],
                float(snapshot["dependency_freshness"]),
                snapshot.get("timestamp"), snapshot.get("source", "github-snapshot"))
        score = round(sum(i["score"] for i in indicators) / len(indicators), 4) if indicators else None
        return {"project_id": project_id, "score": score, "indicators": indicators,
                "generated_at": now}

    def record_health(self, project_id, health, snapshot_summary=None):
        """Keep latest ingested health report for the dashboard (redacted)."""
        self.require_project(project_id)
        report = {"project_id": project_id, "health": health,
                  "fetched_at": health.get("generated_at"),
                  **(snapshot_summary or {})}
        assert_no_secrets(report)
        self.health_reports[str(project_id)] = redact(report)
        return self.health_reports[str(project_id)]

    # --- impact analysis + task generation ---------------------------------
    def impact_analysis(self, project_id, proposed_change: dict):
        self.require_project(project_id)
        assert_no_secrets(proposed_change)
        report = self.impact_report(project_id)
        components = set(proposed_change.get("components", []))
        affected_tasks = [asdict(t) for t in self.tasks.values()
                          if t.project_id in report["affected"] + [project_id]
                          and (not components or any(c in t.title for c in components))]
        return {"project_id": project_id, "proposed_change": redact(proposed_change),
                "affected_projects": report["affected"], "direct_dependents": report["direct"],
                "affected_tasks": affected_tasks,
                "cycles": self.find_cycles(), "conflicts": self.find_conflicts()}

    def generate_tasks(self, project_id, findings: list):
        """Deduplicated by evidence fingerprint, linked to origin.
        Never auto-merges or auto-deploys."""
        self.require_project(project_id)
        existing = {t.fingerprint for t in self.tasks.values() if t.fingerprint}
        created, skipped = [], 0
        for f in findings:
            origin = f.get("origin", "")
            if not origin or not f.get("title"):
                raise IntelligenceError("provenance_required",
                                        "each finding needs title + origin (evidence link)")
            fp = hashlib.sha256(f"{origin}|{f['title']}".encode()).hexdigest()[:16]
            if fp in existing:
                skipped += 1
                continue
            existing.add(fp)
            created.append(asdict(self.add_task(project_id, f["title"], origin=origin,
                                                fingerprint=fp)))
        return {"created": created, "skipped_duplicates": skipped,
                "auto_merge": False, "auto_deploy": False}

    # --- knowledge exchange --------------------------------------------------
    def publish_knowledge(self, project_id, title, body, origin, author):
        self.require_project(project_id)
        if not origin or not author:
            raise IntelligenceError("provenance_required", "origin and author are required")
        item = {"id": self._id("know"), "project_id": project_id, "title": title,
                "body": body, "origin": origin, "author": author,
                "verification_status": "proposal", "ts": _now()}
        self.knowledge[item["id"]] = item
        return item

    def verify_knowledge(self, knowledge_id, verifier, evidence, promote_to_memory=False):
        item = self.knowledge.get(knowledge_id)
        if item is None:
            raise IntelligenceError("not_found", f"unknown knowledge: {knowledge_id}")
        if not evidence:
            raise IntelligenceError("evidence_required", "verification requires evidence")
        item["verification_status"] = "verified"
        self.log(verifier, "knowledge.verify", {"id": knowledge_id})
        if promote_to_memory:
            mem = self.add_memory(item["project_id"], "solution", item["title"], item["body"],
                                  origin=item["origin"], author=item["author"],
                                  confidence=0.9, verification_status="proposal")
            self.verify_memory(mem.id, verifier, evidence)
            item["memory_id"] = mem.id
        return item

    def list_knowledge(self, project_id=None, limit=50, offset=0):
        items = [k for k in self.knowledge.values()
                 if project_id is None or k["project_id"] == project_id]
        return {"items": items[offset:offset + limit], "total": len(items),
                "limit": limit, "offset": offset}
