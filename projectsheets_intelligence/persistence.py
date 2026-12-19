"""SQLite persistence for the intelligence store (stdlib only).

The whole store state (projects, memory, tasks+evidence, agents, dependency
edges, proposals, knowledge, audit log, id sequence) is snapshotted into
SQLite in a single transaction after every mutating operation. Entity payloads
are JSON; ids and project ids keep their original JSON types (int/str), so
versions, verification status and optimistic-locking semantics survive a
restart unchanged.

A schema-version row guards migrations: a database written by a newer schema
than this code supports is rejected with a clear error instead of being
silently misread. Secret-looking fields are rejected before anything is
written, exactly as in the in-memory core.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import asdict

from .core import (Agent, IntelligenceError, MemoryItem, Project, Store, Task,
                   assert_no_secrets)

DB_SCHEMA_VERSION = 4  # v2: docs; v3: artifacts; v4: bug hunts (additive)

_DDL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entities (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    project_id TEXT,
    payload TEXT NOT NULL,
    PRIMARY KEY (kind, id)
);
"""


class PersistentStore(Store):
    """Store backed by a SQLite file; loads on open, saves after mutations."""

    def __init__(self, path: str, artifact_dir: str | None = None):
        # Artifact bytes live beside the DB (never in the snapshot, never
        # in a webroot); metadata is snapshotted like other entities.
        parent_dir = os.path.dirname(os.path.abspath(path))
        super().__init__(artifact_dir=artifact_dir or
                         os.path.join(parent_dir, "artifacts"))
        self.path = path
        self._lock = threading.RLock()
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_DDL)
        self._check_schema()
        self._load()

    # -- schema / load / save ---------------------------------------------
    def _check_schema(self) -> None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if row is None:
            self._conn.execute("INSERT INTO meta VALUES ('schema_version', ?)",
                               (str(DB_SCHEMA_VERSION),))
            self._conn.commit()
            return
        found = int(row[0])
        if found > DB_SCHEMA_VERSION:
            raise IntelligenceError(
                "schema_too_new",
                f"database schema version {found} is newer than supported "
                f"{DB_SCHEMA_VERSION}; upgrade projectsheets-intelligence")
        if found < DB_SCHEMA_VERSION:  # future migrations land here
            self._conn.execute(
                "UPDATE meta SET value=? WHERE key='schema_version'",
                (str(DB_SCHEMA_VERSION),))
            self._conn.commit()

    def _snapshot(self) -> dict:
        snap = {
            "projects": [asdict(p) for p in self.projects.values()],
            "memory": [asdict(m) for m in self.memory.values()],
            "tasks": [asdict(t) for t in self.tasks.values()],
            "agents": [asdict(a) for a in self.agents.values()],
            "edges": self.edges,
            "proposals": self.proposals,
            "knowledge": list(self.knowledge.values()),
            "audit": self.audit,
            "health_reports": self.health_reports,
            "doc_sources": list(self.doc_sources.values()),
            "artifacts": list(self.artifacts.values()),
            "bug_hunts": list(self.bug_hunts.values()),
            "findings": list(self.findings.values()),
            "finding_reviews": list(self.finding_reviews.values()),
            "doc_revisions": self.doc_revisions,
            "seq": self._seq,
        }
        assert_no_secrets(snap)  # never persist credentials
        return snap

    def save(self) -> None:
        with self._lock:
            snap = self._snapshot()
            rows = []
            for kind in ("projects", "memory", "tasks", "agents", "knowledge",
                         "doc_sources", "artifacts", "bug_hunts", "findings",
                         "finding_reviews"):
                for item in snap[kind]:
                    rows.append((kind, json.dumps(item["id"]),
                                 json.dumps(item.get("project_id")),
                                 json.dumps(item)))
            for kind in ("edges", "proposals", "audit", "health_reports",
                         "doc_revisions"):
                rows.append((kind, "all", None, json.dumps(snap[kind])))
            with self._conn:  # single transaction: all or nothing
                self._conn.execute("DELETE FROM entities")
                self._conn.executemany(
                    "INSERT INTO entities VALUES (?,?,?,?)", rows)
                self._conn.execute(
                    "INSERT OR REPLACE INTO meta VALUES ('seq', ?)",
                    (str(snap["seq"]),))

    def _load(self) -> None:
        rows = self._conn.execute(
            "SELECT kind, payload FROM entities").fetchall()
        data: dict[str, list] = {}
        for kind, payload in rows:
            data.setdefault(kind, []).append(json.loads(payload))
        for p in data.get("projects", []):
            project = Project(**p)
            self.projects[project.id] = project
        for m in data.get("memory", []):
            item = MemoryItem(**m)
            self.memory[item.id] = item
        for t in data.get("tasks", []):
            task = Task(**t)
            self.tasks[task.id] = task
        for a in data.get("agents", []):
            agent = Agent(**a)
            self.agents[agent.id] = agent
        for k in data.get("knowledge", []):
            self.knowledge[k["id"]] = k
        self.edges = data.get("edges", [[]])[0] if data.get("edges") else []
        self.proposals = (data.get("proposals", [[]])[0]
                          if data.get("proposals") else [])
        self.audit = data.get("audit", [[]])[0] if data.get("audit") else []
        self.health_reports = (data.get("health_reports", [{}])[0]
                               if data.get("health_reports") else {})
        # v1 databases have no doc entities: additive migration, defaults empty.
        for d in data.get("doc_sources", []):
            self.doc_sources[d["id"]] = d
        self.doc_revisions = (data.get("doc_revisions", [[]])[0]
                              if data.get("doc_revisions") else [])
        # v1/v2 databases have no artifact entities: additive, defaults empty.
        for a in data.get("artifacts", []):
            self.artifacts[a["id"]] = a
        # v1-v3 databases have no bug-hunt entities: additive, empty.
        for h in data.get("bug_hunts", []):
            self.bug_hunts[h["id"]] = h
        for f in data.get("findings", []):
            self.findings[f["id"]] = f
        for r in data.get("finding_reviews", []):
            self.finding_reviews[r["id"]] = r
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key='seq'").fetchone()
        self._seq = int(row[0]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- mutating operations persist automatically -------------------------
    def _mutate(self, fn, *args, **kwargs):
        with self._lock:
            result = fn(*args, **kwargs)
            self.save()
            return result

    def add_project(self, project):
        return self._mutate(super().add_project, project)

    def add_memory(self, *args, **kwargs):
        return self._mutate(super().add_memory, *args, **kwargs)

    def update_memory(self, *args, **kwargs):
        return self._mutate(super().update_memory, *args, **kwargs)

    def verify_memory(self, *args, **kwargs):
        return self._mutate(super().verify_memory, *args, **kwargs)

    def add_dependency(self, *args, **kwargs):
        return self._mutate(super().add_dependency, *args, **kwargs)

    def add_task(self, *args, **kwargs):
        return self._mutate(super().add_task, *args, **kwargs)

    def record_evidence(self, *args, **kwargs):
        return self._mutate(super().record_evidence, *args, **kwargs)

    def transition(self, *args, **kwargs):
        # A failed TESTED transition records the attempt before raising;
        # persist that record too, then re-raise.
        with self._lock:
            try:
                result = super().transition(*args, **kwargs)
            except IntelligenceError:
                self.save()
                raise
            self.save()
            return result

    def register_agent(self, agent):
        return self._mutate(super().register_agent, agent)

    def propose(self, *args, **kwargs):
        return self._mutate(super().propose, *args, **kwargs)

    def record_health(self, *args, **kwargs):
        return self._mutate(super().record_health, *args, **kwargs)

    def generate_tasks(self, *args, **kwargs):
        return self._mutate(super().generate_tasks, *args, **kwargs)

    def publish_knowledge(self, *args, **kwargs):
        return self._mutate(super().publish_knowledge, *args, **kwargs)

    def verify_knowledge(self, *args, **kwargs):
        return self._mutate(super().verify_knowledge, *args, **kwargs)

    def register_doc_source(self, *args, **kwargs):
        return self._mutate(super().register_doc_source, *args, **kwargs)

    def register_artifact(self, *args, **kwargs):
        return self._mutate(super().register_artifact, *args, **kwargs)

    def get_artifact(self, *args, **kwargs):
        # Read, but audit-logged: persist the audit entry.
        return self._mutate(super().get_artifact, *args, **kwargs)

    def verify_artifact(self, *args, **kwargs):
        return self._mutate(super().verify_artifact, *args, **kwargs)

    def tombstone_artifact(self, *args, **kwargs):
        return self._mutate(super().tombstone_artifact, *args, **kwargs)

    def create_bughunt(self, *args, **kwargs):
        return self._mutate(super().create_bughunt, *args, **kwargs)

    def close_bughunt(self, *args, **kwargs):
        return self._mutate(super().close_bughunt, *args, **kwargs)

    def report_finding(self, *args, **kwargs):
        return self._mutate(super().report_finding, *args, **kwargs)

    def review_finding(self, *args, **kwargs):
        return self._mutate(super().review_finding, *args, **kwargs)

    def transition_finding(self, *args, **kwargs):
        return self._mutate(super().transition_finding, *args, **kwargs)


def rollback_to_v1(path: str) -> None:
    """Roll a v2/v3 database back to schema v1: drop doc/artifact entities and
    reset the schema marker, preserving all v1 data. Operator-invoked only;
    take a file backup first."""
    conn = sqlite3.connect(path)
    try:
        with conn:
            conn.execute(
                "DELETE FROM entities WHERE kind IN "
                "('doc_sources', 'doc_revisions', 'artifacts', 'bug_hunts', "
                "'findings', 'finding_reviews')")
            conn.execute(
                "INSERT OR REPLACE INTO meta VALUES ('schema_version', '1')")
    finally:
        conn.close()


def rollback_to_v2(path: str) -> None:
    """Roll a v3 database back to schema v2: drop artifact metadata and
    reset the schema marker, preserving all v2 data. Artifact byte files
    beside the DB are left for the operator to remove. Backup first."""
    conn = sqlite3.connect(path)
    try:
        with conn:
            conn.execute(
                "DELETE FROM entities WHERE kind IN ('artifacts', "
                "'bug_hunts', 'findings', 'finding_reviews')")
            conn.execute(
                "INSERT OR REPLACE INTO meta VALUES ('schema_version', '2')")
    finally:
        conn.close()


def rollback_to_v3(path: str) -> None:
    """Roll a v4 database back to schema v3: drop bug-hunt entities and
    reset the schema marker, preserving all v3 data. Backup first."""
    conn = sqlite3.connect(path)
    try:
        with conn:
            conn.execute(
                "DELETE FROM entities WHERE kind IN "
                "('bug_hunts', 'findings', 'finding_reviews')")
            conn.execute(
                "INSERT OR REPLACE INTO meta VALUES ('schema_version', '3')")
    finally:
        conn.close()
