"""Slice 2 tests: SQLite persistence round-trip/restart, schema guard,
HTTP MCP contract, auth, bounds."""
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import unittest

from projectsheets_intelligence.core import (Agent, IntelligenceError, Project)
from projectsheets_intelligence.http_server import MAX_BODY_BYTES, serve
from projectsheets_intelligence.mcp_server import MCPServer
from projectsheets_intelligence.persistence import PersistentStore


def seeded_store(path):
    s = PersistentStore(path)
    s.add_project(Project(id=1, name="alpha", goals=["g1"]))
    s.add_project(Project(id=2, name="beta"))
    s.register_agent(Agent(id="a1", capabilities=["python"], permissions=[1]))
    mem = s.add_memory(1, "decision", "Use SQLite", "body", origin="test",
                       author="a1", confidence=0.8)
    s.verify_memory(mem.id, "a1", "evidence-ref")
    s.add_dependency(1, 2, "project", constraint=">=1")
    gen = s.generate_tasks(1, [{"title": "Fix CI", "origin": "gh#1"}])
    task_id = gen["created"][0]["id"]
    s.transition(task_id, "CLAIMED", {"agent": "a1"}, actor="a1")
    try:
        s.transition(task_id, "TESTED",
                     {"test_command": "unittest", "test_result": "failed"})
    except IntelligenceError:
        pass  # failed attempt must be recorded and persisted
    s.propose(task_id, "a1", 2, "low", 0.9, [], "small slice")
    know = s.publish_knowledge(1, "Finding", "body", origin="test", author="a1")
    s.verify_knowledge(know["id"], "a1", "evidence")
    return s, mem.id, task_id


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "intel.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_round_trip_restart(self):
        s, mem_id, task_id = seeded_store(self.db)
        audit_len = len(s.audit)
        s.close()

        s2 = PersistentStore(self.db)  # restart: new instance, same file
        self.assertEqual(s2.projects[1].name, "alpha")
        self.assertEqual(s2.projects[1].goals, ["g1"])
        mem = s2.memory[mem_id]
        self.assertEqual(mem.verification_status, "verified")
        self.assertEqual(mem.version, 2)
        self.assertEqual(s2.edges[0]["target"], 2)
        task = s2.tasks[task_id]
        self.assertEqual(task.stage, "CLAIMED")
        results = [e.get("test_result") for e in task.evidence]
        self.assertIn("failed", results)  # failed attempt survived restart
        self.assertEqual(len(s2.proposals), 1)
        self.assertEqual(list(s2.knowledge.values())[0]["verification_status"],
                         "verified")
        self.assertEqual(len(s2.audit), audit_len)
        self.assertIn("a1", s2.agents)
        # id sequence continues, no collision after restart
        new = s2.add_memory(1, "goal", "Next", "b", origin="t", author="a1")
        self.assertNotEqual(new.id, mem_id)
        s2.close()

    def test_optimistic_locking_after_reload(self):
        s, mem_id, _ = seeded_store(self.db)
        s.close()
        s2 = PersistentStore(self.db)
        with self.assertRaises(IntelligenceError) as ctx:
            s2.update_memory(mem_id, expected_version=1, actor="a1",
                             title="stale write")
        self.assertEqual(ctx.exception.code, "version_conflict")
        updated = s2.update_memory(mem_id, expected_version=2, actor="a1",
                                   title="fresh write")
        self.assertEqual(updated.version, 3)
        s2.close()
        s3 = PersistentStore(self.db)
        self.assertEqual(s3.memory[mem_id].title, "fresh write")
        self.assertEqual(s3.memory[mem_id].version, 3)
        s3.close()

    def test_schema_guard_newer_db_rejected(self):
        s, _, _ = seeded_store(self.db)
        s.close()
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE meta SET value='999' WHERE key='schema_version'")
        conn.commit()
        conn.close()
        with self.assertRaises(IntelligenceError) as ctx:
            PersistentStore(self.db)
        self.assertEqual(ctx.exception.code, "schema_too_new")

    def test_no_secrets_persisted(self):
        s = PersistentStore(self.db)
        s.add_project(Project(id=1, name="alpha"))
        with self.assertRaises(IntelligenceError):
            s.add_memory(1, "bug", "t", "b", origin="o", author="a",
                         metadata={"api_key": "should-not-store"})
        s.close()
        with open(self.db, "rb") as fh:
            self.assertNotIn(b"should-not-store", fh.read())


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "intel.db")
        self.store, self.mem_id, self.task_id = seeded_store(self.db)
        mcp = MCPServer(self.store, granted_projects=[1], agent_id="http-test")
        self.httpd = serve(mcp, host="127.0.0.1", port=0, token="test-token")
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.store.close()
        self.tmp.cleanup()

    def request(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        data = raw if raw is not None else (
            json.dumps(body) if body is not None else None)
        hdrs = {"Content-Type": "application/json",
                "Authorization": "Bearer test-token"}
        if headers is not None:
            hdrs = headers
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        return resp.status, json.loads(payload) if payload else None

    def rpc(self, method, params=None, rid=1):
        return self.request("POST", "/v1/mcp",
                            {"jsonrpc": "2.0", "id": rid, "method": method,
                             "params": params or {}})

    def test_health(self):
        status, body = self.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertIn("version", body)

    def test_initialize_and_tools_list(self):
        status, body = self.rpc("initialize")
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["serverInfo"]["name"],
                         "projectsheets-intelligence")
        status, body = self.rpc("tools/list")
        names = [t["name"] for t in body["result"]["tools"]]
        self.assertEqual(len(names), 39)  # +5 doc, +4 artifact, +8 bug-hunt, +3 metrics
        self.assertTrue(all(n.startswith("intel_") for n in names))

    def test_tools_call_read_and_write_persisted(self):
        status, body = self.rpc("tools/call", {
            "name": "intel_memory_add",
            "arguments": {"project_id": 1, "kind": "goal", "title": "Via HTTP",
                          "body": "b", "origin": "http-test", "author": "a1"}})
        self.assertEqual(status, 200)
        self.assertFalse(body["result"]["isError"])
        status, body = self.rpc("tools/call", {
            "name": "intel_memory_list", "arguments": {"project_id": 1}})
        titles = [i["title"] for i in body["result"]["structuredContent"]["items"]]
        self.assertIn("Via HTTP", titles)
        # write survived in SQLite, not only in memory
        self.store.close()
        reopened = PersistentStore(self.db)
        self.assertTrue(any(m.title == "Via HTTP"
                            for m in reopened.memory.values()))
        reopened.close()
        self.store = PersistentStore(self.db)  # for tearDown close

    def test_forbidden_cross_project(self):
        status, body = self.rpc("tools/call", {
            "name": "intel_project_context", "arguments": {"project_id": 2}})
        self.assertEqual(status, 200)
        self.assertTrue(body["result"]["isError"])
        self.assertEqual(
            body["result"]["structuredContent"]["error"]["code"], "forbidden")

    def test_401_missing_and_wrong_token(self):
        for headers in ({"Content-Type": "application/json"},
                        {"Content-Type": "application/json",
                         "Authorization": "Bearer wrong"}):
            status, body = self.request(
                "POST", "/v1/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                headers=headers)
            self.assertEqual(status, 401)
            self.assertEqual(body["error"]["code"], "unauthorized")

    def test_invalid_json_and_oversized_and_wrong_type(self):
        status, body = self.request("POST", "/v1/mcp", raw="{not json")
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], -32700)

        status, body = self.request(
            "POST", "/v1/mcp", raw="x" * (MAX_BODY_BYTES + 1))
        self.assertEqual(status, 413)
        self.assertEqual(body["error"]["code"], "too_large")

        status, body = self.request(
            "POST", "/v1/mcp", raw="{}",
            headers={"Content-Type": "text/plain",
                     "Authorization": "Bearer test-token"})
        self.assertEqual(status, 415)

    def test_unknown_path_404(self):
        status, body = self.request("POST", "/nope", {"jsonrpc": "2.0"})
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
