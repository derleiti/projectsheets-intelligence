import time
import unittest

from projectsheets_intelligence import Agent, IntelligenceError, Project, Store
from projectsheets_intelligence.mcp_server import TOOLS, MCPServer


def make_store():
    s = Store()
    s.add_project(Project(id=1, name="alpha", description="A", goals=["ship"],
                          required_tests=["unit"], approvals=["owner gate"],
                          permissions={"agents": ["a1"]}))
    s.add_project(Project(id=2, name="beta"))
    s.add_project(Project(id=3, name="gamma"))
    return s


class MemoryTests(unittest.TestCase):
    def test_provenance_required(self):
        s = make_store()
        with self.assertRaises(IntelligenceError):
            s.add_memory(1, "decision", "t", "b", origin="", author="a1")

    def test_starts_unverified_and_verify_needs_evidence(self):
        s = make_store()
        with self.assertRaises(IntelligenceError):
            s.add_memory(1, "decision", "t", "b", "chat", "a1", verification_status="verified")
        item = s.add_memory(1, "decision", "t", "b", "chat", "a1", confidence=0.8)
        self.assertEqual(item.verification_status, "proposal")
        with self.assertRaises(IntelligenceError):
            s.verify_memory(item.id, "a2", evidence="")
        s.verify_memory(item.id, "a2", evidence="test run 42 passed")
        self.assertEqual(s.memory[item.id].verification_status, "verified")
        self.assertTrue(any(a["action"] == "memory.verify" for a in s.audit))

    def test_optimistic_locking(self):
        s = make_store()
        item = s.add_memory(1, "bug", "t", "b", "issue#1", "a1")
        s.update_memory(item.id, expected_version=1, actor="a1", title="t2")
        with self.assertRaises(IntelligenceError) as ctx:
            s.update_memory(item.id, expected_version=1, actor="a1", title="t3")
        self.assertEqual(ctx.exception.code, "version_conflict")

    def test_confidence_bounds_and_secret_metadata(self):
        s = make_store()
        with self.assertRaises(IntelligenceError):
            s.add_memory(1, "bug", "t", "b", "x", "a1", confidence=1.5)
        with self.assertRaises(IntelligenceError):
            s.add_memory(1, "bug", "t", "b", "x", "a1", metadata={"api_key": "nope"})

    def test_pagination(self):
        s = make_store()
        for i in range(5):
            s.add_memory(1, "question", f"q{i}", "b", "chat", "a1")
        page = s.list_memory(1, limit=2, offset=2)
        self.assertEqual((len(page["items"]), page["total"]), (2, 5))


class DependencyTests(unittest.TestCase):
    def test_cycle_detection(self):
        s = make_store()
        s.add_dependency(1, 2, "project"); s.add_dependency(2, 3, "api")
        s.add_dependency(3, 1, "mcp")
        self.assertTrue(s.find_cycles())

    def test_no_cycle_and_impact_transitive(self):
        s = make_store()
        s.add_dependency(1, 2, "project"); s.add_dependency(3, 1, "library")
        self.assertEqual(s.find_cycles(), [])
        report = s.impact_report(2)
        self.assertEqual(set(report["affected"]), {1, 3})
        self.assertEqual(report["direct"], [1])

    def test_conflict_detection(self):
        s = make_store()
        s.add_dependency(1, "libx", "library", "==1.0")
        s.add_dependency(1, "libx", "library", "==2.0")
        self.assertEqual(len(s.find_conflicts()), 1)

    def test_invalid_kind(self):
        with self.assertRaises(IntelligenceError):
            make_store().add_dependency(1, 2, "magic")


class ContextTests(unittest.TestCase):
    def test_context_sections_redaction_and_bound(self):
        s = make_store()
        s.projects[1].permissions["api_token"] = "should-redact"  # defense-in-depth
        s.add_memory(1, "decision", "use stdlib", "b", "chat", "a1")
        s.add_task(1, "big " + "x" * 5000)
        ctx = s.project_context(1, max_chars=2000)
        self.assertEqual(ctx["permissions"]["api_token"], "[redacted]")
        self.assertTrue(ctx.get("truncated"))
        only = s.project_context(1, sections=["goals"])
        self.assertIn("goals", only); self.assertNotIn("tasks", only)


class EvidenceTests(unittest.TestCase):
    def test_full_lifecycle(self):
        s = make_store(); t = s.add_task(1, "feature")
        s.transition(t.id, "CLAIMED", {"agent": "a1"})
        s.transition(t.id, "IMPLEMENTED", {"implementation_ref": "commit abc"})
        s.transition(t.id, "TESTED", {"test_command": "python -m unittest",
                                      "test_result": "passed"})
        s.transition(t.id, "REVIEWED", {"review_ref": "PR#1 review"})
        s.transition(t.id, "MERGED", {"merge_ref": "merge def"})
        s.transition(t.id, "DEPLOYED", {"deployment_id": "deploy-1"})
        s.transition(t.id, "VERIFIED", {"live_check": {"url": "https://x/health",
                                                        "status": 200}})
        self.assertEqual(s.tasks[t.id].stage, "VERIFIED")

    def test_statement_alone_never_completes(self):
        s = make_store(); t = s.add_task(1, "feature")
        with self.assertRaises(IntelligenceError):
            s.transition(t.id, "TESTED", {"note": "trust me, it works"})

    def test_failed_and_skipped_distinct_from_passed(self):
        s = make_store(); t = s.add_task(1, "feature")
        for result in ("failed", "skipped"):
            with self.assertRaises(IntelligenceError):
                s.transition(t.id, "TESTED", {"test_command": "pytest",
                                              "test_result": result})
        recorded = [e["test_result"] for e in s.tasks[t.id].evidence]
        self.assertEqual(recorded, ["failed", "skipped"])
        self.assertEqual(s.tasks[t.id].stage, "PLANNED")

    def test_backward_transition_rejected(self):
        s = make_store(); t = s.add_task(1, "feature")
        s.transition(t.id, "CLAIMED", {"agent": "a1"})
        with self.assertRaises(IntelligenceError):
            s.transition(t.id, "PLANNED", {})

    def test_verified_requires_ok_live_check(self):
        s = make_store(); t = s.add_task(1, "feature")
        with self.assertRaises(IntelligenceError):
            s.transition(t.id, "VERIFIED", {"live_check": {"status": 500}})


class AgentTests(unittest.TestCase):
    def test_matching_recommends_only_with_permission(self):
        s = make_store()
        s.register_agent(Agent(id="a1", capabilities=["python", "mcp"], permissions=[1],
                               history=[{"result": "success"}] * 3))
        s.register_agent(Agent(id="outsider", capabilities=["python", "mcp"],
                               permissions=[2]))
        ranked = s.match_agents(1, ["python", "mcp"])
        self.assertEqual([r["agent"] for r in ranked], ["a1"])
        self.assertTrue(ranked[0]["recommendation_only"])
        self.assertEqual(s.agents["outsider"].permissions, [2])  # unchanged

    def test_negotiation_multiple_proposals(self):
        s = make_store(); t = s.add_task(1, "feature")
        s.propose(t.id, "a1", 4, "low", 0.9, ["ci"], "small slice")
        s.propose(t.id, "a2", 8, "high", 0.5, [], "rewrite")
        self.assertEqual(s.list_proposals(t.id)["total"], 2)
        with self.assertRaises(IntelligenceError):
            s.propose(t.id, "a3", 1, "extreme", 0.5, [], "x")


class HealthImpactKnowledgeTests(unittest.TestCase):
    def test_stale_ci_not_current(self):
        s = make_store(); now = time.time()
        fresh = s.project_health(1, {"ci": {"status": "success", "finished_at": now,
                                            "source": "github-actions"},
                                     "open_issues": 0, "timestamp": now,
                                     "source": "github"}, now=now)
        stale = s.project_health(1, {"ci": {"status": "success",
                                            "finished_at": now - 10 * 86400,
                                            "source": "github-actions"}}, now=now)
        self.assertEqual(fresh["indicators"][0]["score"], 1.0)
        self.assertTrue(stale["indicators"][0]["value"]["stale"])
        self.assertEqual(stale["indicators"][0]["score"], 0.0)
        self.assertTrue(all(i["source"] and i["timestamp"] is not None
                            for i in fresh["indicators"]))

    def test_impact_and_dedup_task_generation(self):
        s = make_store()
        s.add_dependency(2, 1, "api")
        report = s.impact_analysis(1, {"components": ["auth"], "description": "change"})
        self.assertEqual(report["affected_projects"], [2])
        findings = [{"title": "CI red", "origin": "github:run/1"},
                    {"title": "CI red", "origin": "github:run/1"}]
        first = s.generate_tasks(1, findings)
        second = s.generate_tasks(1, findings)
        self.assertEqual((len(first["created"]), first["skipped_duplicates"]), (1, 1))
        self.assertEqual(len(second["created"]), 0)
        self.assertFalse(first["auto_merge"] or first["auto_deploy"])
        with self.assertRaises(IntelligenceError):
            s.generate_tasks(1, [{"title": "no origin"}])

    def test_knowledge_stays_unverified_until_evidence(self):
        s = make_store()
        item = s.publish_knowledge(1, "trick", "body", "project alpha", "a1")
        self.assertEqual(item["verification_status"], "proposal")
        with self.assertRaises(IntelligenceError):
            s.verify_knowledge(item["id"], "a2", evidence="")
        verified = s.verify_knowledge(item["id"], "a2", evidence="reproduced",
                                      promote_to_memory=True)
        self.assertEqual(verified["verification_status"], "verified")
        self.assertEqual(s.memory[verified["memory_id"]].verification_status, "verified")


class MCPContractTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.server = MCPServer(self.store, granted_projects=[1], agent_id="a1")

    def call(self, name, args):
        return self.server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": name, "arguments": args}})["result"]

    def test_initialize_and_tools_list(self):
        init = self.server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                   "params": {}})["result"]
        self.assertEqual(init["serverInfo"]["name"], "projectsheets-intelligence")
        listed = self.server.handle({"jsonrpc": "2.0", "id": 1,
                                     "method": "tools/list"})["result"]["tools"]
        self.assertEqual(len(listed), len(TOOLS))
        self.assertTrue(all("readOnlyHint" in t["annotations"] for t in listed))
        self.assertTrue(all(t["name"].startswith("intel_") for t in listed))

    def test_call_context_and_memory_roundtrip(self):
        added = self.call("intel_memory_add",
                          {"project_id": 1, "kind": "decision", "title": "t", "body": "b",
                           "origin": "chat", "author": "a1"})
        self.assertFalse(added["isError"])
        ctx = self.call("intel_project_context", {"project_id": 1})
        self.assertEqual(ctx["structuredContent"]["project"]["name"], "alpha")

    def test_cross_project_disclosure_denied(self):
        denied = self.call("intel_project_context", {"project_id": 2})
        self.assertTrue(denied["isError"])
        self.assertEqual(denied["structuredContent"]["error"]["code"], "forbidden")

    def test_unknown_tool_and_method_structured_errors(self):
        unknown = self.call("intel_nope", {"project_id": 1})
        self.assertTrue(unknown["isError"])
        bad = self.server.handle({"jsonrpc": "2.0", "id": 9, "method": "nope"})
        self.assertEqual(bad["error"]["code"], -32601)

    def test_notification_gets_no_response(self):
        self.assertIsNone(self.server.handle({"jsonrpc": "2.0",
                                              "method": "notifications/initialized"}))


if __name__ == "__main__":
    unittest.main()
