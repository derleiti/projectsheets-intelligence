"""Research Slice 3: read-only metrics tests (honesty rules binding)."""
import base64
import unittest

from projectsheets_intelligence.core import IntelligenceError, Project, Store
from projectsheets_intelligence.http_server import READ_ONLY_TOOLS
from projectsheets_intelligence.mcp_server import MCPServer, TOOLS
from projectsheets_intelligence.metrics import _median

COMMIT = "a" * 40
FIX = "b" * 40
NOW = 1_800_000_000.0
DAY = 86400


def make_store():
    store = Store()
    store.add_project(Project(id=1, name="p1"))
    store.add_project(Project(id=2, name="p2"))
    return store


def artifact(store, project_id=1, author="agent-b", body=b"trace",
             kind="log", now=NOW - DAY):
    return store.register_artifact(
        project_id, kind, "t", "text/plain",
        base64.b64encode(body).decode(), author=author, now=now)


def finding(store, hunt_id, title, reporter="agent-a", now=NOW - 10 * DAY,
            severity="high", project_id=1):
    return store.report_finding(
        project_id, hunt_id, title, severity, "correctness", "pkg/x",
        COMMIT, ["step"], "ok", "crash", reporter=reporter,
        signature=title, regression_test="tests/t.py::t", now=now)


class MetricsTest(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.hunt = self.store.create_bughunt(
            1, "Hunt", "repo/pkg", COMMIT, actor="agent-a",
            now=NOW - 20 * DAY)

    def project(self, **kw):
        kw.setdefault("now", NOW)
        return self.store.metrics_project(1, **kw)["sections"]

    def test_fixture_known_values(self):
        s = self.store
        ev = artifact(s)
        f1 = finding(s, self.hunt["id"], "f1")
        f2 = finding(s, self.hunt["id"], "f2", now=NOW - 9 * DAY)
        finding(s, self.hunt["id"], "f3", now=NOW - 8 * DAY,
                severity="low")
        s.review_finding(f1["id"], 1, reviewer="agent-b",
                         verdict="reproduced", checked_commit=COMMIT,
                         now=NOW - 9 * DAY)
        s.transition_finding(f1["id"], 1, actor="agent-b",
                             to_status="confirmed", now=NOW - 8 * DAY)
        s.transition_finding(f1["id"], 1, actor="agent-a",
                             to_status="fixed", fix_commit=FIX,
                             test_result="passed",
                             evidence_artifact_ids=[ev["id"]],
                             now=NOW - 6 * DAY)
        s.review_finding(f2["id"], 1, reviewer="agent-b",
                         verdict="not_reproducible",
                         checked_commit=COMMIT, now=NOW - 8 * DAY)
        bh = self.project()["bughunt"]
        self.assertEqual(bh["findings_total"]["value"], 3)
        self.assertEqual(bh["by_status"]["fixed"], 1)
        self.assertEqual(bh["by_status"]["not_reproducible"], 1)
        self.assertEqual(bh["by_status"]["reported"], 1)
        self.assertEqual(bh["by_severity"]["high"], 2)
        self.assertEqual(bh["by_severity"]["low"], 1)
        rate = bh["confirm_rate"]
        self.assertEqual((rate["fraction"], rate["n"]), ("1/2", 2))
        self.assertEqual(rate["value"], 50.0)
        self.assertTrue(rate["small_sample"])
        self.assertEqual(bh["not_reproducible_rate"]["fraction"], "1/2")
        self.assertEqual(
            bh["duration_reported_to_confirmed"]["value"], 2 * DAY)
        self.assertEqual(
            bh["duration_confirmed_to_fixed"]["value"], 2 * DAY)
        self.assertEqual(
            bh["duration_reported_to_fixed"]["value"], 4 * DAY)
        self.assertEqual(bh["open_findings_age"]["n"], 1)
        self.assertEqual(bh["open_findings_age"]["oldest_seconds"],
                         8 * DAY)
        self.assertEqual(
            bh["fixed_independent_attestation_rate"]["fraction"], "1/1")
        self.assertEqual(bh["second_agent_review_share"]["fraction"],
                         "2/2")
        self.assertEqual(bh["idempotent_retries"]["value"], None)
        self.assertEqual(bh["idempotent_retries"]["reason"],
                         "not_recorded")
        art = self.project()["artifacts"]
        self.assertEqual(art["total"]["value"], 1)
        self.assertEqual(art["total_size_bytes"]["value"], 5)
        self.assertEqual(art["per_agent"], {"agent-b": 1})

    def test_empty_project_nulls_no_percent(self):
        sec = self.store.metrics_project(2, now=NOW)["sections"]
        bh = sec["bughunt"]
        self.assertEqual(bh["findings_total"]["value"], 0)
        self.assertEqual(bh["findings_total"]["n"], 0)
        self.assertIsNone(bh["confirm_rate"]["value"])
        self.assertEqual(bh["confirm_rate"]["reason"], "no_data")
        self.assertIsNone(bh["duration_reported_to_fixed"]["value"])
        self.assertEqual(sec["board"]["claims"]["value"], None)
        self.assertEqual(sec["board"]["claims"]["reason"],
                         "source_unavailable: board")
        self.assertEqual(sec["health"]["per_project"]["2"]["reason"],
                         "no_data")
        self.assertIsNone(sec["health"]["fresh_snapshot_share"]["value"])

    def test_window_boundaries_inclusive_exclusive(self):
        s = self.store
        finding(s, self.hunt["id"], "at-from", now=NOW - 30 * DAY)
        finding(s, self.hunt["id"], "at-to", now=NOW)
        finding(s, self.hunt["id"], "before", now=NOW - 30 * DAY - 1)
        bh = self.project(days=30)["bughunt"]
        self.assertEqual(bh["findings_total"]["value"], 1)
        out = s.metrics_project(1, date_from=NOW - DAY, date_to=NOW,
                                now=NOW)
        self.assertTrue(out["window"]["from_inclusive"])
        self.assertTrue(out["window"]["to_exclusive"])
        with self.assertRaises(IntelligenceError):
            s.metrics_project(1, days=367, now=NOW)
        with self.assertRaises(IntelligenceError):
            s.metrics_project(1, days=0, now=NOW)
        with self.assertRaises(IntelligenceError):
            s.metrics_project(1, days=30, date_from=NOW - DAY, now=NOW)
        with self.assertRaises(IntelligenceError):
            s.metrics_project(1, date_from=NOW, date_to=NOW - DAY,
                              now=NOW)
        with self.assertRaises(IntelligenceError):
            s.metrics_project(1, sections=["nope"], now=NOW)

    def test_cross_project_not_found_and_agent_scope(self):
        s = self.store
        hunt2 = s.create_bughunt(2, "H2", "x", COMMIT, actor="agent-a",
                                 now=NOW - DAY)
        finding(s, hunt2["id"], "foreign", project_id=2, now=NOW - DAY)
        srv = MCPServer(s, granted_projects=[1], agent_id="agent-a")
        resp = srv.handle({"jsonrpc": "2.0", "id": 1,
                           "method": "tools/call",
                           "params": {"name": "intel_metrics_project",
                                      "arguments": {"project_id": 2}}})
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual(resp["result"]["structuredContent"]
                         ["error"]["code"], "not_found")
        agent = s.metrics_agent("agent-a", [1], now=NOW)
        self.assertEqual(agent["activity"]["findings_reported"]["value"],
                         0)
        overview = s.metrics_overview([1], now=NOW)
        self.assertEqual([p["project_id"] for p in overview["projects"]],
                         [1])
        self.assertIsNone(overview["ranking"])

    def test_stale_health_never_fresh(self):
        s = self.store
        health = s.project_health(
            1, {"ci": {"status": "success",
                       "finished_at": NOW - 2 * DAY}}, now=NOW - 2 * DAY)
        s.record_health(1, health)
        sec = self.project()["health"]
        row = sec["per_project"]["1"]
        self.assertTrue(row["stale"])
        self.assertFalse(row["counted_fresh"])
        self.assertEqual(row["effective_status"], "stale")
        self.assertEqual(sec["fresh_snapshot_share"]["fraction"], "0/1")

    def test_median_even_odd_and_p90_gate(self):
        self.assertEqual(_median([3, 1, 2]), 2.0)
        self.assertEqual(_median([4, 1, 3, 2]), 2.5)
        self.assertIsNone(_median([]))
        dur = self.store._duration(list(range(1, 11)), "x")
        self.assertIsNotNone(dur["p90_seconds"])
        self.assertIsNone(self.store._duration([1, 2], "x")
                          ["p90_seconds"])

    def test_truncated_cap(self):
        s = self.store
        for i in range(5):
            finding(s, self.hunt["id"], f"t{i}", now=NOW - DAY)
        s.metrics_scan_cap = 3
        bh = self.project()["bughunt"]
        self.assertTrue(bh["truncated"])
        self.assertEqual(bh["findings_total"]["value"], 3)

    def test_transitions_and_reviews_outside_window_ignored(self):
        # HIGH-1: review/confirm/fix after the window end (and a
        # review before the window start) must not count.
        s = self.store
        ev = artifact(s)
        f = finding(s, self.hunt["id"], "late", now=NOW - 10 * DAY)
        s.review_finding(f["id"], 1, reviewer="agent-b",
                         verdict="reproduced", checked_commit=COMMIT,
                         now=NOW + DAY)
        s.transition_finding(f["id"], 1, actor="agent-b",
                             to_status="confirmed", now=NOW + DAY)
        s.transition_finding(f["id"], 1, actor="agent-a",
                             to_status="fixed", fix_commit=FIX,
                             test_result="passed",
                             evidence_artifact_ids=[ev["id"]],
                             now=NOW + 2 * DAY)
        f2 = finding(s, self.hunt["id"], "early-review",
                     now=NOW - 10 * DAY)
        s.review_finding(f2["id"], 1, reviewer="agent-b",
                         verdict="reproduced", checked_commit=COMMIT,
                         now=NOW - 40 * DAY)
        bh = self.project(days=30)["bughunt"]
        self.assertEqual(bh["findings_total"]["value"], 2)
        self.assertIsNone(bh["confirm_rate"]["value"])
        self.assertEqual(bh["confirm_rate"]["reason"], "no_data")
        self.assertIsNone(
            bh["duration_reported_to_confirmed"]["value"])
        self.assertIsNone(bh["duration_reported_to_fixed"]["value"])
        self.assertIsNone(
            bh["fixed_independent_attestation_rate"]["value"])
        self.assertIsNone(bh["second_agent_review_share"]["value"])
        # Same events inside a wider window do count.
        bh2 = self.project(date_from=NOW - 60 * DAY,
                           date_to=NOW + 10 * DAY)["bughunt"]
        self.assertEqual(bh2["confirm_rate"]["fraction"], "1/2")

    def test_foreign_agent_id_forbidden_self_view_ok(self):
        # HIGH-2: no cross-agent metrics, no ranking by the back door.
        srv = MCPServer(self.store, granted_projects=[1],
                        agent_id="agent-a")
        def call(agent_id):
            return srv.handle(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "intel_metrics_agent",
                            "arguments": {"agent_id": agent_id}}})
        resp = call("agent-b")
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual(resp["result"]["structuredContent"]
                         ["error"]["code"], "forbidden")
        self.assertFalse(call("agent-a")["result"]["isError"])

    def test_missing_fields_null_plus_reason_not_zero(self):
        # MEDIUM-3: unknown is null + reason, never a silent 0.
        s = self.store
        f = finding(s, self.hunt["id"], "legacy", now=NOW - DAY)
        del s.findings[f["id"]]["not_reproducible_conflicts"]
        bh = self.project()["bughunt"]
        self.assertIsNone(bh["not_reproducible_conflicts"]["value"])
        self.assertEqual(bh["not_reproducible_conflicts"]["reason"],
                         "not_recorded")
        self.assertEqual(bh["not_reproducible_conflicts"]["missing"], 1)
        ev = artifact(s)
        s.artifacts[ev["id"]]["size_bytes"] = None
        art = self.project()["artifacts"]
        self.assertIsNone(art["total_size_bytes"]["value"])
        self.assertEqual(art["total_size_bytes"]["reason"],
                         "not_recorded")
        self.assertIsNone(art["median_size_bytes"]["value"])
        self.assertEqual(art["median_size_bytes"]["reason"],
                         "not_recorded")

    def test_scan_cap_all_sections_truncated(self):
        # MEDIUM-4: cap applies to reviews/audit/knowledge/agent too.
        s = self.store
        for i in range(4):
            f = finding(s, self.hunt["id"], f"c{i}", now=NOW - DAY)
            s.review_finding(f["id"], 1, reviewer="agent-b",
                             verdict="reproduced",
                             checked_commit=COMMIT, now=NOW - DAY)
            s.publish_knowledge(1, f"k{i}", "body", "origin",
                                "agent-a")
        s.metrics_scan_cap = 2
        sec = self.project()
        self.assertTrue(sec["bughunt"]["truncated"])
        self.assertTrue(sec["audit"]["truncated"])
        self.assertTrue(sec["knowledge"]["truncated"])
        agent = s.metrics_agent("agent-a", [1], now=NOW)
        self.assertTrue(agent["activity"]["truncated"])

    def test_malformed_pagination_invalid_not_crash(self):
        # MEDIUM-5: bad limit/offset -> structured invalid, server
        # keeps answering afterwards.
        srv = MCPServer(self.store, granted_projects=[1],
                        agent_id="agent-a")
        def call(name, args):
            return srv.handle(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": name, "arguments": args}})
        for name, args in (
                ("intel_metrics_overview", {"limit": "abc"}),
                ("intel_metrics_overview", {"offset": "x"}),
                ("intel_metrics_overview", {"limit": True}),
                ("intel_metrics_overview", {"offset": -1}),
                ("intel_metrics_overview", {"limit": 0}),
                ("intel_memory_list",
                 {"project_id": 1, "limit": "abc"}),
                ("intel_project_context",
                 {"project_id": 1, "max_chars": "lots"})):
            resp = call(name, args)
            self.assertTrue(resp["result"]["isError"], (name, args))
            self.assertEqual(resp["result"]["structuredContent"]
                             ["error"]["code"], "invalid")
        with self.assertRaises(IntelligenceError):
            self.store.metrics_overview([1], limit="abc", now=NOW)
        pong = srv.handle({"jsonrpc": "2.0", "id": 2,
                           "method": "ping", "params": {}})
        self.assertEqual(pong["result"], {})

    def test_p90_nearest_rank_and_doc_revision_window(self):
        # LOW-8: p90 of 1..10 is 9 (nearest-rank), not 10.
        self.assertEqual(
            self.store._duration(list(range(1, 11)), "x")
            ["p90_seconds"], 9.0)
        # LOW-7: doc revisions outside the window do not count.
        s = self.store
        s.doc_sources["doc1"] = {"id": "doc1", "project_id": 1}
        s.doc_revisions.append({"source_id": "doc1",
                                "recorded_at": NOW - DAY})
        s.doc_revisions.append({"source_id": "doc1",
                                "recorded_at": NOW - 90 * DAY})
        know = self.project(days=30)["knowledge"]
        self.assertEqual(know["doc_revisions_per_doc"]["value"], 1.0)

    def test_audit_data_start_project_scoped_health_data_start(self):
        # LOW-6/LOW-9.
        s = self.store
        s.audit.append({"ts": NOW - 300 * DAY, "actor": "x",
                        "action": "other.project",
                        "detail": {"project_id": 2}})
        audit = self.project()["audit"]
        self.assertNotIn("2020", audit["data_start"] or "")
        from datetime import datetime, timezone
        start = datetime.fromisoformat(audit["data_start"]).timestamp()
        self.assertGreater(start, NOW - 300 * DAY)
        health = s.project_health(
            1, {"ci": {"status": "success",
                       "finished_at": NOW - DAY}}, now=NOW - DAY)
        s.record_health(1, health)
        sec = self.project()["health"]
        self.assertIsNotNone(sec["data_start"])
        self.assertFalse(sec["truncated"])

    def test_regression_and_knowledge_and_audit(self):
        s = self.store
        ev = artifact(s)
        f = finding(s, self.hunt["id"], "reg", now=NOW - 5 * DAY)
        s.review_finding(f["id"], 1, reviewer="agent-b",
                         verdict="reproduced", checked_commit=COMMIT,
                         now=NOW - 4 * DAY)
        s.transition_finding(f["id"], 1, actor="agent-b",
                             to_status="confirmed", now=NOW - 3 * DAY)
        s.transition_finding(f["id"], 1, actor="agent-a",
                             to_status="fixed", fix_commit=FIX,
                             test_result="passed",
                             evidence_artifact_ids=[ev["id"]],
                             now=NOW - 3 * DAY)
        # content-new duplicate report reopens = regression
        s.report_finding(1, self.hunt["id"], "reg", "critical",
                         "correctness", "pkg/x", FIX, ["step2"], "ok",
                         "crash again", reporter="agent-b",
                         signature="reg", evidence_artifact_ids=[ev["id"]],
                         now=NOW - DAY)
        bh = self.project()["bughunt"]
        self.assertEqual(bh["regressions"]["value"], 1)
        self.assertEqual(bh["dedup_escalations"]["value"], 1)
        s.publish_knowledge(1, "k", "body", "origin", "agent-a")
        know = self.project()["knowledge"]
        self.assertEqual(know["unverified"]["value"], 1)
        self.assertEqual(know["verified_rate"]["fraction"], "0/1")
        audit = self.project()["audit"]
        self.assertIsNotNone(audit["data_start"])
        self.assertIsNone(audit["rejected_actions"]["value"])

    def test_no_contents_in_output(self):
        s = self.store
        finding(s, self.hunt["id"], "SECRET-TITLE-XYZ", now=NOW - DAY)
        import json
        blob = json.dumps(s.metrics_project(1, now=NOW))
        self.assertNotIn("SECRET-TITLE-XYZ", blob)

    def test_tools_annotations_and_scope(self):
        self.assertEqual(len(TOOLS), 39)
        names = {t["name"]: t for t in TOOLS}
        for name in ("intel_metrics_project", "intel_metrics_agent",
                     "intel_metrics_overview"):
            self.assertTrue(names[name]["annotations"]["readOnlyHint"])
            self.assertIn(name, READ_ONLY_TOOLS)


if __name__ == "__main__":
    unittest.main()
