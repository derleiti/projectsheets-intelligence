"""Slice 4 tests: dashboard render, escaping/XSS, auth, forbidden no-leak,
stale health marking, pagination bound, security headers, seed demo."""
import http.client
import threading
import time
import unittest

from projectsheets_intelligence.cli import _build_store
from projectsheets_intelligence.core import Agent, Project, Store
from projectsheets_intelligence.dashboard import render_portfolio, render_project
from projectsheets_intelligence.http_server import serve
from projectsheets_intelligence.mcp_server import MCPServer

XSS = "<script>alert(1)</script>"


def seeded():
    s = Store()
    s.add_project(Project(id=1, name=f"alpha {XSS}", description="desc <b>x</b>",
                          goals=["goal & one"],
                          approvals=[{"id": "a1", "title": "Approve deploy",
                                      "status": "pending"}],
                          github_url="https://github.com/derleiti/alpha"))
    s.add_project(Project(id=2, name="secret-beta-project"))
    s.register_agent(Agent(id="agent-1", capabilities=["python"], permissions=[1],
                           budget=42.0, workload=2,
                           history=[{"task": "t", "result": "success"}]))
    s.add_dependency(1, 2, "project", ">=1")
    s.add_dependency(2, 1, "project", ">=1")  # cycle, must be shown
    task = s.add_task(1, f"Fix {XSS}", origin="test")
    s.transition(task.id, "CLAIMED", {"agent": "agent-1"}, actor="agent-1")
    s.transition(task.id, "REVIEWED", {"review_ref": "pr#1"}, actor="agent-1")
    s.propose(task.id, "agent-1", 3, "medium", 0.8, [], "slice it")
    health = s.project_health(1, {
        "open_issues": 2, "open_pull_requests": 1,
        "ci": {"status": "success", "finished_at": time.time() - 90000,
               "source": "https://github.com/derleiti/alpha/actions/runs/1"},
        "timestamp": time.time(), "source": "github-snapshot"})
    s.record_health(1, health, {"workflow_runs": [{
        "name": "CI", "status": "completed", "conclusion": "success",
        "head_sha": "abc1234", "updated_at": time.time() - 90000,
        "html_url": "https://github.com/derleiti/alpha/actions/runs/1"}]})
    return s


class RenderTests(unittest.TestCase):
    def test_portfolio_sections_and_granted_only(self):
        html = render_portfolio(seeded(), [1])
        for section in ("Portfolio overview", "Agent activity",
                        "Active claims", "Pending approvals",
                        "Budget monitoring", "Project timeline"):
            self.assertIn(section, html)
        self.assertNotIn("secret-beta-project", html)  # foreign project hidden
        self.assertIn("stale CI", html)

    def test_project_sections(self):
        html = render_project(seeded(), 1)
        for section in ("Project health", "CI/CD status", "Negotiations",
                        "Dependencies", "Evidence reports", "Pending approvals",
                        "Budget monitoring", "Project timeline"):
            self.assertIn(section, html)
        self.assertIn("stale", html)
        self.assertIn("Cycles:", html)
        self.assertIn("evidence gate: REVIEWED", html)

    def test_xss_escaped_everywhere(self):
        s = seeded()
        for html in (render_portfolio(s, [1]), render_project(s, 1)):
            self.assertNotIn(XSS, html)
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<b>x</b>", html)

    def test_pagination_bound(self):
        s = Store()
        for i in range(1, 8):
            s.add_project(Project(id=i, name=f"p{i}"))
        html = render_portfolio(s, list(range(1, 8)), limit=3, offset=0)
        self.assertIn("showing 3 of 7", html)
        self.assertIn("p3", html)
        self.assertNotIn(">p7<", html)

    def test_seed_demo_renders(self):
        s = _build_store(None, seed_demo=True)
        html = render_project(s, 1)
        self.assertIn("projectsheets-intelligence", html)
        self.assertIn("Approve demo deploy", html)
        self.assertIn("demo-agent", html)


class HttpDashboardTests(unittest.TestCase):
    def setUp(self):
        self.httpd = serve(MCPServer(seeded(), [1], agent_id="dash-test"),
                           host="127.0.0.1", port=0, token="test-token")
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def get(self, path, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode()
        conn.close()
        return resp.status, dict(resp.getheaders()), body

    def test_auth_required(self):
        self.assertEqual(self.get("/dashboard")[0], 401)
        self.assertEqual(self.get("/dashboard", token="wrong")[0], 401)
        self.assertEqual(self.get("/dashboard/project/1")[0], 401)

    def test_dashboard_ok_and_headers(self):
        status, headers, body = self.get("/dashboard", token="test-token")
        self.assertEqual(status, 200)
        self.assertIn("Portfolio overview", body)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertNotIn(XSS, body)

    def test_forbidden_project_no_leak(self):
        status, _, body = self.get("/dashboard/project/2", token="test-token")
        self.assertEqual(status, 404)
        self.assertNotIn("secret-beta-project", body)
        status, _, _ = self.get("/dashboard/project/999", token="test-token")
        self.assertEqual(status, 404)

    def test_limit_clamped(self):
        status, _, body = self.get("/dashboard?limit=100000", token="test-token")
        self.assertEqual(status, 200)
        self.assertIn("limit 100", body)


if __name__ == "__main__":
    unittest.main()
