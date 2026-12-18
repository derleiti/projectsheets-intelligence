import json
import os
import time
import unittest
from unittest import mock

from projectsheets_intelligence.core import Project, Store
from projectsheets_intelligence.github_client import (
    GitHubClient, GitHubError, ingest_snapshot)
from projectsheets_intelligence.mcp_server import MCPServer

NOW = 1_800_000_000.0


def _iso(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_fetcher(ci_conclusion="failure", ci_age=3600, fail_path=None,
                 rate_limit=False, paginate=False):
    calls = []

    def fetcher(url, headers, timeout):
        calls.append((url, headers))
        if fail_path and fail_path in url:
            return 404, {}, b'{"message":"Not Found"}'
        if rate_limit:
            return 403, {"x-ratelimit-remaining": "0",
                         "x-ratelimit-reset": "1800003600"}, b'{"message":"rate"}'
        if "/issues?" in url:
            if paginate and "&page=1" in url:
                body = [{"number": 1, "title": "a", "html_url": "https://github.com/o/r/issues/1"}]
                return 200, {"link": '<x>; rel="next"'}, json.dumps(body).encode()
            body = [{"number": 2, "title": "bug", "html_url": "https://github.com/o/r/issues/2"},
                    {"number": 3, "title": "pr-as-issue", "pull_request": {},
                     "html_url": "https://github.com/o/r/pull/3"}]
            return 200, {}, json.dumps(body).encode()
        if "/pulls?" in url:
            body = [{"number": 3, "title": "feat", "draft": True,
                     "html_url": "https://github.com/o/r/pull/3"}]
            return 200, {}, json.dumps(body).encode()
        if "/actions/runs" in url:
            body = {"workflow_runs": [{
                "id": 9, "name": "CI", "status": "completed",
                "conclusion": ci_conclusion, "created_at": _iso(NOW - ci_age),
                "updated_at": _iso(NOW - ci_age), "head_sha": "abc1234def",
                "html_url": "https://github.com/o/r/actions/runs/9"}]}
            return 200, {}, json.dumps(body).encode()
        if "/releases" in url:
            return 200, {}, json.dumps([{"tag_name": "v1.0",
                                          "html_url": "https://github.com/o/r/releases/v1.0",
                                          "published_at": _iso(NOW - 86400)}]).encode()
        if "/commits/" in url:
            return 200, {}, json.dumps({"sha": "abc1234def",
                                         "html_url": "https://github.com/o/r/commit/abc"}).encode()
        body = {"full_name": "o/r", "description": "demo",
                "html_url": "https://github.com/o/r", "default_branch": "main",
                "visibility": "public", "language": "Python",
                "pushed_at": _iso(NOW - 60), "archived": False}
        return 200, {}, json.dumps(body).encode()

    fetcher.calls = calls
    return fetcher


def make_store():
    store = Store()
    store.add_project(Project(id=17, name="r", github_url="https://github.com/o/r"))
    return store


class GitHubSnapshotTests(unittest.TestCase):
    def test_snapshot_counts_head_and_findings(self):
        snap = GitHubClient(fetcher=make_fetcher()).snapshot("o", "r", now=NOW)
        self.assertEqual(snap["open_issues"]["count"], 1)  # PR excluded
        self.assertEqual(snap["open_pull_requests"]["count"], 1)
        self.assertEqual(snap["default_branch_head"]["sha"], "abc1234def")
        self.assertEqual(snap["latest_release"]["tag_name"], "v1.0")
        self.assertTrue(any("CI" in f["title"] for f in snap["findings"]))
        self.assertEqual(snap["health_input"]["ci"]["status"], "failure")
        self.assertTrue(snap["health_input"]["source"].startswith("https://github.com/"))

    def test_pagination_bounded_and_followed(self):
        fetcher = make_fetcher(paginate=True)
        snap = GitHubClient(fetcher=fetcher).snapshot("o", "r", now=NOW)
        self.assertEqual(snap["open_issues"]["count"], 2)  # page1 + page2 issue
        self.assertTrue(any("&page=2" in u for u, _ in fetcher.calls))

    def test_404_aborts_no_half_snapshot(self):
        client = GitHubClient(fetcher=make_fetcher(fail_path="/actions/runs"))
        with self.assertRaises(GitHubError) as ctx:
            client.snapshot("o", "r", now=NOW)
        self.assertEqual(ctx.exception.code, "not_found")

    def test_rate_limit_structured(self):
        client = GitHubClient(fetcher=make_fetcher(rate_limit=True))
        with self.assertRaises(GitHubError) as ctx:
            client.snapshot("o", "r", now=NOW)
        self.assertEqual(ctx.exception.code, "rate_limited")

    def test_invalid_owner_repo(self):
        with self.assertRaises(GitHubError):
            GitHubClient(fetcher=make_fetcher()).snapshot("../etc", "r")

    def test_token_from_env_never_in_snapshot_or_audit(self):
        fetcher = make_fetcher()
        with mock.patch.dict(os.environ, {"GH_TEST_TOKEN": "sekrit-value"}):
            snap = GitHubClient(fetcher=fetcher, token_env="GH_TEST_TOKEN").snapshot(
                "o", "r", now=NOW)
        self.assertTrue(any(h.get("Authorization") == "Bearer sekrit-value"
                            for _, h in fetcher.calls))
        self.assertNotIn("sekrit-value", json.dumps(snap))
        store = make_store()
        ingest_snapshot(store, 17, snap)
        self.assertNotIn("sekrit-value", json.dumps(store.audit))


class IngestTests(unittest.TestCase):
    def test_ingest_health_tasks_and_dedup_on_reingest(self):
        store = make_store()
        snap = GitHubClient(fetcher=make_fetcher()).snapshot("o", "r", now=NOW)
        first = ingest_snapshot(store, 17, snap)
        self.assertGreater(len(first["tasks"]["created"]), 0)
        self.assertFalse(first["auto_merge"] or first["auto_deploy"])
        ci = [i for i in first["health"]["indicators"] if i["name"] == "ci"][0]
        self.assertEqual(ci["score"], 0.0)  # failure
        second = ingest_snapshot(store, 17, snap)
        self.assertEqual(len(second["tasks"]["created"]), 0)
        self.assertGreater(second["tasks"]["skipped_duplicates"], 0)

    def test_stale_ci_not_green(self):
        store = make_store()
        snap = GitHubClient(fetcher=make_fetcher(
            ci_conclusion="success", ci_age=3 * 86400)).snapshot("o", "r", now=NOW)
        out = ingest_snapshot(store, 17, snap)
        ci = [i for i in out["health"]["indicators"] if i["name"] == "ci"][0]
        self.assertTrue(ci["value"]["stale"])
        self.assertEqual(ci["score"], 0.0)

    def test_repo_mismatch_forbidden(self):
        store = make_store()
        snap = GitHubClient(fetcher=make_fetcher()).snapshot("other", "repo", now=NOW)
        with self.assertRaises(GitHubError) as ctx:
            ingest_snapshot(store, 17, snap)
        self.assertEqual(ctx.exception.code, "forbidden")


class MCPGitHubTests(unittest.TestCase):
    def _server(self, granted=(17,)):
        return MCPServer(make_store(), granted_projects=list(granted),
                         agent_id="test", github_client=GitHubClient(
                             fetcher=make_fetcher()))

    def _call(self, server, name, args):
        return server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": name, "arguments": args}})["result"]

    def test_tools_listed_and_snapshot_read(self):
        server = self._server()
        tools = server.handle({"jsonrpc": "2.0", "id": 1,
                               "method": "tools/list"})["result"]["tools"]
        names = {t["name"]: t for t in tools}
        self.assertIn("intel_github_snapshot", names)
        self.assertTrue(names["intel_github_snapshot"]["annotations"]["readOnlyHint"])
        self.assertFalse(names["intel_github_ingest"]["annotations"]["readOnlyHint"])
        out = self._call(server, "intel_github_snapshot",
                         {"project_id": 17, "owner": "o", "repo": "r"})
        self.assertFalse(out["isError"])
        self.assertEqual(out["structuredContent"]["repository"], "o/r")

    def test_ingest_write_and_authz_forbidden(self):
        server = self._server()
        out = self._call(server, "intel_github_ingest",
                         {"project_id": 17, "owner": "o", "repo": "r"})
        self.assertFalse(out["isError"])
        denied = self._call(server, "intel_github_ingest",
                            {"project_id": 99, "owner": "o", "repo": "r"})
        self.assertTrue(denied["isError"])
        self.assertEqual(denied["structuredContent"]["error"]["code"], "forbidden")
        mismatch = self._call(server, "intel_github_snapshot",
                              {"project_id": 17, "owner": "evil", "repo": "x"})
        self.assertTrue(mismatch["isError"])


if __name__ == "__main__":
    unittest.main()
