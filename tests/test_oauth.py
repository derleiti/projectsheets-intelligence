"""Slice 5 OAuth resource-server tests (fake introspection, no network)."""
import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from projectsheets_intelligence.core import Project, Store
from projectsheets_intelligence.http_server import serve
from projectsheets_intelligence.mcp_server import MCPServer
from projectsheets_intelligence.oauth import (USER_AGENT,
                                               IntrospectionClient,
                                               OAuthConfig)

ISSUER = "https://projectsheets.ailinux.me/oauth"
RESOURCE = "https://intel.example.test/v1/mcp"
SECRET = "client-secret-must-not-leak"


def claims(**over):
    base = {"active": True, "sub": "agent-x", "iss": ISSUER,
            "aud": RESOURCE, "exp": time.time() + 3600,
            "scope": "projectsheets:read", "granted_projects": [1]}
    base.update(over)
    return base


TOKENS = {
    "read-token": claims(),
    "write-token": claims(scope="projectsheets:write"),
    "admin-token": claims(scope="projectsheets:admin"),
    "expired-token": claims(exp=time.time() - 10),
    "inactive-token": claims(active=False),
    "wrong-aud": claims(aud="https://other.example.test/v1/mcp"),
    "wrong-iss": claims(iss="https://evil.example.test/oauth"),
    "no-claim-write": claims(scope="projectsheets:write"),
    "foreign-grant": claims(granted_projects=[2]),
    "no-scope": claims(scope="openid"),
}
del TOKENS["no-claim-write"]["granted_projects"]


def fake_fetcher(url, body, headers, timeout):
    assert url.startswith("https://")
    token = urllib.parse.parse_qs(body.decode())["token"][0]
    if token not in TOKENS:
        return 200, json.dumps({"active": False}).encode()
    return 200, json.dumps(TOKENS[token]).encode()


class OAuthHTTPTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["TEST_OAUTH_CLIENT_ID"] = "intel-rs"
        os.environ["TEST_OAUTH_CLIENT_SECRET"] = SECRET
        store = Store()
        store.add_project(Project(id=1, name="one"))
        store.add_project(Project(id=2, name="two-secret-name"))
        cls.store = store
        config = OAuthConfig(
            resource=RESOURCE, authorization_servers=[ISSUER],
            introspection_url="https://projectsheets.ailinux.me/oauth/introspect",
            client_id_env="TEST_OAUTH_CLIENT_ID",
            client_secret_env="TEST_OAUTH_CLIENT_SECRET",
            fetcher=fake_fetcher)
        cls.httpd = serve(MCPServer(store, granted_projects=[1, 2]),
                          host="127.0.0.1", port=0, oauth=config)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def req(self, path, token=None, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data,
            method="POST" if data else "GET",
            headers={"Content-Type": "application/json",
                     **({"Authorization": f"Bearer {token}"}
                        if token else {})})
        try:
            with urllib.request.urlopen(request, timeout=5) as resp:
                return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read().decode()

    def call(self, token, name, args):
        return self.req("/v1/mcp", token, {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}})

    def test_metadata_endpoint(self):
        for path in ("/.well-known/oauth-protected-resource",
                     "/.well-known/oauth-protected-resource/v1/mcp"):
            status, _, body = self.req(path)
            self.assertEqual(status, 200)
            meta = json.loads(body)
            self.assertEqual(meta["resource"], RESOURCE)
            self.assertEqual(meta["authorization_servers"], [ISSUER])
            self.assertIn("projectsheets:write", meta["scopes_supported"])
            self.assertEqual(meta["bearer_methods_supported"], ["header"])

    def test_401_www_authenticate(self):
        status, headers, _ = self.req("/dashboard")
        self.assertEqual(status, 401)
        challenge = headers["WWW-Authenticate"]
        self.assertIn("resource_metadata=", challenge)
        self.assertIn("/.well-known/oauth-protected-resource/v1/mcp",
                      challenge)
        self.assertIn('scope="projectsheets:read"', challenge)

    def test_read_token_reads_but_write_403(self):
        status, _, body = self.call("read-token", "intel_memory_list",
                                    {"project_id": 1})
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["result"]["isError"])
        status, headers, body = self.call(
            "read-token", "intel_memory_add",
            {"project_id": 1, "kind": "k", "title": "t", "body": "b",
             "origin": "o", "author": "a"})
        self.assertEqual(status, 403)
        self.assertIn("insufficient_scope", body)
        self.assertIn('error="insufficient_scope"',
                      headers["WWW-Authenticate"])
        # tools/list for read token hides write tools
        status, _, body = self.req("/v1/mcp", "read-token", {
            "jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in json.loads(body)["result"]["tools"]]
        self.assertIn("intel_memory_list", names)
        self.assertNotIn("intel_memory_add", names)

    def test_write_and_admin_tokens(self):
        for token in ("write-token", "admin-token"):
            status, _, body = self.call(
                token, "intel_memory_add",
                {"project_id": 1, "kind": "k", "title": token, "body": "b",
                 "origin": "o", "author": "a"})
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(body)["result"]["isError"])

    def test_invalid_tokens_401(self):
        for token in ("expired-token", "inactive-token", "wrong-aud",
                      "wrong-iss", "unknown"):
            status, headers, _ = self.req("/dashboard", token)
            self.assertEqual(status, 401, token)
            self.assertIn("WWW-Authenticate", headers)

    def test_no_scope_403(self):
        status, _, body = self.req("/dashboard", "no-scope")
        self.assertEqual(status, 403)
        self.assertIn("insufficient_scope", body)

    def test_granted_claim_intersection(self):
        # claim [2] intersect server [1,2] -> project 1 denied, 2 allowed
        status, _, body = self.call("foreign-grant", "intel_memory_list",
                                    {"project_id": 1})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["result"]["isError"])
        status, _, body = self.req("/dashboard/project/1", "foreign-grant")
        self.assertEqual(status, 404)
        self.assertNotIn("one", body)

    def test_no_claim_write_denied_read_allowed(self):
        status, _, body = self.call(
            "no-claim-write", "intel_memory_add",
            {"project_id": 1, "kind": "k", "title": "t", "body": "b",
             "origin": "o", "author": "a"})
        self.assertEqual(status, 200)  # structured forbidden, not crash
        self.assertTrue(json.loads(body)["result"]["isError"])
        status, _, _ = self.req("/dashboard", "no-claim-write")
        self.assertEqual(status, 200)

    def test_secret_hygiene(self):
        for token in ("read-token", "expired-token"):
            _, _, body = self.req("/dashboard", token)
            self.assertNotIn(SECRET, body)
            self.assertNotIn(token, body)
        self.assertNotIn(SECRET, json.dumps(self.store.audit, default=str))

    def test_config_conflict_and_https(self):
        with self.assertRaises(ValueError):
            serve(MCPServer(Store(), [1]), port=0, token="x",
                  oauth=OAuthConfig(resource=RESOURCE,
                                    authorization_servers=[ISSUER],
                                    introspection_url="https://a.test/i",
                                    fetcher=fake_fetcher))
        with self.assertRaises(ValueError):
            OAuthConfig(resource="http://evil.test/v1/mcp",
                        authorization_servers=[ISSUER],
                        introspection_url="https://a.test/i")


class IntrospectionUserAgentTest(unittest.TestCase):
    """Regression 2026-12-19: no UA -> urllib default -> Cloudflare
    error 1010 at the production introspection endpoint -> gateway
    intel_* tools unavailable. The request must carry our UA."""

    def test_introspection_request_carries_user_agent(self):
        seen = {}

        def capturing_fetcher(url, body, headers, timeout):
            seen.update(headers)
            return 200, json.dumps(claims()).encode()

        config = OAuthConfig(
            resource=RESOURCE, authorization_servers=[ISSUER],
            introspection_url="https://projectsheets.ailinux.me/oauth/introspect",
            fetcher=capturing_fetcher)
        principal = IntrospectionClient(config).authenticate("read-token")
        self.assertEqual(principal.subject, "agent-x")
        self.assertEqual(seen.get("User-Agent"), USER_AGENT)
        self.assertNotIn("Python-urllib", seen.get("User-Agent", ""))


if __name__ == "__main__":
    unittest.main()
