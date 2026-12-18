"""Live GitHub/CI snapshot ingestion (stdlib only, Slice 3).

Token-free public API by default. An optional token is read only from a
named environment variable, sent as a bearer header, and never logged,
stored in a snapshot, or written to the audit log. External GitHub content
is data, never instructions. Any failed sub-request aborts the whole
snapshot: no half snapshots are ingested.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .core import SCHEMA_VERSION, IntelligenceError

API_BASE = "https://api.github.com"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_PAGES = 5
_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


class GitHubError(IntelligenceError):
    pass


def parse_github_url(url: str):
    m = re.match(r"^https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", url or "")
    return (m.group(1), m.group(2)) if m else None


def _epoch(iso: str):
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _default_fetcher(url, headers, timeout):
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, \
                resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, \
            exc.read(MAX_RESPONSE_BYTES + 1)


class GitHubClient:
    def __init__(self, fetcher=None, token_env="GITHUB_TOKEN", timeout=15):
        self.fetcher = fetcher or _default_fetcher
        self.token_env = token_env
        self.timeout = timeout

    def _get(self, path):
        headers = {"Accept": "application/vnd.github+json",
                   "User-Agent": "projectsheets-intelligence/0.3",
                   "X-GitHub-Api-Version": "2022-11-28"}
        token = os.environ.get(self.token_env) if self.token_env else None
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            status, resp_headers, body = self.fetcher(
                API_BASE + path, headers, self.timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubError("github_unreachable", f"GitHub request failed: {exc}")
        if len(body) > MAX_RESPONSE_BYTES:
            raise GitHubError("response_too_large", "GitHub response exceeds size cap")
        if status == 404:
            raise GitHubError("not_found", f"GitHub resource not found: {path}")
        if status == 429 or (status == 403 and
                             resp_headers.get("x-ratelimit-remaining") == "0"):
            reset = resp_headers.get("x-ratelimit-reset", "")
            raise GitHubError("rate_limited",
                              f"GitHub rate limit exhausted (reset epoch {reset})")
        if status != 200:
            raise GitHubError("github_http_error", f"GitHub HTTP {status} for {path}")
        try:
            return json.loads(body), resp_headers
        except (ValueError, UnicodeDecodeError):
            raise GitHubError("invalid_response", f"GitHub returned invalid JSON for {path}")

    def _paginate(self, path, extract=lambda d: d):
        items, page = [], 1
        sep = "&" if "?" in path else "?"
        while page <= MAX_PAGES:
            data, headers = self._get(f"{path}{sep}per_page=100&page={page}")
            batch = extract(data)
            if not isinstance(batch, list):
                raise GitHubError("invalid_response", f"expected list from {path}")
            items.extend(batch)
            if 'rel="next"' not in headers.get("link", ""):
                break
            page += 1
        return items

    def snapshot(self, owner, repo, now=None):
        if not (_NAME.match(owner or "") and _NAME.match(repo or "")):
            raise GitHubError("invalid", "owner/repo contain invalid characters")
        now = now if now is not None else time.time()
        base = f"/repos/{owner}/{repo}"
        meta, _ = self._get(base)
        issues_all = self._paginate(f"{base}/issues?state=open")
        pulls = self._paginate(f"{base}/pulls?state=open")
        runs_data, _ = self._get(f"{base}/actions/runs?per_page=20")
        runs = runs_data.get("workflow_runs", []) if isinstance(runs_data, dict) else []
        releases, _ = self._get(f"{base}/releases?per_page=5")
        branch = meta.get("default_branch", "main")
        head, _ = self._get(f"{base}/commits/{branch}")
        issues = [i for i in issues_all if "pull_request" not in i]
        latest_run = runs[0] if runs else None
        ci = {}
        if latest_run:
            ci = {"status": latest_run.get("conclusion") or latest_run.get("status"),
                  "run_status": latest_run.get("status"),
                  "finished_at": _epoch(latest_run.get("updated_at")),
                  "source": latest_run.get("html_url", ""),
                  "head_sha": latest_run.get("head_sha", ""),
                  "workflow": latest_run.get("name", "")}
        health_input = {"open_issues": len(issues),
                        "open_pull_requests": len(pulls),
                        "ci": ci, "timestamp": now,
                        "source": meta.get("html_url", f"https://github.com/{owner}/{repo}")}
        findings = []
        if latest_run and latest_run.get("conclusion") == "failure":
            findings.append({
                "title": f"[GitHub CI] {latest_run.get('name', 'workflow')} failed "
                         f"on {str(latest_run.get('head_sha', ''))[:7]}",
                "origin": latest_run.get("html_url", "")})
        for item in issues[:20]:
            findings.append({"title": f"[GitHub] Issue #{item.get('number')}: "
                                      f"{item.get('title', '')}"[:200],
                             "origin": item.get("html_url", "")})
        for item in pulls[:20]:
            findings.append({"title": f"[GitHub] PR #{item.get('number')}: "
                                      f"{item.get('title', '')}"[:200],
                             "origin": item.get("html_url", "")})
        return {
            "schema_version": SCHEMA_VERSION,
            "repository": f"{owner}/{repo}",
            "fetched_at": now,
            "fetched_at_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "source": f"{API_BASE}{base}",
            "repo": {"full_name": meta.get("full_name"),
                     "description": meta.get("description"),
                     "html_url": meta.get("html_url"),
                     "default_branch": branch,
                     "visibility": meta.get("visibility"),
                     "language": meta.get("language"),
                     "pushed_at": meta.get("pushed_at"),
                     "archived": meta.get("archived", False)},
            "default_branch_head": {"sha": head.get("sha"),
                                    "html_url": head.get("html_url")},
            "open_issues": {"count": len(issues), "items": [
                {"number": i.get("number"), "title": i.get("title"),
                 "html_url": i.get("html_url"), "updated_at": i.get("updated_at")}
                for i in issues[:50]]},
            "open_pull_requests": {"count": len(pulls), "items": [
                {"number": p.get("number"), "title": p.get("title"),
                 "html_url": p.get("html_url"), "draft": p.get("draft", False),
                 "updated_at": p.get("updated_at")} for p in pulls[:50]]},
            "workflow_runs": [
                {"id": r.get("id"), "name": r.get("name"),
                 "status": r.get("status"), "conclusion": r.get("conclusion"),
                 "created_at": r.get("created_at"), "updated_at": r.get("updated_at"),
                 "head_sha": r.get("head_sha"), "html_url": r.get("html_url")}
                for r in runs[:20]],
            "latest_release": ({"tag_name": releases[0].get("tag_name"),
                                "html_url": releases[0].get("html_url"),
                                "published_at": releases[0].get("published_at")}
                               if releases else None),
            "health_input": health_input,
            "findings": findings,
        }


def check_repo_match(project, owner, repo):
    url = getattr(project, "github_url", "") or ""
    if url:
        parsed = parse_github_url(url)
        if parsed and (parsed[0].lower(), parsed[1].lower()) != (owner.lower(), repo.lower()):
            raise GitHubError("forbidden",
                              f"repo {owner}/{repo} does not match project github_url {url}")


def ingest_snapshot(store, project_id, snapshot, actor="github-ingest"):
    project = store.require_project(project_id)
    owner, _, repo = snapshot["repository"].partition("/")
    check_repo_match(project, owner, repo)
    health = store.project_health(project_id, snapshot["health_input"],
                                  now=snapshot["fetched_at"])
    tasks = store.generate_tasks(project_id, snapshot["findings"])
    store.record_health(project_id, health, {
        "repository": snapshot["repository"],
        "fetched_at": snapshot["fetched_at"],
        "workflow_runs": snapshot.get("workflow_runs", [])[:20],
        "default_branch_head": snapshot.get("default_branch_head", {}),
        "latest_release": snapshot.get("latest_release")})
    store.log(actor, "github.ingest",
              {"project_id": project_id, "repository": snapshot["repository"],
               "head": snapshot["default_branch_head"].get("sha"),
               "created": len(tasks["created"]),
               "skipped_duplicates": tasks["skipped_duplicates"]})
    return {"project_id": project_id, "repository": snapshot["repository"],
            "fetched_at": snapshot["fetched_at"], "health": health,
            "tasks": tasks, "auto_merge": False, "auto_deploy": False}
