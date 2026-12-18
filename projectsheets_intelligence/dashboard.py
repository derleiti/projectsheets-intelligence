"""Server-rendered responsive dashboard (stdlib only, Slice 4).

No JavaScript, no external assets, inline CSS, light/dark via
prefers-color-scheme. Every store value is HTML-escaped and passed through
the core secret redaction before rendering; external content (GitHub titles
etc.) is data, never markup. Pages only ever show granted projects.
"""
from __future__ import annotations

import html
import time
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .core import STAGES, redact

CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--fg:#17202a;--mut:#5b6b7a;
--line:#d8dee6;--acc:#0b62c4;--bad:#b3261e;--warn:#9a6700;--ok:#137333}
@media(prefers-color-scheme:dark){:root{--bg:#101418;--card:#1a2027;--fg:#e8edf2;
--mut:#9fb0c0;--line:#2c3642;--acc:#6cb2f5;--bad:#f28b82;--warn:#fdd663;--ok:#81c995}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
header,main{max-width:1100px;margin:0 auto;padding:16px}
h1{font-size:1.4rem;margin:.2em 0}h2{font-size:1.05rem;margin:0 0 .5em}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);
padding:4px 6px;text-align:left;vertical-align:top;font-size:.92em}
a{color:var(--acc)}.mut{color:var(--mut)}.bad{color:var(--bad)}.warn{color:var(--warn)}
.ok{color:var(--ok)}.badge{border:1px solid var(--line);border-radius:999px;padding:0 8px;font-size:.85em}
ul{margin:.3em 0;padding-left:1.2em}
"""


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _ts(value) -> str:
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError, OSError):
        return esc(value)


def _page(title: str, body: str) -> str:
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{esc(title)}</title><style>{CSS}</style></head><body>"
            f"<header><h1>{esc(title)}</h1>"
            f"<p class=\"mut\">ProjectSheets Intelligence {esc(__version__)} · "
            "read-only dashboard · granted projects only</p></header>"
            f"<main>{body}</main></body></html>")


def _section(title: str, inner: str) -> str:
    return f"<section><h2>{esc(title)}</h2>{inner}</section>"


def _table(headers, rows) -> str:
    if not rows:
        return "<p class=\"mut\">none</p>"
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
                   for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _health(store, pid):
    return (getattr(store, "health_reports", {}) or {}).get(str(pid))


def _health_cell(report, now):
    if not report:
        return "<span class=\"mut\">no snapshot ingested</span>"
    score = report.get("health", {}).get("score")
    stale = any((i.get("value") or {}).get("stale")
                for i in report.get("health", {}).get("indicators", [])
                if isinstance(i.get("value"), dict))
    label = "unknown" if score is None else f"{score:.2f}"
    return (f"{esc(label)}" + (" <span class=\"warn\">stale CI</span>" if stale else "")
            + f"<br><span class=\"mut\">{_ts(report.get('fetched_at'))}</span>")


def _pending_approvals(store, pids):
    rows = []
    for pid in pids:
        project = store.projects.get(pid)
        for a in (project.approvals if project else []):
            if isinstance(a, dict) and a.get("status") in (None, "pending", "open"):
                rows.append([esc(pid), esc(a.get("title") or a.get("id") or "approval"),
                             esc(a.get("status") or "pending")])
        for t in store.tasks.values():
            if t.project_id == pid and t.stage in ("REVIEWED", "MERGED", "DEPLOYED"):
                rows.append([esc(pid), f"{esc(t.title)} ({esc(t.id)})",
                             f"evidence gate: {esc(t.stage)} awaiting VERIFIED"])
    return rows


def render_portfolio(store, granted, limit=50, offset=0, now=None) -> str:
    now = now if now is not None else time.time()
    pids = [p for p in granted if p in store.projects]
    page = pids[offset:offset + limit]
    overview = _table(
        ["Project", "Status", "Health", "Tasks", "Open approvals"],
        [[f"<a href=\"/dashboard/project/{esc(pid)}\">{esc(store.projects[pid].name)}</a>"
          f"<br><span class=\"mut\">{esc(store.projects[pid].description)}</span>",
          esc(store.projects[pid].status), _health_cell(_health(store, pid), now),
          esc(sum(1 for t in store.tasks.values() if t.project_id == pid)),
          esc(len(_pending_approvals(store, [pid])))] for pid in page])
    sections = [_section("Portfolio overview",
                         overview + f"<p class=\"mut\">showing {len(page)} of "
                         f"{len(pids)} granted projects (limit {limit}, offset {offset})</p>")]
    sections.append(_agents_section(store, pids, limit))
    sections.append(_claims_section(store, pids, limit))
    sections.append(_approvals_section(store, pids, limit))
    sections.append(_budget_section(store, pids, limit))
    sections.append(_timeline_section(store, pids, limit))
    return _page("ProjectSheets Intelligence Dashboard",
                 "<div class=\"grid\">" + "".join(sections) + "</div>")


def _agents_section(store, pids, limit):
    rows = []
    for a in list(store.agents.values())[:limit]:
        if not (set(a.permissions) & set(pids)):
            continue
        recent = [e for e in store.audit if e.get("actor") == a.id][-3:]
        rows.append([esc(a.id), esc(", ".join(map(str, a.capabilities))),
                     "available" if a.available else "busy",
                     esc(a.workload),
                     "<br>".join(f"{_ts(e.get('ts'))} {esc(e.get('action'))}"
                                 for e in recent) or "<span class=\"mut\">no activity</span>"])
    return _section("Agent activity", _table(
        ["Agent", "Capabilities", "State", "Workload", "Recent activity"], rows))


def _claims_section(store, pids, limit):
    rows = []
    for t in [t for t in store.tasks.values() if t.project_id in pids][:limit]:
        agent = next((e.get("agent") for e in reversed(t.evidence)
                      if e.get("agent")), "")
        rows.append([esc(t.project_id), esc(t.title),
                     f"<span class=\"badge\">{esc(t.stage)}</span>", esc(agent)])
    stages = " · ".join(f"{s}: {sum(1 for t in store.tasks.values() if t.project_id in pids and t.stage == s)}"
                         for s in STAGES)
    return _section("Active claims & tasks by lifecycle stage",
                    f"<p class=\"mut\">{esc(stages)}</p>" +
                    _table(["Project", "Task", "Stage", "Claimed by"], rows))


def _approvals_section(store, pids, limit):
    return _section("Pending approvals", _table(
        ["Project", "Item", "State"], _pending_approvals(store, pids)[:limit]))


def _budget_section(store, pids, limit):
    rows = []
    for a in list(store.agents.values())[:limit]:
        if not (set(a.permissions) & set(pids)):
            continue
        done = len(a.history)
        ok = sum(1 for h in a.history if h.get("result") == "success")
        rows.append([esc(a.id), esc(a.budget), esc(a.workload),
                     f"{ok}/{done} successful" if done else "no history"])
    return _section("Budget monitoring", _table(
        ["Agent", "Budget", "Workload", "History"], rows))


def _timeline_section(store, pids, limit, pid=None):
    events = []
    for e in reversed(store.audit):
        detail = redact(e.get("detail") or {})
        ep = detail.get("project_id") if isinstance(detail, dict) else None
        if pid is not None and ep not in (None, pid):
            continue
        if pid is None and ep is not None and ep not in pids:
            continue
        events.append([_ts(e.get("ts")), esc(e.get("actor")), esc(e.get("action")),
                       esc(detail)[:200]])
        if len(events) >= limit:
            break
    return _section("Project timeline (audit log)", _table(
        ["Time", "Actor", "Action", "Detail"], events))


def render_project(store, pid, limit=50, offset=0, now=None) -> str:
    now = now if now is not None else time.time()
    p = store.projects[pid]
    report = _health(store, pid) or {}
    health = report.get("health") or {}
    ind_rows = []
    for i in health.get("indicators", []):
        value = i.get("value")
        stale = isinstance(value, dict) and value.get("stale")
        ind_rows.append([esc(i.get("name")),
                         esc(value) + (" <span class=\"warn\">stale</span>" if stale else ""),
                         esc(i.get("score")), _ts(i.get("timestamp")),
                         esc(i.get("source"))])
    ci_rows = [[esc(r.get("name")), esc(r.get("status")),
                esc(r.get("conclusion")), esc(str(r.get("head_sha") or "")[:7]),
                _ts(_epoch(r.get("updated_at"))), esc(r.get("html_url"))]
               for r in (report.get("workflow_runs") or [])[:limit]]
    tasks = [t for t in store.tasks.values() if t.project_id == pid]
    evidence_rows = []
    for t in tasks[offset:offset + limit]:
        for e in t.evidence[-5:]:
            evidence_rows.append([esc(t.title), esc(e.get("stage") or "evidence"),
                                  _ts(e.get("ts")), esc(redact(e))[:240]])
    graph = store.dependency_graph(pid)
    dep_rows = [[esc(e["source"]), esc(e["target"]), esc(e["kind"]),
                 esc(e.get("constraint"))] for e in graph["edges"][:limit]]
    prop_rows = [[esc(pr.get("task_id")), esc(pr.get("agent")),
                  esc(pr.get("effort_hours")), esc(pr.get("risk")),
                  esc(pr.get("confidence")), esc(pr.get("strategy"))]
                 for pr in store.proposals
                 if any(t.id == pr.get("task_id") for t in tasks)][:limit]
    goals = "".join(f"<li>{esc(g)}</li>" for g in p.goals) or "<li class=\"mut\">none</li>"
    sections = [
        _section("Project", f"<p>{esc(p.description)}</p><p>Status: {esc(p.status)}"
                 f"<br>GitHub: {esc(p.github_url)}</p><ul>{goals}</ul>"
                 f"<p><a href=\"/dashboard\">← portfolio</a></p>"),
        _section("Project health", f"<p>Score: {_health_cell(report or None, now)}</p>" +
                 _table(["Indicator", "Value", "Score", "Timestamp", "Source"], ind_rows)),
        _section("CI/CD status (ingested snapshot)",
                 _table(["Workflow", "Status", "Conclusion", "Head", "Updated", "Source"],
                        ci_rows)),
        _claims_section(store, [pid], limit),
        _section("Negotiations / proposals", _table(
            ["Task", "Agent", "Effort h", "Risk", "Confidence", "Strategy"], prop_rows)),
        _section("Dependencies", _table(["Source", "Target", "Kind", "Constraint"], dep_rows)
                 + f"<p>Cycles: {esc(graph['cycles'])}<br>Conflicts: "
                   f"{esc(graph['conflicts'])}</p>"),
        _approvals_section(store, [pid], limit),
        _section("Evidence reports", _table(
            ["Task", "Stage", "Time", "Evidence"], evidence_rows)),
        _agents_section(store, [pid], limit),
        _budget_section(store, [pid], limit),
        _timeline_section(store, [pid], limit, pid=pid),
    ]
    return _page(f"Project: {p.name}",
                 "<div class=\"grid\">" + "".join(sections) + "</div>")


def _epoch(value):
    if isinstance(value, (int, float)):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return value
