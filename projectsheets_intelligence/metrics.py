"""Research Slice 3: read-only metrics aggregation (Markus defaults
2026-12-19: 30d default / 366d max, no agent ranking, MCP only, Weg A --
board metrics are null + source_unavailable, never estimated).

Honesty rules (binding, from the spec):
- Every metric carries value, unit, source and sample size n; the
  response carries the window (from inclusive, to exclusive, UTC) and
  each section its data_start (earliest available source timestamp).
- No percentage without n; n < 5 is flagged small_sample and always
  carries the fraction "x/y" next to the percent value.
- Durations/ages are medians (p90 only from n >= 10), never a bare mean.
- Missing data is null + reason (no_data / source_unavailable /
  not_recorded), never 0 pretending to be unknown. A real counted 0
  stays 0 with its n.
- Stale health snapshots (> 24 h) are marked stale and never counted
  as fresh/green.
- No contents: no titles, bodies or chat text, only counters,
  durations, rates, timestamps, agent/project ids.
- Aggregation is on-read with a scan cap; hitting the cap sets
  truncated=true instead of silently returning partial numbers.
  No cache in this slice (spec-optional), no audit write (keeps the
  tools purely read-only and avoids metrics inflating themselves).
"""
from __future__ import annotations

import time
from collections import Counter
from datetime import datetime, timezone

from .errors import IntelligenceError

SECTIONS = ("bughunt", "artifacts", "knowledge", "audit", "health", "board")
DEFAULT_DAYS = 30
MAX_DAYS = 366
SMALL_SAMPLE = 5
STALE_AFTER_SECONDS = 86400
OPEN_STATUSES = ("reported", "reproduced", "confirmed")
FINDING_STATUSES = ("reported", "reproduced", "confirmed", "fixed",
                    "wontfix", "duplicate", "not_reproducible")
SEVERITIES = ("low", "medium", "high", "critical")


def _iso(ts):
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), timezone.utc).isoformat()


def _parse_ts(value, field):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise IntelligenceError(
                "invalid", f"{field} must be ISO-8601 or epoch seconds")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    raise IntelligenceError("invalid", f"{field} must be ISO-8601")


def _median(values):
    vals = sorted(values)
    n = len(vals)
    if n == 0:
        return None
    mid = n // 2
    if n % 2:
        return float(vals[mid])
    return (vals[mid - 1] + vals[mid]) / 2.0


def _p90(values):
    vals = sorted(values)
    if len(vals) < 10:
        return None
    # nearest-rank: ceil(0.9 * n) - 1 (LOW-8, was int(0.9*n))
    idx = min(len(vals) - 1, -(-9 * len(vals) // 10) - 1)
    return float(vals[idx])


class MetricsMixin:
    metrics_scan_cap = 10000  # per collection; tests may lower it

    # --- window / envelope helpers -------------------------------------
    def _metrics_window(self, days=None, date_from=None, date_to=None,
                        now=None):
        now = float(now) if now is not None else time.time()
        if date_from is not None or date_to is not None:
            if days is not None:
                raise IntelligenceError(
                    "invalid", "pass either days or from/to, not both")
            start = (_parse_ts(date_from, "from") if date_from is not None
                     else now - DEFAULT_DAYS * 86400)
            end = _parse_ts(date_to, "to") if date_to is not None else now
        else:
            days = DEFAULT_DAYS if days is None else days
            if isinstance(days, bool) or not isinstance(days, (int, float)) \
                    or int(days) != days or not 1 <= days <= MAX_DAYS:
                raise IntelligenceError(
                    "invalid", f"days must be an integer 1..{MAX_DAYS}")
            end = now
            start = now - int(days) * 86400
        if end <= start:
            raise IntelligenceError("invalid", "to must be after from")
        if end - start > MAX_DAYS * 86400:
            raise IntelligenceError(
                "invalid", f"window exceeds {MAX_DAYS} days")
        return start, end, now

    @staticmethod
    def _window_view(start, end):
        return {"from": _iso(start), "to": _iso(end),
                "from_inclusive": True, "to_exclusive": True,
                "timezone": "UTC"}

    @staticmethod
    def _metric(value, unit, source, n, reason=None, **extra):
        out = {"value": value, "unit": unit, "source": source, "n": n}
        if reason:
            out["reason"] = reason
        out.update(extra)
        return out

    def _rate(self, numerator, denominator, source):
        if denominator == 0:
            return self._metric(None, "percent", source, 0,
                                reason="no_data", numerator=numerator,
                                fraction=None, small_sample=True)
        return self._metric(
            round(100.0 * numerator / denominator, 2), "percent", source,
            denominator, numerator=numerator,
            fraction=f"{numerator}/{denominator}",
            small_sample=denominator < SMALL_SAMPLE)

    def _duration(self, values, source):
        if not values:
            return self._metric(None, "seconds", source, 0,
                                reason="no_data", p90_seconds=None)
        return self._metric(_median(values), "seconds", source,
                            len(values), statistic="median",
                            p90_seconds=_p90(values),
                            small_sample=len(values) < SMALL_SAMPLE)

    def _scan(self, items):
        """Apply the scan cap; returns (items, truncated)."""
        items = list(items)
        if len(items) > self.metrics_scan_cap:
            return items[:self.metrics_scan_cap], True
        return items, False

    def _capped(self, iterable):
        """Collect at most scan-cap items from an iterable, stopping
        early once the cap is exceeded (MEDIUM-4: no unbounded
        materialisation, truncated flag instead of silent partials)."""
        out = []
        for item in iterable:
            if len(out) >= self.metrics_scan_cap:
                return out, True
            out.append(item)
        return out, False

    def _over_cap(self, count):
        return count > self.metrics_scan_cap

    @staticmethod
    def _in(ts, start, end):
        return ts is not None and start <= float(ts) < end

    # --- sections --------------------------------------------------------
    def _metrics_bughunt(self, project_ids, start, end, now):
        src = "findings/reviews/transitions"
        cohort_all = [f for f in self.findings.values()
                      if f["project_id"] in project_ids
                      and self._in(f.get("created_at"), start, end)]
        cohort, truncated = self._scan(cohort_all)
        # HIGH-1: reviews only count inside the window, like findings.
        reviews_capped, rev_trunc = self._capped(
            r for r in self.finding_reviews.values()
            if r.get("project_id") in project_ids
            and self._in(r.get("created_at"), start, end))
        truncated = truncated or rev_trunc
        reviews_by_finding = {}
        for r in reviews_capped:
            reviews_by_finding.setdefault(r["finding_id"], []).append(r)
        by_status = Counter(f["status"] for f in cohort)
        by_severity = Counter(f["severity"] for f in cohort)
        reviewed = [f for f in cohort
                    if reviews_by_finding.get(f["id"])]
        confirmed = [f for f in reviewed
                     if f["status"] in ("confirmed", "fixed")]
        not_repro = [f for f in reviewed
                     if f["status"] == "not_reproducible"]
        to_confirmed, to_fixed, conf_to_fixed = [], [], []
        regressions = 0
        fixed_attested = fixed_total = 0
        # HIGH-1 + MEDIUM-4: transitions are window-filtered and the
        # transition scan is capped with a truncated flag.
        transitions, trans_trunc = self._capped(
            (f, t) for f in self.findings.values()
            if f["project_id"] in project_ids
            for t in f.get("transitions", []))
        truncated = truncated or trans_trunc
        cohort_ids = {f["id"] for f in cohort}
        per_finding = {}
        for f, t in transitions:
            if t.get("to") == "reported" and t.get("from") in (
                    "fixed", "wontfix", "duplicate",
                    "not_reproducible") \
                    and self._in(t.get("created_at"), start, end):
                regressions += 1
            if f["id"] in cohort_ids:
                per_finding.setdefault(f["id"], []).append(t)
        for f in cohort:
            conf_ts = fix_ts = None
            for t in per_finding.get(f["id"], []):
                if not self._in(t.get("created_at"), start, end):
                    continue
                if t.get("to") == "confirmed" and conf_ts is None:
                    conf_ts = float(t["created_at"])
                if t.get("to") == "fixed":
                    fix_ts = float(t["created_at"])
                    fixed_total += 1
                    evidence = t.get("evidence_artifact_ids") or []
                    if any(aid in self.artifacts and
                           self.artifacts[aid].get("created_by")
                           != t.get("actor") for aid in evidence):
                        fixed_attested += 1
            if conf_ts is not None:
                to_confirmed.append(conf_ts - float(f["created_at"]))
            if fix_ts is not None:
                to_fixed.append(fix_ts - float(f["created_at"]))
                if conf_ts is not None and fix_ts >= conf_ts:
                    conf_to_fixed.append(fix_ts - conf_ts)
        open_ages = [now - float(f["created_at"]) for f in cohort
                     if f["status"] in OPEN_STATUSES]
        all_reviews = [r for f in cohort
                       for r in reviews_by_finding.get(f["id"], [])]
        second_agent = sum(
            1 for f in cohort for r in reviews_by_finding.get(f["id"], [])
            if r.get("reviewer") != f.get("reporter"))
        # Dedup escalations are only recorded in the audit log
        # (finding.report.dedup with hunt_id); idempotent retries are
        # not recorded anywhere, so that number stays null + reason.
        hunt_ids = {h["id"] for h in self.bug_hunts.values()
                    if h["project_id"] in project_ids}
        esc_entries, esc_trunc = self._capped(
            e for e in self.audit
            if e.get("action") == "finding.report.dedup"
            and self._in(e.get("ts"), start, end)
            and (e.get("detail") or {}).get("hunt_id") in hunt_ids
            and (e.get("detail") or {}).get("escalated"))
        truncated = truncated or esc_trunc
        escalations = len(esc_entries)
        project_findings = [f for f in self.findings.values()
                            if f["project_id"] in project_ids]
        truncated = truncated or self._over_cap(len(project_findings))
        data_start = min((float(f["created_at"])
                          for f in project_findings), default=None)
        # MEDIUM-3: missing conflict counter is unknown, not 0.
        conflict_known = [f for f in cohort
                          if f.get("not_reproducible_conflicts")
                          is not None]
        if len(conflict_known) < len(cohort):
            nr_conflicts = self._metric(
                None, "count", src, len(conflict_known),
                reason="not_recorded",
                missing=len(cohort) - len(conflict_known))
        else:
            nr_conflicts = self._metric(
                sum(int(f["not_reproducible_conflicts"])
                    for f in cohort), "count", src, len(cohort))
        return {
            "source": src, "data_start": _iso(data_start),
            "truncated": truncated,
            "findings_total": self._metric(len(cohort), "count", src,
                                           len(cohort)),
            "by_status": {s: by_status.get(s, 0)
                          for s in FINDING_STATUSES},
            "by_severity": {s: by_severity.get(s, 0) for s in SEVERITIES},
            "confirm_rate": self._rate(len(confirmed), len(reviewed), src),
            "not_reproducible_rate": self._rate(len(not_repro),
                                                len(reviewed), src),
            "duration_reported_to_confirmed": self._duration(to_confirmed,
                                                             src),
            "duration_confirmed_to_fixed": self._duration(conf_to_fixed,
                                                          src),
            "duration_reported_to_fixed": self._duration(to_fixed, src),
            "open_findings_age": {
                **self._duration(open_ages, src),
                "oldest_seconds": max(open_ages) if open_ages else None},
            "regressions": self._metric(regressions, "count", src,
                                        regressions),
            "dedup_escalations": self._metric(escalations, "count",
                                              "audit", escalations),
            "idempotent_retries": self._metric(
                None, "count", src, 0, reason="not_recorded"),
            "review_conflicts": self._metric(
                sum(1 for f in cohort if f.get("review_conflict")),
                "count", src, len(cohort)),
            "not_reproducible_conflicts": nr_conflicts,
            "reviews_per_finding": self._duration(
                [len(reviews_by_finding.get(f["id"], []))
                 for f in reviewed], src) | {"unit": "reviews"},
            "second_agent_review_share": self._rate(second_agent,
                                                    len(all_reviews), src),
            "fixed_independent_attestation_rate": self._rate(
                fixed_attested, fixed_total, src),
        }

    def _metrics_artifacts(self, project_ids, start, end):
        src = "artifact_registry"
        items_all = [a for a in self.artifacts.values()
                     if a["project_id"] in project_ids
                     and self._in(a.get("created_at"), start, end)]
        items, truncated = self._scan(items_all)
        # MEDIUM-3: missing size_bytes is unknown, not 0.
        sizes = [int(a["size_bytes"]) for a in items
                 if a.get("size_bytes") is not None]
        size_missing = len(items) - len(sizes)
        if size_missing:
            total_size = self._metric(None, "bytes", src, len(sizes),
                                      reason="not_recorded",
                                      missing=size_missing)
            median_size = {**self._metric(None, "bytes", src,
                                          len(sizes),
                                          reason="not_recorded",
                                          missing=size_missing,
                                          p90_seconds=None)}
        else:
            total_size = self._metric(sum(sizes), "bytes", src,
                                      len(items))
            median_size = {**self._duration(sizes, src),
                           "unit": "bytes"}
        tombstoned = sum(1 for a in items if a.get("status") == "deleted")
        project_artifacts = [a for a in self.artifacts.values()
                             if a["project_id"] in project_ids]
        truncated = truncated or self._over_cap(len(project_artifacts))
        data_start = min((float(a["created_at"])
                          for a in project_artifacts), default=None)
        return {
            "source": src, "data_start": _iso(data_start),
            "truncated": truncated,
            "total": self._metric(len(items), "count", src, len(items)),
            "by_kind": dict(Counter(a["kind"] for a in items)),
            "by_status": dict(Counter(a.get("status", "active")
                                      for a in items)),
            "total_size_bytes": total_size,
            "median_size_bytes": median_size,
            "tombstone_rate": self._rate(tombstoned, len(items), src),
            "per_agent": dict(Counter(str(a.get("created_by"))
                                      for a in items)),
        }

    def _metrics_knowledge(self, project_ids, start, end, now):
        src = "knowledge_registry/memory"
        items = []
        for m in self.memory.values():
            if m.project_id in project_ids \
                    and self._in(m.created_at, start, end):
                items.append((m.verification_status, float(m.created_at)))
        for k in self.knowledge.values():
            if k.get("project_id") in project_ids \
                    and self._in(k.get("ts"), start, end):
                items.append((k.get("verification_status"),
                              float(k["ts"])))
        items, truncated = self._scan(items)
        verified = sum(1 for s, _ in items if s == "verified")
        unverified_ages = [now - ts for s, ts in items if s != "verified"]
        doc_ids = {d["id"] for d in self.doc_sources.values()
                   if d.get("project_id") in project_ids}
        # LOW-7 + MEDIUM-4: revisions window-filtered and capped.
        revisions, rev_trunc = self._capped(
            r for r in self.doc_revisions
            if r.get("source_id") in doc_ids
            and self._in(r.get("recorded_at"), start, end))
        truncated = truncated or rev_trunc
        rev_counts = Counter(r.get("source_id") for r in revisions)
        per_doc = [rev_counts.get(d, 0) for d in doc_ids]
        starts = [float(m.created_at) for m in self.memory.values()
                  if m.project_id in project_ids]
        starts += [float(k["ts"]) for k in self.knowledge.values()
                   if k.get("project_id") in project_ids and k.get("ts")]
        truncated = truncated or self._over_cap(len(starts))
        return {
            "source": src, "data_start": _iso(min(starts, default=None)),
            "truncated": truncated,
            "total": self._metric(len(items), "count", src, len(items)),
            "verified": self._metric(verified, "count", src, len(items)),
            "unverified": self._metric(len(items) - verified, "count",
                                       src, len(items)),
            "verified_rate": self._rate(verified, len(items), src),
            "unverified_age": {
                **self._duration(unverified_ages, src),
                "oldest_seconds": (max(unverified_ages)
                                   if unverified_ages else None)},
            "doc_revisions_per_doc": {
                **self._duration(per_doc, "doc_registry"),
                "unit": "revisions"},
        }

    def _audit_project(self, entry):
        detail = entry.get("detail") or {}
        if detail.get("project_id") is not None:
            return detail["project_id"]
        hunt = self.bug_hunts.get(detail.get("hunt_id"))
        if hunt is not None:
            return hunt["project_id"]
        finding = self.findings.get(detail.get("id"))
        if finding is not None:
            return finding["project_id"]
        artifact = self.artifacts.get(detail.get("id"))
        if artifact is not None:
            return artifact["project_id"]
        return None

    def _metrics_audit(self, project_ids, start, end, agent_id=None):
        src = "audit_log"
        entries, truncated = self._capped(
            e for e in self.audit
            if self._in(e.get("ts"), start, end)
            and self._audit_project(e) in project_ids
            and (agent_id is None or e.get("actor") == agent_id))
        # LOW-6: data_start is project-scoped, not global. The min is a
        # single pass without materialisation; exceeding the scan cap
        # still flags the section truncated (MEDIUM-4).
        truncated = truncated or self._over_cap(len(self.audit))
        data_start = min((float(e["ts"]) for e in self.audit
                          if e.get("ts") is not None
                          and self._audit_project(e) in project_ids),
                         default=None)
        return {
            "source": src, "data_start": _iso(data_start),
            "truncated": truncated,
            "note": "only audit entries mappable to a granted project "
                    "are counted; unmappable entries are excluded, "
                    "never guessed",
            "actions_total": self._metric(len(entries), "count", src,
                                          len(entries)),
            "by_action": dict(Counter(str(e.get("action"))
                                      for e in entries)),
            "by_agent": dict(Counter(str(e.get("actor"))
                                     for e in entries)),
            "active_agents": self._metric(
                len({e.get("actor") for e in entries}), "count", src,
                len(entries)),
            "rejected_actions": self._metric(
                None, "count", src, 0, reason="not_logged_as_such"),
        }

    def _metrics_health(self, project_ids, now):
        src = "health_reports"
        per_project = {}
        fresh = 0
        known = 0
        for pid in sorted(project_ids, key=str):
            report = self.health_reports.get(str(pid))
            if not report or report.get("fetched_at") is None:
                per_project[str(pid)] = {
                    "value": None, "reason": "no_data", "source": src,
                    "n": 0, "stale": None, "age_seconds": None,
                    "ci_status": None, "counted_fresh": False}
                continue
            known += 1
            age = now - float(report["fetched_at"])
            stale = age > STALE_AFTER_SECONDS
            ci_status = None
            for ind in report.get("health", {}).get("indicators", []):
                if ind.get("name") == "ci":
                    ci_status = (ind.get("value") or {}).get("status")
            if not stale:
                fresh += 1
            per_project[str(pid)] = {
                "source": src, "n": 1, "age_seconds": age,
                "stale": stale, "ci_status": ci_status,
                "effective_status": "stale" if stale else ci_status,
                "counted_fresh": not stale,
                "fetched_at": _iso(report["fetched_at"])}
        fetched = [float(r["fetched_at"]) for pid in project_ids
                   for r in [self.health_reports.get(str(pid))]
                   if r and r.get("fetched_at") is not None]
        return {
            "source": src, "stale_after_seconds": STALE_AFTER_SECONDS,
            "data_start": _iso(min(fetched, default=None)),
            "truncated": False,
            "per_project": per_project,
            "fresh_snapshot_share": self._rate(fresh, known, src),
        }

    @staticmethod
    def _metrics_board():
        def unavailable():
            return {"value": None, "unit": "count", "source": "board",
                    "n": 0, "reason": "source_unavailable: board"}
        return {"source": "board",
                "note": "Weg A: board data is not in the intelligence "
                        "store and is never estimated from it",
                "claims": unavailable(), "approvals_gates": unavailable(),
                "budgets": unavailable(), "entries": unavailable()}

    def _sections(self, project_ids, start, end, now, sections,
                  agent_id=None):
        wanted = list(SECTIONS) if not sections else list(sections)
        unknown = [s for s in wanted if s not in SECTIONS]
        if unknown:
            raise IntelligenceError(
                "invalid", f"unknown sections {unknown}; "
                           f"allowed {list(SECTIONS)}")
        out = {}
        for name in wanted:
            if name == "bughunt":
                out[name] = self._metrics_bughunt(project_ids, start,
                                                  end, now)
            elif name == "artifacts":
                out[name] = self._metrics_artifacts(project_ids, start,
                                                    end)
            elif name == "knowledge":
                out[name] = self._metrics_knowledge(project_ids, start,
                                                    end, now)
            elif name == "audit":
                out[name] = self._metrics_audit(project_ids, start, end,
                                                agent_id=agent_id)
            elif name == "health":
                out[name] = self._metrics_health(project_ids, now)
            elif name == "board":
                out[name] = self._metrics_board()
        return out

    # --- public tools ----------------------------------------------------
    def metrics_project(self, project_id, days=None, date_from=None,
                        date_to=None, sections=None, now=None):
        start, end, now = self._metrics_window(days, date_from, date_to,
                                               now)
        return {"project_id": project_id,
                "window": self._window_view(start, end),
                "generated_at": _iso(now),
                "sections": self._sections({project_id}, start, end, now,
                                           sections)}

    def metrics_agent(self, agent_id, granted_projects, days=None,
                      date_from=None, date_to=None, sections=None,
                      now=None):
        """Single-agent view over the caller's granted projects only.
        No comparison, no ranking (Markus default)."""
        if not agent_id or not isinstance(agent_id, str):
            raise IntelligenceError("invalid", "agent_id is required")
        start, end, now = self._metrics_window(days, date_from, date_to,
                                               now)
        granted = set(granted_projects)
        src = "findings/reviews/artifacts/knowledge"
        # MEDIUM-4: every activity collection is scan-capped.
        findings, t1 = self._capped(
            f for f in self.findings.values()
            if f["project_id"] in granted
            and f.get("reporter") == agent_id
            and self._in(f.get("created_at"), start, end))
        reviews, t2 = self._capped(
            r for r in self.finding_reviews.values()
            if r.get("project_id") in granted
            and r.get("reviewer") == agent_id
            and self._in(r.get("created_at"), start, end))
        artifacts, t3 = self._capped(
            a for a in self.artifacts.values()
            if a["project_id"] in granted
            and str(a.get("created_by")) == agent_id
            and self._in(a.get("created_at"), start, end))
        knowledge, t4 = self._capped(
            k for k in self.knowledge.values()
            if k.get("project_id") in granted
            and k.get("author") == agent_id
            and self._in(k.get("ts"), start, end))
        mem, t5 = self._capped(
            m for m in self.memory.values()
            if m.project_id in granted and m.author == agent_id
            and self._in(m.created_at, start, end))
        knowledge = knowledge + mem
        activity_truncated = t1 or t2 or t3 or t4 or t5
        verdicts = Counter(r.get("verdict") for r in reviews)
        activity = {
            "source": src, "truncated": activity_truncated,
            "findings_reported": self._metric(len(findings), "count",
                                              src, len(findings)),
            "findings_by_status": dict(Counter(f["status"]
                                               for f in findings)),
            "reviews_given": self._metric(len(reviews), "count", src,
                                          len(reviews)),
            "reviews_by_verdict": dict(verdicts),
            "artifacts_created": self._metric(len(artifacts), "count",
                                              src, len(artifacts)),
            "knowledge_published": self._metric(len(knowledge), "count",
                                                src, len(knowledge)),
        }
        return {"agent_id": agent_id,
                "granted_projects_considered": len(granted),
                "window": self._window_view(start, end),
                "generated_at": _iso(now),
                "activity": activity,
                "sections": self._sections(granted, start, end, now,
                                           sections, agent_id=agent_id)}

    def metrics_overview(self, granted_projects, days=None, date_from=None,
                         date_to=None, limit=50, offset=0, now=None):
        start, end, now = self._metrics_window(days, date_from, date_to,
                                               now)
        # MEDIUM-5: malformed pagination is invalid, never a crash.
        for field, value in (("limit", limit), ("offset", offset)):
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or int(value) != value:
                raise IntelligenceError(
                    "invalid", f"{field} must be an integer")
        if limit < 1 or offset < 0:
            raise IntelligenceError(
                "invalid", "limit must be >= 1 and offset >= 0")
        limit = min(int(limit), 100)
        offset = int(offset)
        pids = sorted(set(granted_projects), key=str)
        page = pids[offset:offset + limit]
        rows = []
        for pid in page:
            bh = self._metrics_bughunt({pid}, start, end, now)
            art = self._metrics_artifacts({pid}, start, end)
            know = self._metrics_knowledge({pid}, start, end, now)
            health = self._metrics_health({pid}, now)["per_project"][
                str(pid)]
            rows.append({
                "project_id": pid,
                "findings_total": bh["findings_total"],
                "findings_open": sum(bh["by_status"][s]
                                     for s in OPEN_STATUSES),
                "confirm_rate": bh["confirm_rate"],
                "artifacts_total": art["total"],
                "knowledge_unverified": know["unverified"],
                "health": health,
                "truncated": bool(bh["truncated"] or art["truncated"]
                                  or know["truncated"]),
            })
        health_all = self._metrics_health(set(pids), now)
        return {"window": self._window_view(start, end),
                "generated_at": _iso(now),
                "total_projects": len(pids), "limit": limit,
                "offset": offset, "projects": rows,
                "fresh_snapshot_share":
                    health_all["fresh_snapshot_share"],
                "board": self._metrics_board(),
                "sort": "project_id", "ranking": None}
