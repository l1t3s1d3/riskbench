"""Portfolio reporting.

Backs the Reports view with time-series and category breakdowns. Pulls
once from the DB per report and does the bucketing in Python so the
same aggregation runs the same whether the back end is SQLite or
Postgres.

Three report shapes:

  * :func:`portfolio_trends` — time series of discovery, total open,
    critical open, KEV open, and everything currently sitting in
    "not accounted for" (bucket 0). Per-week or per-month.
  * :func:`category_report` — current-state per-category breakdown:
    open count, bucket distribution, severity mix, KEV, mean age.
  * :func:`discovery_rate` — opens per bucket, split by severity and
    source, for a straightforward "what's arriving" picture.
"""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from statistics import mean

from sqlalchemy import select

from .buckets import BUCKETS, bucket_for_finding
from .enums import Disposition, FindingCategory
from .lifecycle import GRANULARITIES, _bucket_start, _next_bucket
from .models import Adjudication, Finding, Vuln
from .queries import build_resolution_map


def _aware(d: dt.datetime | None) -> dt.datetime | None:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _age_days(anchor: dt.datetime | None, now: dt.datetime) -> float:
    anchor = _aware(anchor)
    if anchor is None:
        return 0.0
    return max(0.0, (now - anchor).total_seconds() / 86400.0)


def portfolio_trends(
    db, days: int = 180, granularity: str = "week",
    now: dt.datetime | None = None,
) -> dict:
    """Weekly/monthly history of:
      * ``discovered`` — findings whose first_detected lands in the bucket.
      * ``closed`` — findings whose closed_at lands in the bucket.
      * ``total_open`` — rolling count of open findings at bucket end.
      * ``critical_open`` — open critical at bucket end.
      * ``kev_open`` — open KEV at bucket end.
      * ``undecided`` — bucket-0 count at bucket end (not accounted for).
      * ``critical_undecided`` — open critical with no decision at bucket end.
      * ``kev_undecided`` — open KEV with no decision at bucket end.

    Each adjudication's effect window is bounded by its decided_at /
    expires_at so bucket membership reflects history as it was, not the
    live snapshot.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    if granularity not in GRANULARITIES:
        raise ValueError(f"granularity must be one of {sorted(GRANULARITIES)}")
    start = _bucket_start(now - dt.timedelta(days=days), granularity)

    rows = db.execute(
        select(Finding.id, Finding.first_detected, Finding.closed_at,
               Finding.severity, Vuln.kev)
        .join(Vuln, Finding.vuln_id == Vuln.id)
    ).all()

    # One active decision per finding, with its own window, so we can ask
    # "did this finding have a decision at time T" without re-running the
    # resolution map on every bucket.
    adjs = db.execute(select(Adjudication)).scalars().all()

    # finding_id -> list of (effective_from, effective_to_or_None, disposition)
    coverage: dict[int, list[tuple[dt.datetime, dt.datetime | None, str]]] = defaultdict(list)
    for adj in adjs:
        if adj.state != "approved":
            continue
        fids = _findings_under_adj(db, adj)
        start_at = _aware(adj.decided_at) or _aware(adj.requested_at)
        if start_at is None:
            continue
        end_at = _aware(adj.expires_at)
        for fid in fids:
            coverage[fid].append((start_at, end_at, adj.disposition))

    def is_decided(fid: int, at: dt.datetime) -> bool:
        for start_at, end_at, _disp in coverage.get(fid, ()):
            if start_at <= at and (end_at is None or end_at > at):
                return True
        return False

    bucket_starts: list[dt.datetime] = []
    cur = start
    while cur <= now:
        bucket_starts.append(cur)
        cur = _next_bucket(cur, granularity)
    if not bucket_starts:
        return {"granularity": granularity, "start": start.isoformat(),
                "end": now.isoformat(), "series": []}

    bucket_edges = [_next_bucket(b, granularity) for b in bucket_starts]

    discovered = [0] * len(bucket_starts)
    closed = [0] * len(bucket_starts)
    total_open = [0] * len(bucket_starts)
    crit_open = [0] * len(bucket_starts)
    kev_open = [0] * len(bucket_starts)
    undecided = [0] * len(bucket_starts)
    crit_und = [0] * len(bucket_starts)
    kev_und = [0] * len(bucket_starts)

    for fid, first, closed_at, sev, kev in rows:
        first_aw = _aware(first)
        closed_aw = _aware(closed_at)
        if first_aw is None:
            continue
        # Discovery / close counts land in the bucket whose range contains
        # the timestamp (half-open: [start, next_start)).
        for i, (bs, be) in enumerate(zip(bucket_starts, bucket_edges)):
            if bs <= first_aw < be:
                discovered[i] += 1
                break
        if closed_aw is not None:
            for i, (bs, be) in enumerate(zip(bucket_starts, bucket_edges)):
                if bs <= closed_aw < be:
                    closed[i] += 1
                    break
        # Membership for the open-at-bucket-end series.
        for i, be in enumerate(bucket_edges):
            if first_aw >= be:
                continue
            if closed_aw is not None and closed_aw < be:
                continue
            total_open[i] += 1
            if sev == "critical":
                crit_open[i] += 1
            if kev:
                kev_open[i] += 1
            if not is_decided(fid, be - dt.timedelta(seconds=1)):
                undecided[i] += 1
                if sev == "critical":
                    crit_und[i] += 1
                if kev:
                    kev_und[i] += 1

    series = []
    for i, bs in enumerate(bucket_starts):
        series.append({
            "bucket_start": bs.isoformat(),
            "discovered": discovered[i],
            "closed": closed[i],
            "total_open": total_open[i],
            "critical_open": crit_open[i],
            "kev_open": kev_open[i],
            "undecided": undecided[i],
            "critical_undecided": crit_und[i],
            "kev_undecided": kev_und[i],
        })
    return {
        "granularity": granularity,
        "start": start.isoformat(),
        "end": now.isoformat(),
        "series": series,
        "totals": {
            "discovered": sum(discovered),
            "closed": sum(closed),
        },
    }


def _findings_under_adj(db, adj) -> list[int]:
    """Return every finding_id governed by this adjudication's scope."""
    from .routine_fix import _findings_under_scope
    return _findings_under_scope(db, adj.scope_type, adj.scope_key)


def category_report(db, now: dt.datetime | None = None) -> dict:
    """Current-state breakdown by FindingCategory.

    For every category: open count, bucket distribution, severity mix,
    KEV total, mean age of open findings, overdue count, and top CVEs.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    from .risk import sla_status

    resolution = build_resolution_map(db, now)
    rows = db.execute(
        select(Finding.id, Finding.category, Finding.severity,
               Finding.first_detected, Vuln.canonical_id, Vuln.kev)
        .join(Vuln, Finding.vuln_id == Vuln.id)
        .where(Finding.status == "open")
    ).all()

    by_cat: dict[str, dict] = {}
    for fid, cat, sev, first, canonical, kev in rows:
        adj = resolution.get(fid)
        c = by_cat.setdefault(cat, {
            "category": cat, "open": 0, "kev": 0, "overdue": 0,
            "by_bucket": {str(b.number): 0 for b in BUCKETS},
            "by_severity": {},
            "by_disposition": {},
            "ages": [],
            "_cves": defaultdict(int),
        })
        c["open"] += 1
        if kev:
            c["kev"] += 1
        c["by_severity"][sev] = c["by_severity"].get(sev, 0) + 1
        disp = adj.disposition if adj else "none"
        c["by_disposition"][disp] = c["by_disposition"].get(disp, 0) + 1
        bnum = bucket_for_finding(adj, now)
        c["by_bucket"][str(bnum)] += 1
        c["ages"].append(_age_days(first, now))
        if canonical:
            c["_cves"][canonical] += 1
        if sla_status(first, sev, bool(kev), adj, now)[1]:
            c["overdue"] += 1

    categories = []
    for cat_value in [c.value for c in FindingCategory]:
        if cat_value not in by_cat:
            categories.append({
                "category": cat_value, "open": 0, "kev": 0, "overdue": 0,
                "by_bucket": {str(b.number): 0 for b in BUCKETS},
                "by_severity": {}, "by_disposition": {},
                "mean_age_days": 0.0, "max_age_days": 0.0,
                "top_cves": [],
            })
            continue
        c = by_cat[cat_value]
        ages = c.pop("ages")
        cves = c.pop("_cves")
        c["mean_age_days"] = round(mean(ages), 1) if ages else 0.0
        c["max_age_days"] = round(max(ages), 1) if ages else 0.0
        c["top_cves"] = [{"cve": cve, "count": n}
                         for cve, n in sorted(cves.items(), key=lambda kv: -kv[1])[:5]]
        categories.append(c)

    return {
        "generated_at": now.isoformat(),
        "categories": categories,
        "totals": {
            "open": sum(c["open"] for c in categories),
            "kev": sum(c["kev"] for c in categories),
            "overdue": sum(c["overdue"] for c in categories),
        },
    }


def discovery_rate(db, days: int = 180, granularity: str = "week",
                   now: dt.datetime | None = None) -> dict:
    """Simple discovery-rate series split by severity and source,
    useful for the 'what's arriving' bar chart."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if granularity not in GRANULARITIES:
        raise ValueError(f"granularity must be one of {sorted(GRANULARITIES)}")
    start = _bucket_start(now - dt.timedelta(days=days), granularity)

    rows = db.execute(
        select(Finding.first_detected, Finding.severity, Finding.source)
        .where(Finding.first_detected >= start)
    ).all()

    buckets: dict[dt.datetime, dict] = {}
    for first, sev, source in rows:
        aw = _aware(first)
        if aw is None:
            continue
        bs = _bucket_start(aw, granularity)
        b = buckets.setdefault(bs, {"total": 0, "by_severity": {}, "by_source": {}})
        b["total"] += 1
        b["by_severity"][sev] = b["by_severity"].get(sev, 0) + 1
        b["by_source"][source] = b["by_source"].get(source, 0) + 1

    series: list[dict] = []
    cur = start
    while cur <= now:
        info = buckets.get(cur, {"total": 0, "by_severity": {}, "by_source": {}})
        series.append({"bucket_start": cur.isoformat(), **info})
        cur = _next_bucket(cur, granularity)

    return {
        "granularity": granularity,
        "start": start.isoformat(),
        "end": now.isoformat(),
        "series": series,
        "totals": {"discovered": sum(b["total"] for b in series)},
    }
