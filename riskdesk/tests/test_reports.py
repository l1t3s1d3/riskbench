"""Portfolio reports: trends, categories, discovery."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import select

from app.adjudication import create_decisions, decide
from app.models import Asset, Finding, Vuln
from app.reports import category_report, discovery_rate, portfolio_trends


NOW = dt.datetime.now(dt.timezone.utc)


def _mk(db, source_id, severity="high", category="os_vuln", kev=False,
        first_days_ago=30, closed_days_ago=None, canonical=None):
    cid = canonical or f"CVE-{source_id}"
    asset = Asset(source="falcon", source_asset_id=f"host-{source_id}",
                  name=f"host-{source_id}", asset_type="server")
    db.add(asset)
    vuln = db.execute(select(Vuln).where(Vuln.canonical_id == cid)).scalar_one_or_none()
    if vuln is None:
        vuln = Vuln(canonical_id=cid, severity=severity, kev=kev)
        db.add(vuln)
    db.flush()
    first = NOW - dt.timedelta(days=first_days_ago)
    closed = NOW - dt.timedelta(days=closed_days_ago) if closed_days_ago else None
    status = "fixed" if closed else "open"
    f = Finding(
        source="falcon", source_finding_id=source_id,
        asset_id=asset.id, vuln_id=vuln.id,
        category=category, status=status, severity=severity,
        first_detected=first, last_seen=closed or first,
        closed_at=closed,
    )
    db.add(f)
    db.commit()
    return f


def test_portfolio_trends_discovery_and_backlog(db):
    _mk(db, "p1", severity="high", first_days_ago=10)
    _mk(db, "p2", severity="critical", first_days_ago=10)
    _mk(db, "p3", severity="medium", first_days_ago=100, closed_days_ago=5)

    data = portfolio_trends(db, days=30, granularity="week")
    assert data["totals"]["discovered"] == 2    # two opened in window
    assert data["totals"]["closed"] == 1        # one closed in window
    last = data["series"][-1]
    # Two open at end of window (p1, p2); p3 was closed.
    assert last["total_open"] == 2
    assert last["critical_open"] == 1
    # Both still undecided (bucket 0).
    assert last["undecided"] == 2


def test_portfolio_trends_kev_tracked(db):
    _mk(db, "k1", severity="high", first_days_ago=5, kev=True)
    _mk(db, "k2", severity="high", first_days_ago=5, kev=False)
    data = portfolio_trends(db, days=30, granularity="week")
    last = data["series"][-1]
    assert last["kev_open"] == 1
    assert last["kev_undecided"] == 1


def test_portfolio_trends_decided_findings_drop_from_undecided(db):
    f = _mk(db, "d1", severity="high", first_days_ago=5)
    created = create_decisions(
        db, finding_ids=[f.id], disposition="accept_risk",
        justification="Documented residual risk; compensating network segmentation.",
        compensating_controls="VLAN with ACL.",
        expires_at=NOW + dt.timedelta(days=30),
        actor="executive1", approver="executive2", scope="finding",
    )
    for adj in created:
        decide(db, adj.id, True, "executive2")
    data = portfolio_trends(db, days=30, granularity="week")
    last = data["series"][-1]
    assert last["total_open"] == 1
    assert last["undecided"] == 0      # the only open finding is now accounted for


def test_category_report_groups_by_findingcategory(db):
    _mk(db, "cat1", severity="critical", category="os_vuln")
    _mk(db, "cat2", severity="high", category="os_vuln")
    _mk(db, "cat3", severity="medium", category="dependency")
    rep = category_report(db)
    cats = {c["category"]: c for c in rep["categories"]}
    assert cats["os_vuln"]["open"] == 2
    assert cats["os_vuln"]["by_severity"]["critical"] == 1
    assert cats["dependency"]["open"] == 1
    # Every known category appears, even if empty.
    assert "secret" in cats
    assert cats["secret"]["open"] == 0


def test_discovery_rate_splits_by_severity(db):
    _mk(db, "r1", severity="high", first_days_ago=1)
    _mk(db, "r2", severity="critical", first_days_ago=1)
    _mk(db, "r3", severity="low", first_days_ago=100)   # outside window
    data = discovery_rate(db, days=30, granularity="week")
    assert data["totals"]["discovered"] == 2
    last = next(b for b in data["series"] if b["total"] > 0)
    assert last["by_severity"].get("high") == 1
    assert last["by_severity"].get("critical") == 1


def test_trends_api(client, seed_data):
    r = client.get("/api/reports/trends?days=30&granularity=week")
    assert r.status_code == 200
    data = r.json()
    assert "series" in data
    assert data["granularity"] == "week"


def test_categories_api(client, seed_data):
    r = client.get("/api/reports/categories")
    assert r.status_code == 200
    data = r.json()
    assert any(c["category"] == "os_vuln" for c in data["categories"])


def test_categories_csv_export(client, seed_data):
    r = client.get("/api/reports/categories.csv")
    assert r.status_code == 200
    assert "text/csv" in r.headers["content-type"]
    body = r.text
    assert "category,open,kev" in body.split("\n", 1)[0]
