"""Import-time rule engine."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import select

from app.enums import Disposition, FindingCategory
from app.import_rules import apply_rules, preview, seed_defaults
from app.models import Adjudication, Asset, Finding, ImportRule, Vuln


NOW = dt.datetime.now(dt.timezone.utc)


def _mk(db, source_id, severity="high", category="os_vuln",
        days_old=30, source="falcon", kev=False, component_key=None,
        canonical=None):
    asset = Asset(source=source, source_asset_id=f"host-{source_id}",
                  name=f"host-{source_id}", asset_type="server")
    db.add(asset)
    cid = canonical or f"CVE-{source_id}"
    vuln = db.execute(select(Vuln).where(Vuln.canonical_id == cid)).scalar_one_or_none()
    if vuln is None:
        vuln = Vuln(canonical_id=cid, severity=severity, kev=kev)
        db.add(vuln)
    db.flush()
    f = Finding(
        source=source, source_finding_id=source_id,
        asset_id=asset.id, vuln_id=vuln.id,
        category=category, status="open", severity=severity,
        component_key=component_key,
        first_detected=NOW - dt.timedelta(days=days_old),
    )
    db.add(f)
    db.commit()
    return f


def _rule(**overrides):
    base = {
        "name": "test rule",
        "enabled": True,
        "priority": 100,
        "disposition": Disposition.ROUTINE_FIX.value,
    }
    base.update(overrides)
    return ImportRule(**base)


def test_matches_os_within_max_age(db):
    f = _mk(db, "r1", category="os_vuln", days_old=10)
    rule = _rule(categories=[FindingCategory.OS_VULN.value], max_age_days=60)
    db.add(rule)
    db.commit()
    result = apply_rules(db)
    assert result["applied"] == 1
    adj = db.execute(select(Adjudication)).scalars().one()
    assert adj.disposition == Disposition.ROUTINE_FIX.value
    assert adj.scope_key == str(f.id)


def test_skips_overage_findings(db):
    _mk(db, "r1", category="os_vuln", days_old=200)
    rule = _rule(categories=[FindingCategory.OS_VULN.value], max_age_days=60)
    db.add(rule); db.commit()
    assert apply_rules(db)["applied"] == 0


def test_skips_mismatching_category(db):
    _mk(db, "r1", category="secret", days_old=10)
    rule = _rule(categories=[FindingCategory.OS_VULN.value])
    db.add(rule); db.commit()
    assert apply_rules(db)["applied"] == 0


def test_priority_first_match_wins(db):
    f = _mk(db, "r1", category="os_vuln", severity="critical", days_old=10)
    db.add(_rule(name="low prio", priority=200,
                 disposition=Disposition.DEVELOPER_REVIEW.value))
    db.add(_rule(name="high prio", priority=50,
                 disposition=Disposition.ROUTINE_FIX.value))
    db.commit()
    apply_rules(db)
    adj = db.execute(select(Adjudication)).scalars().one()
    assert adj.disposition == Disposition.ROUTINE_FIX.value
    assert adj.scope_label.startswith("high prio")


def test_kev_only_filter(db):
    _mk(db, "r1", kev=False, canonical="CVE-NO-KEV")
    _mk(db, "r2", kev=True, canonical="CVE-YES-KEV")
    db.add(_rule(kev_only=True, disposition=Disposition.FIX_IMMEDIATELY.value))
    db.commit()
    result = apply_rules(db)
    assert result["applied"] == 1


def test_component_prefix_filter(db):
    _mk(db, "r1", component_key="pkg:npm/lodash", canonical="CVE-NPM-1")
    _mk(db, "r2", component_key="pkg:pypi/requests", canonical="CVE-PY-1")
    db.add(_rule(component_key_prefix="pkg:npm/"))
    db.commit()
    assert apply_rules(db)["applied"] == 1


def test_apply_is_idempotent(db):
    _mk(db, "r1", category="os_vuln", days_old=10)
    db.add(_rule(categories=[FindingCategory.OS_VULN.value], max_age_days=60))
    db.commit()
    assert apply_rules(db)["applied"] == 1
    assert apply_rules(db)["applied"] == 0  # already governed now


def test_preview_does_not_persist(db):
    _mk(db, "r1", category="os_vuln", days_old=10)
    rule = _rule(categories=[FindingCategory.OS_VULN.value], max_age_days=60)
    result = preview(db, rule)
    assert result["match_count"] == 1
    assert db.execute(select(Adjudication)).scalars().all() == []


def test_seed_defaults_once(db):
    assert seed_defaults(db) >= 1
    assert seed_defaults(db) == 0  # second call is a no-op


def test_sync_runs_rules(db, seed_data):
    """The sync completion path should apply any seeded rules against
    findings that were present before the rule existed."""
    from app.import_rules import seed_defaults
    seed_defaults(db)
    result = apply_rules(db)
    # seed_data finding is an OS vuln detected now, so the default 60-day
    # routine_fix rule must tag it.
    assert result["applied"] >= 1


def test_admin_api_crud(client, db):
    r = client.get("/api/rules/import")
    assert r.status_code == 200
    initial = len(r.json()["rules"])

    r = client.post("/api/rules/import", json={
        "name": "API-created rule", "disposition": "routine_fix",
        "categories": ["os_vuln"], "max_age_days": 30,
        "review_days": 14,
    })
    assert r.status_code == 200
    rid = r.json()["id"]

    r = client.get("/api/rules/import")
    assert len(r.json()["rules"]) == initial + 1

    r = client.put(f"/api/rules/import/{rid}",
                   json={"enabled": False, "max_age_days": 45})
    assert r.status_code == 200
    assert r.json()["enabled"] is False
    assert r.json()["max_age_days"] == 45

    r = client.delete(f"/api/rules/import/{rid}")
    assert r.status_code == 200
