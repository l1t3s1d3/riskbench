"""Technology grouping dimension."""
from __future__ import annotations

from app.models import Asset, Finding, Vuln
from app.queries import FindingFilter, grouped_search


def _mk(db, source_id, component_key, canonical=None, severity="high"):
    from sqlalchemy import select
    asset = Asset(source="falcon", source_asset_id=f"host-{source_id}",
                  name=f"host-{source_id}", asset_type="server")
    db.add(asset)
    cid = canonical or f"CVE-{source_id}"
    vuln = db.execute(select(Vuln).where(Vuln.canonical_id == cid)).scalar_one_or_none()
    if vuln is None:
        vuln = Vuln(canonical_id=cid, severity=severity)
        db.add(vuln)
    db.flush()
    f = Finding(
        source="falcon", source_finding_id=source_id,
        asset_id=asset.id, vuln_id=vuln.id,
        category="os_vuln", status="open", severity=severity,
        component=component_key.rsplit("/", 1)[-1] if "/" in component_key else component_key,
        component_key=component_key,
    )
    db.add(f)
    db.commit()
    return f


def test_technology_collapses_across_ecosystems(db):
    """openssl via deb, rpm, and generic should all land in one 'openssl'
    technology group."""
    _mk(db, "t1", "pkg:deb/openssl", canonical="CVE-DEB-1")
    _mk(db, "t2", "pkg:rpm/openssl", canonical="CVE-RPM-1")
    _mk(db, "t3", "pkg:apk/openssl", canonical="CVE-APK-1")
    _mk(db, "t4", "pkg:npm/lodash", canonical="CVE-NPM-1")
    data = grouped_search(db, FindingFilter(), by="technology")
    keys = {g["key"]: g for g in data["groups"]}
    assert "openssl" in keys
    assert keys["openssl"]["finding_count"] == 3
    assert "lodash" in keys
    assert keys["lodash"]["finding_count"] == 1


def test_technology_falls_back_to_component_when_no_purl(db):
    """A component without a pkg: prefix (e.g. a CodeQL rule key) still
    groups under its lowercased component label."""
    _mk(db, "t1", "CustomRuleName", canonical="CVE-RULE-1")
    _mk(db, "t2", "CustomRuleName", canonical="CVE-RULE-2")
    data = grouped_search(db, FindingFilter(), by="technology")
    keys = {g["key"]: g for g in data["groups"]}
    assert "customrulename" in keys
    assert keys["customrulename"]["finding_count"] == 2


def test_technology_appears_in_api(client, seed_data):
    r = client.get("/api/findings/grouped?by=technology")
    assert r.status_code == 200
