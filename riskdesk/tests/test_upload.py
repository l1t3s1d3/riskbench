"""Initial-load CSV / Excel upload."""
from __future__ import annotations

import io

from sqlalchemy import select

from app.models import Finding
from app.upload import generate_template_csv, parse_csv, parse_upload, preview


CSV_SIMPLE = """canonical_id,asset,severity,status,source
CVE-2024-0001,web-01,high,open,manual
CVE-2024-0002,db-01,critical,open,manual
CVE-2024-0003,web-01,medium,open,manual
"""


def test_template_is_well_formed():
    body = generate_template_csv()
    assert "canonical_id" in body.split("\n", 1)[0]
    assert "CVE-2024-1234" in body


def test_parse_csv_simple():
    records, errors = parse_csv(CSV_SIMPLE.encode("utf-8"))
    assert errors == []
    assert len(records) == 3
    canonicals = sorted(r.vuln.canonical_id for r in records)
    assert canonicals == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
    # severities get normalized
    assert {r.severity for r in records} == {"high", "critical", "medium"}


def test_parse_csv_accepts_header_aliases():
    body = "cve,host,risk\nCVE-2024-9999,machine-A,critical\n"
    records, errors = parse_csv(body.encode("utf-8"))
    assert errors == []
    assert records[0].asset.name == "machine-A"
    assert records[0].severity == "critical"


def test_parse_csv_reports_missing_required_fields():
    body = "canonical_id,asset\nCVE-1,\n,asset-x\n"
    records, errors = parse_csv(body.encode("utf-8"))
    assert len(records) == 0
    # Two errors: row 2 missing asset, row 3 missing canonical_id.
    assert len(errors) == 2
    assert {e["row"] for e in errors} == {2, 3}


def test_preview_counts_new_vs_existing(db, seed_data):
    # One row that matches seed_data (via source_finding_id=wiz-f-1 on source=wiz),
    # one row that would be new.
    body = (
        "canonical_id,asset,severity,source,source_finding_id\n"
        "CVE-2024-0001,test-host-01,high,wiz,wiz-f-1\n"
        "CVE-2024-NEW,fresh-host,high,wiz,wiz-f-new\n"
    )
    records, errors = parse_csv(body.encode("utf-8"))
    assert errors == []
    pv = preview(db, records, source="wiz")
    assert pv["total"] == 2
    assert pv["existing"] == 1
    assert pv["new"] == 1


def test_commit_imports_and_dedupes(client, db):
    body = (
        "canonical_id,asset,severity,status\n"
        "CVE-UP-01,upload-host,critical,open\n"
        "CVE-UP-02,upload-host,medium,open\n"
    ).encode("utf-8")
    files = {"file": ("vulns.csv", body, "text/csv")}
    r = client.post("/api/upload/commit?wait=1&source=manual", files=files)
    assert r.status_code == 200
    data = r.json()
    assert data["findings"] == 2
    assert data["new"] == 2
    # Row count landed.
    rows = db.execute(select(Finding).where(Finding.source == "manual")).scalars().all()
    assert {f.source_finding_id for f in rows} == {
        "upload:manual:CVE-UP-01:upload-host",
        "upload:manual:CVE-UP-02:upload-host",
    }
    # Re-upload the same file: no new findings.
    r2 = client.post("/api/upload/commit?wait=1&source=manual",
                     files={"file": ("vulns.csv", body, "text/csv")})
    assert r2.status_code == 200
    assert r2.json()["new"] == 0


def test_preview_api_endpoint(client):
    body = (
        "canonical_id,asset,severity\n"
        "CVE-PREV-1,p-host,high\n"
    ).encode("utf-8")
    r = client.post("/api/upload/preview?source=manual",
                    files={"file": ("vulns.csv", body, "text/csv")})
    assert r.status_code == 200
    pv = r.json()["preview"]
    assert pv["total"] == 1
    assert pv["new"] == 1


def test_parse_upload_dispatches_on_extension():
    records, errors = parse_upload("vulns.csv", CSV_SIMPLE.encode("utf-8"))
    assert errors == []
    assert len(records) == 3


# --- JSON uploads -----------------------------------------------------------

JSON_ARRAY = b'[{"canonical_id":"CVE-J1","asset":"j-host","severity":"high"},' \
             b'{"canonical_id":"CVE-J2","asset":"j-host","severity":"low"}]'


def test_parse_json_top_level_array():
    from app.upload import parse_json
    records, errors = parse_json(JSON_ARRAY)
    assert errors == []
    assert [r.vuln.canonical_id for r in records] == ["CVE-J1", "CVE-J2"]


def test_parse_json_wrapped_object():
    from app.upload import parse_json
    body = b'{"findings":[{"canonical_id":"CVE-W1","asset":"w-host","severity":"critical"}]}'
    records, errors = parse_json(body)
    assert errors == []
    assert records[0].severity == "critical"


def test_parse_json_jsonl_one_per_line():
    from app.upload import parse_json
    body = (b'{"canonical_id":"CVE-L1","asset":"l-host","severity":"high"}\n'
            b'{"canonical_id":"CVE-L2","asset":"l-host","severity":"medium"}\n')
    records, errors = parse_json(body)
    assert errors == []
    assert len(records) == 2


def test_parse_json_flattens_nested_asset_and_vuln():
    """JSON exports often nest the asset/vuln as sub-objects. The parser
    should accept them without requiring the caller to flatten first."""
    from app.upload import parse_json
    body = (b'[{"source":"scanner-x","source_finding_id":"abc",'
            b'"asset":{"name":"nested-host","owner":"team-a"},'
            b'"vuln":{"canonical_id":"CVE-NEST-1","severity":"high"}}]')
    records, errors = parse_json(body)
    assert errors == []
    assert records[0].asset.name == "nested-host"
    assert records[0].vuln.canonical_id == "CVE-NEST-1"
    assert records[0].asset.owner == "team-a"


def test_parse_json_rejects_malformed():
    from app.upload import parse_json
    records, errors = parse_json(b'{"not valid json')
    assert records == []
    assert errors


def test_parse_upload_dispatches_to_json():
    records, errors = parse_upload("vulns.json", JSON_ARRAY)
    assert errors == []
    assert len(records) == 2


XML_GENERIC = b"""<?xml version="1.0"?>
<findings>
  <finding>
    <canonical_id>CVE-X-1</canonical_id>
    <asset>xml-host-1</asset>
    <severity>high</severity>
  </finding>
  <finding>
    <canonical_id>CVE-X-2</canonical_id>
    <asset>xml-host-2</asset>
    <severity>medium</severity>
  </finding>
</findings>"""


def test_parse_xml_generic_container():
    from app.upload import parse_xml
    records, errors = parse_xml(XML_GENERIC)
    assert errors == []
    assert [r.vuln.canonical_id for r in records] == ["CVE-X-1", "CVE-X-2"]
    assert records[0].asset.name == "xml-host-1"
    assert records[0].severity == "high"


def test_parse_xml_attribute_values():
    """Attribute-style XML should also be parsed: <finding cve="..." asset="..."/>."""
    from app.upload import parse_xml
    body = b"""<?xml version='1.0'?>
<vulns>
  <vuln cve="CVE-ATTR-1" asset="attr-host" severity="critical"/>
</vulns>"""
    records, errors = parse_xml(body)
    assert errors == []
    assert records[0].vuln.canonical_id == "CVE-ATTR-1"
    assert records[0].severity == "critical"


def test_parse_xml_nessus_report():
    from app.upload import parse_xml
    body = b"""<?xml version="1.0"?>
<NessusClientData_v2>
  <Report>
    <ReportHost name="nessus-host-1">
      <HostProperties>
        <tag name="host-ip">10.0.0.5</tag>
        <tag name="operating-system">Ubuntu 22.04</tag>
      </HostProperties>
      <ReportItem port="443" severity="3" pluginID="54321">
        <cve>CVE-NESSUS-1</cve>
        <description>Test finding</description>
      </ReportItem>
      <ReportItem port="22" severity="4" pluginID="54322">
        <cve>CVE-NESSUS-2</cve>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>"""
    records, errors = parse_xml(body)
    assert errors == []
    assert len(records) == 2
    assert records[0].asset.name == "nessus-host-1"
    assert records[0].asset.ip_address == "10.0.0.5"
    assert records[0].asset.os_name == "Ubuntu 22.04"
    # Nessus numeric severity maps to the name scale.
    assert records[0].severity == "high"
    assert records[1].severity == "critical"
    assert records[0].vuln.canonical_id == "CVE-NESSUS-1"


def test_parse_xml_rejects_malformed():
    from app.upload import parse_xml
    records, errors = parse_xml(b"<not>closed")
    assert records == []
    assert errors
    assert "parse" in errors[0]["message"].lower()


def test_wiz_xlsx_is_detected_and_mapped():
    """Hand-craft a tiny .xlsx matching the Wiz export header set and
    confirm the Wiz branch of parse_xlsx picks it up."""
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws.append([
        "ID", "WizURL", "Name", "CVSSSeverity", "Severity", "VendorSeverity",
        "HasCisaKevExploit", "FindingStatus",
        "FirstDetected", "LastDetected", "DetailedName", "Version", "FixedVersion",
        "AssetID", "AssetName", "AssetType", "AssetRegion", "CloudPlatform",
        "SubscriptionName", "OperatingSystem", "IpAddresses", "LocationPath",
        "ProviderUniqueId",
    ])
    ws.append([
        "d8ef98b0-aaaa-bbbb-cccc-1111", "https://wiz/x", "CVE-2024-11111",
        "High", "High", "High", "FALSE", "Open",
        "2026-10-01T00:00:00Z", "2026-11-28T00:00:00Z",
        "pkg:csharp/Microsoft.IdentityModel.JsonWebTokens", "6.35.0", "8.23.0",
        "asset-uuid-1", "aztmediafunction", "SERVERLESS", "eastus", "Azure",
        "Pay-As-You-Go Dev/Test", None, None, "/.azurefunctions/x.dll",
        "/subscriptions/x/resourcegroups/y",
    ])
    ws.append([
        "d8ef98b0-aaaa-bbbb-cccc-2222", "https://wiz/y",
        "End-of-Life Version of Technology",
        "Medium", "Medium", "Medium", "FALSE", "Open",
        "2026-11-20T00:00:00Z", "2026-11-28T00:00:00Z",
        "pkg:deb/openssl", "1.1.1k", "1.1.1n",
        "asset-uuid-2", "ubuntu-prod-01", "VIRTUAL_MACHINE", "us-east-1", "AWS",
        "prod", "Ubuntu 22.04", "10.0.0.1; 10.0.0.2", "/usr/lib/ssl",
        "arn:aws:ec2:...",
    ])
    import io
    buf = io.BytesIO()
    wb.save(buf)

    from app.upload import parse_xlsx
    records, errors = parse_xlsx(buf.getvalue(), default_source="wiz")
    assert errors == []
    assert len(records) == 2

    # CVE-shaped Name becomes the canonical_id.
    assert records[0].vuln.canonical_id == "CVE-2024-11111"
    assert records[0].component_key == "pkg:csharp/Microsoft.IdentityModel.JsonWebTokens"
    assert records[0].asset.name == "aztmediafunction"
    assert records[0].asset.cloud_provider == "Azure"
    assert records[0].category == "cloud_vuln"  # SERVERLESS → cloud_vuln
    assert records[0].fix_available is True
    assert records[0].fix_version == "8.23.0"

    # Non-CVE Name falls back to the Wiz UUID as canonical_id.
    assert records[1].vuln.canonical_id.startswith("wiz:d8ef98b0-aaaa-bbbb-cccc-2222")
    assert records[1].asset.os_name == "Ubuntu 22.04"
    assert records[1].asset.ip_address == "10.0.0.1"  # first IP only
    assert records[1].category == "os_vuln"           # VIRTUAL_MACHINE → os_vuln


def test_parse_upload_dispatches_to_xml():
    records, errors = parse_upload("vulns.xml", XML_GENERIC)
    assert errors == []
    assert len(records) == 2


def test_commit_imports_xml(client, db):
    r = client.post("/api/upload/commit?wait=1&source=manual",
                    files={"file": ("vulns.xml", XML_GENERIC, "application/xml")})
    assert r.status_code == 200
    data = r.json()
    assert data["findings"] == 2
    assert data["new"] == 2


def test_commit_handles_mixed_open_and_fixed(client, db):
    """A single CSV upload can carry both open and already-remediated
    findings; the sync lifecycle code sets closed_at from resolved_at and
    records the status transition event."""
    body = (
        "canonical_id,asset,severity,status,resolved_at,source_finding_id\n"
        "CVE-MIX-OPEN,mix-host,high,open,,mix-open-1\n"
        "CVE-MIX-FIX,mix-host,medium,fixed,2026-11-15,mix-fix-1\n"
    ).encode("utf-8")
    r = client.post("/api/upload/commit?wait=1&source=manual",
                    files={"file": ("mixed.csv", body, "text/csv")})
    assert r.status_code == 200
    data = r.json()
    assert data["findings"] == 2

    from sqlalchemy import select
    rows = db.execute(select(Finding).where(Finding.source == "manual")).scalars().all()
    by_id = {f.source_finding_id: f for f in rows}
    assert by_id["mix-open-1"].status == "open"
    assert by_id["mix-open-1"].closed_at is None
    assert by_id["mix-fix-1"].status == "fixed"
    assert by_id["mix-fix-1"].closed_at is not None


def test_commit_runs_async_by_default_and_polling_shows_progress(client, db):
    """Without wait=1 the upload returns 202 immediately with a SyncRun
    id; the client polls /api/sync/runs/{id} until status moves off
    `queued`/`running` into a terminal state."""
    import time
    body = (
        "canonical_id,asset,severity\n"
        "CVE-ASYNC-1,async-host,high\n"
        "CVE-ASYNC-2,async-host,medium\n"
    ).encode("utf-8")
    r = client.post("/api/upload/commit?source=manual",
                    files={"file": ("async.csv", body, "text/csv")})
    assert r.status_code == 202
    data = r.json()
    assert data["status"] == "queued"
    assert data["total_records"] == 2
    run_id = data["run_id"]

    # Poll briefly for the background thread to complete.
    for _ in range(30):
        time.sleep(0.1)
        r2 = client.get(f"/api/sync/runs/{run_id}")
        if r2.json()["status"] in ("ok", "error"):
            break
    final = r2.json()
    assert final["status"] == "ok"
    assert final["findings"] == 2
    assert final["new"] == 2
    assert final["percent_complete"] in (100.0, 100)


def test_template_csv_demonstrates_both_open_and_fixed():
    from app.upload import generate_template_csv
    body = generate_template_csv()
    lines = [ln for ln in body.splitlines() if ln.strip()]
    assert len(lines) >= 3     # header + open + fixed
    assert "status" in lines[0]
    assert "resolved_at" in lines[0]
    # The second data row should carry status=fixed and a resolved_at date.
    assert ",fixed," in lines[2]


def test_commit_imports_json(client, db):
    body = (b'[{"canonical_id":"CVE-JCOMMIT-1","asset":"host-j1","severity":"high"},'
            b'{"canonical_id":"CVE-JCOMMIT-2","asset":"host-j2","severity":"medium"}]')
    r = client.post("/api/upload/commit?wait=1&source=manual",
                    files={"file": ("vulns.json", body, "application/json")})
    assert r.status_code == 200
    data = r.json()
    assert data["findings"] == 2
    assert data["new"] == 2
    # Re-upload: fully deduped.
    r2 = client.post("/api/upload/commit?wait=1&source=manual",
                     files={"file": ("vulns.json", body, "application/json")})
    assert r2.status_code == 200
    assert r2.json()["new"] == 0
