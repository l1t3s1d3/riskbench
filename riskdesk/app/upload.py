"""Initial-load import from a CSV or Excel file.

Lets a reviewer upload a spreadsheet of live vulnerabilities and seed
RiskDesk without needing a connector plumbed in. Downstream syncs from
Wiz/Falcon/GitHub then dedupe against the uploaded rows cleanly because
the import routes through :func:`app.sync.run_sync_from_records` — the
same path connectors use — so every row is keyed on
``(source, source_finding_id)`` and existing rows upsert in place.

The parser is generous about column headers (case-insensitive, accepts
common aliases). A row needs at minimum::

  canonical_id    the CVE/GHSA id  (synonyms: cve, cve_id)
  asset           asset name       (synonyms: host, hostname, resource)
  severity        critical|high|medium|low|info  (synonyms: priority, risk)

Everything else is optional.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
from dataclasses import asdict
from typing import Iterable

from .connectors.base import (
    NormalizedAsset, NormalizedRecord, NormalizedVuln, parse_ts, purl,
)
from .enums import FindingCategory, FindingStatus, Source, normalize_severity


# Column aliases. Keys are the canonical field names on NormalizedRecord /
# NormalizedAsset / NormalizedVuln; values are header strings we accept.
_ALIASES = {
    "canonical_id": {"canonical_id", "cve", "cve_id", "ghsa", "vulnerability_id",
                     "vuln_id", "id", "advisory"},
    "cve_id": {"cve_id", "cve"},
    "title": {"title", "name", "summary"},
    "description": {"description", "details"},
    "cvss_score": {"cvss", "cvss_score", "score"},
    "cvss_vector": {"cvss_vector", "vector"},
    "severity": {"severity", "priority", "risk", "risk_level", "criticality"},
    "epss_score": {"epss", "epss_score"},
    "kev": {"kev", "known_exploited", "kev_flag"},
    "source": {"source", "scanner", "tool"},
    "source_finding_id": {"source_finding_id", "finding_id", "external_id", "ref"},
    "category": {"category", "finding_type", "kind"},
    "status": {"status", "state"},
    "asset": {"asset", "asset_name", "host", "hostname", "resource", "target", "machine"},
    "asset_type": {"asset_type", "resource_type", "type"},
    "asset_id": {"asset_id", "source_asset_id", "resource_id"},
    "os_name": {"os", "os_name", "operating_system"},
    "ip_address": {"ip", "ip_address", "ipaddr"},
    "cloud_provider": {"cloud", "cloud_provider", "provider"},
    "cloud_account": {"account", "cloud_account", "subscription"},
    "region": {"region", "zone", "cloud_region"},
    "environment": {"environment", "env"},
    "owner": {"owner", "team", "assignee"},
    "business_unit": {"business_unit", "bu", "org_unit"},
    "internet_facing": {"internet_facing", "public", "exposed"},
    "data_classification": {"data_classification", "classification", "sensitivity"},
    "component": {"component", "package", "library"},
    "component_version": {"component_version", "version", "package_version"},
    "component_key": {"component_key", "purl"},
    "ecosystem": {"ecosystem", "package_ecosystem", "registry"},
    "location": {"location", "file", "path"},
    "fix_available": {"fix_available", "has_fix", "patch_available"},
    "fix_version": {"fix_version", "fixed_in", "patched_in"},
    "first_detected": {"first_detected", "detected", "discovered", "seen",
                        "first_seen"},
    "last_seen": {"last_seen", "last_observed", "updated"},
    "source_url": {"source_url", "url", "advisory_url"},
    "remediation": {"remediation", "fix", "recommendation"},
}

_ALIAS_LOOKUP = {alias.lower(): canonical
                 for canonical, aliases in _ALIASES.items()
                 for alias in aliases}


# Columns in the downloadable CSV template. Keep the required ones first so
# a new user can fill the minimum set and go. The `status` + `resolved_at`
# columns let a single upload carry a mix of open and already-fixed
# findings — status one of: open / fixed / verified_fixed / stale /
# suppressed_at_source. Remediated rows should carry resolved_at so
# remediation reporting has the right fix date.
TEMPLATE_COLUMNS = [
    "canonical_id", "asset", "severity",
    "status", "category", "source", "source_finding_id",
    "title", "cvss_score", "epss_score", "kev", "cve_id",
    "asset_type", "os_name", "ip_address", "cloud_provider", "cloud_account",
    "region", "environment", "owner", "business_unit",
    "internet_facing", "data_classification",
    "component", "component_version", "ecosystem",
    "location", "fix_available", "fix_version",
    "first_detected", "last_seen", "resolved_at",
    "source_url", "remediation", "description",
]

TEMPLATE_SAMPLE = {
    "canonical_id": "CVE-2024-1234",
    "asset": "web-prod-01",
    "severity": "high",
    "status": "open",
    "category": "os_vuln",
    "source": "manual",
    "source_finding_id": "vendor-123",
    "title": "Example vulnerability",
    "cvss_score": "7.5",
    "epss_score": "0.12",
    "kev": "false",
    "cve_id": "CVE-2024-1234",
    "asset_type": "server",
    "os_name": "Ubuntu 22.04",
    "ip_address": "10.0.0.10",
    "cloud_provider": "aws",
    "cloud_account": "prod-aws",
    "region": "us-east-1",
    "environment": "production",
    "owner": "platform-team",
    "business_unit": "Engineering",
    "internet_facing": "false",
    "data_classification": "internal",
    "component": "openssl",
    "component_version": "1.1.1k",
    "ecosystem": "deb",
    "location": "/usr/lib/ssl",
    "fix_available": "true",
    "fix_version": "1.1.1n",
    "first_detected": "2026-10-01",
    "last_seen": "2026-11-20",
    "resolved_at": "",
    "source_url": "https://example.com/advisory/123",
    "remediation": "apt install openssl=1.1.1n-0ubuntu2.1",
    "description": "Buffer overflow in ssl handshake.",
}


def generate_template_csv() -> str:
    """Download-ready CSV template with one open row and one already-fixed
    row so uploaders see how to represent each kind."""
    import csv as _csv
    buf = io.StringIO()
    w = _csv.DictWriter(buf, fieldnames=TEMPLATE_COLUMNS)
    w.writeheader()
    w.writerow(TEMPLATE_SAMPLE)
    fixed = dict(TEMPLATE_SAMPLE)
    fixed.update({
        "canonical_id": "CVE-2024-5678",
        "source_finding_id": "vendor-124",
        "status": "fixed",
        "resolved_at": "2026-11-15",
        "last_seen": "2026-11-15",
        "component_version": "1.1.1n",
    })
    w.writerow(fixed)
    buf.seek(0)
    return buf.read()


# ---------- parsing ----------

class UploadError(Exception):
    """One row (or the whole file) failed to parse."""


def _normalize_headers(fieldnames: Iterable[str]) -> dict[str, str]:
    """Map raw header -> canonical field name. Unknown headers stay with
    their raw lowercased name so the caller can include them in `raw`.
    """
    out: dict[str, str] = {}
    for h in fieldnames:
        if not h:
            continue
        clean = h.strip().lower().replace(" ", "_")
        out[h] = _ALIAS_LOOKUP.get(clean, clean)
    return out


def _coerce_bool(v) -> bool | None:
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("1", "true", "yes", "y", "t"):
        return True
    if s in ("0", "false", "no", "n", "f"):
        return False
    return None


def _coerce_float(v) -> float | None:
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _row_to_record(row: dict, row_num: int, default_source: str) -> NormalizedRecord:
    """Turn one normalized row into a NormalizedRecord. Raises UploadError
    with a row number on missing required fields."""
    canonical = (row.get("canonical_id") or row.get("cve_id") or "").strip()
    asset_name = (row.get("asset") or "").strip()
    if not canonical:
        raise UploadError(f"Row {row_num}: canonical_id (CVE/GHSA) is required.")
    if not asset_name:
        raise UploadError(f"Row {row_num}: asset is required.")

    sev = normalize_severity(row.get("severity"), _coerce_float(row.get("cvss_score"))).value
    source = (row.get("source") or default_source or Source.MANUAL.value).strip().lower()

    source_finding_id = (row.get("source_finding_id") or "").strip()
    if not source_finding_id:
        # Stable per-(cve, asset, source) so re-uploading the same row dedupes.
        source_finding_id = f"upload:{source}:{canonical}:{asset_name}"

    status = (row.get("status") or FindingStatus.OPEN.value).strip().lower()
    category = (row.get("category") or FindingCategory.OS_VULN.value).strip().lower()

    asset = NormalizedAsset(
        source_asset_id=(row.get("asset_id") or asset_name).strip(),
        name=asset_name,
        asset_type=row.get("asset_type") or None,
        os_name=row.get("os_name") or None,
        ip_address=row.get("ip_address") or None,
        cloud_provider=row.get("cloud_provider") or None,
        cloud_account=row.get("cloud_account") or None,
        region=row.get("region") or None,
        environment=row.get("environment") or None,
        internet_facing=_coerce_bool(row.get("internet_facing")),
        data_classification=row.get("data_classification") or None,
        owner=row.get("owner") or None,
        tags={"business_unit": row["business_unit"]}
             if row.get("business_unit") else {},
    )

    vuln = NormalizedVuln(
        canonical_id=canonical,
        cve_id=row.get("cve_id") or (canonical if canonical.startswith("CVE-") else None),
        title=row.get("title") or canonical,
        description=row.get("description") or None,
        cvss_score=_coerce_float(row.get("cvss_score")),
        cvss_vector=row.get("cvss_vector") or None,
        severity=sev,
        epss_score=_coerce_float(row.get("epss_score")),
        kev=bool(_coerce_bool(row.get("kev"))),
        remediation=row.get("remediation") or None,
    )

    component = row.get("component") or None
    component_version = row.get("component_version") or None
    component_key = row.get("component_key") or purl(
        row.get("ecosystem"), component)

    first = parse_ts(row.get("first_detected"))
    last = parse_ts(row.get("last_seen")) or first

    return NormalizedRecord(
        source_finding_id=source_finding_id,
        category=category,
        asset=asset,
        vuln=vuln,
        severity=sev,
        source_severity=row.get("severity"),
        status=status,
        component=component,
        component_version=component_version,
        component_key=component_key,
        location=row.get("location") or None,
        fix_available=bool(_coerce_bool(row.get("fix_available"))),
        fix_version=row.get("fix_version") or None,
        first_detected=first,
        last_seen=last,
        source_url=row.get("source_url") or None,
        raw={"uploaded": True, "source_row": row_num},
    )


def parse_csv(data: bytes, default_source: str = "manual") -> tuple[list[NormalizedRecord], list[dict]]:
    """Return (records, errors). Errors is a list of {row, message} dicts."""
    text = data.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return [], [{"row": 0, "message": "No header row found."}]
    header_map = _normalize_headers(reader.fieldnames)
    records: list[NormalizedRecord] = []
    errors: list[dict] = []
    for i, raw_row in enumerate(reader, start=2):  # row 1 is the header
        row = {header_map[k]: (v.strip() if isinstance(v, str) else v)
               for k, v in raw_row.items() if k is not None}
        try:
            records.append(_row_to_record(row, i, default_source))
        except UploadError as e:
            errors.append({"row": i, "message": str(e)})
    return records, errors


def parse_xlsx(data: bytes, default_source: str = "manual") -> tuple[list[NormalizedRecord], list[dict]]:
    """Return (records, errors) from an Excel (.xlsx) workbook. Uses the
    first worksheet; the first row is the header. Autodetects the native
    Wiz export shape and applies its column map, otherwise falls back to
    the generic alias-based parser."""
    try:
        from openpyxl import load_workbook
    except ImportError:
        return [], [{"row": 0, "message": ("openpyxl is not installed on this server. "
                                            "Convert the file to CSV or install openpyxl.")}]
    wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)
    try:
        header = next(rows_iter)
    except StopIteration:
        return [], [{"row": 0, "message": "Workbook is empty."}]
    headers = [str(h) if h is not None else "" for h in header]

    # Wiz "All vulnerabilities" exports have a distinctive combination of
    # headers; when we see them we route through the Wiz mapper instead of
    # the generic alias pipeline so the Wiz-specific quirks (UUID IDs,
    # CVE-less Name field, PURL-style DetailedName) get handled correctly.
    if _looks_like_wiz(headers):
        return _parse_wiz_xlsx(headers, rows_iter, default_source)

    header_map = _normalize_headers(headers)
    records: list[NormalizedRecord] = []
    errors: list[dict] = []
    for i, raw_row in enumerate(rows_iter, start=2):
        if raw_row is None:
            continue
        if all(v is None or (isinstance(v, str) and not v.strip()) for v in raw_row):
            continue
        row = {}
        for h, v in zip(headers, raw_row):
            key = header_map.get(h, h.strip().lower())
            if isinstance(v, dt.datetime):
                v = v.isoformat()
            row[key] = v
        try:
            records.append(_row_to_record(row, i, default_source))
        except UploadError as e:
            errors.append({"row": i, "message": str(e)})
    return records, errors


# ---------- Wiz "All vulnerabilities" export --------------------------------

_WIZ_SEVERITY = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "informational": "info", "info": "info", "none": "info",
}

_WIZ_STATUS = {
    "open": "open", "active": "open",
    "resolved": "fixed", "closed": "fixed", "fixed": "fixed",
}

_WIZ_ASSET_CATEGORY = {
    "VIRTUAL_MACHINE": "os_vuln",
    "COMPUTE_INSTANCE": "os_vuln",
    "KUBERNETES_NODE": "os_vuln",
    "CONTAINER_IMAGE": "container",
    "CONTAINER": "container",
    "SERVERLESS": "cloud_vuln",
    "FUNCTION": "cloud_vuln",
}


def _looks_like_wiz(headers: list[str]) -> bool:
    hs = {h.strip() for h in headers if h}
    # Any two of these uniquely identify the Wiz export shape.
    hits = sum(1 for marker in ("WizURL", "DetailedName", "HasCisaKevExploit",
                                 "VendorSeverity", "ProviderUniqueId") if marker in hs)
    return hits >= 2


def _parse_wiz_xlsx(headers: list[str], rows_iter, default_source: str
                    ) -> tuple[list[NormalizedRecord], list[dict]]:
    """Map Wiz export columns onto NormalizedRecord."""
    import re as _re
    cve_pattern = _re.compile(r"^CVE-\d{4}-\d{3,}$", _re.IGNORECASE)

    def _wiz_severity(row: dict) -> str:
        for key in ("Severity", "VendorSeverity", "NvdSeverity", "CVSSSeverity"):
            v = row.get(key)
            if v:
                sv = _WIZ_SEVERITY.get(str(v).strip().lower())
                if sv:
                    return sv
        return "info"

    def _canonical(row: dict) -> tuple[str, str | None]:
        name = (row.get("Name") or "").strip()
        if name and cve_pattern.match(name):
            return name.upper(), name.upper()
        # Wiz Name is a finding-type label (e.g. "End-of-Life Version of
        # Technology") when there is no CVE; fall back to the row ID so the
        # canonical id is still deterministic per finding.
        wid = (row.get("ID") or "").strip()
        return (f"wiz:{wid}" if wid else f"wiz:{name or 'unknown'}"), None

    def _category(row: dict) -> str:
        at = (row.get("AssetType") or "").strip().upper()
        return _WIZ_ASSET_CATEGORY.get(at, "cloud_vuln")

    def _ip(row: dict) -> str | None:
        ips = row.get("IpAddresses")
        if not ips:
            return None
        # Wiz emits "10.0.0.1; 10.0.0.2" for multi-homed resources.
        return str(ips).split(";")[0].strip() or None

    source = (default_source or "wiz").strip().lower() or "wiz"
    records: list[NormalizedRecord] = []
    errors: list[dict] = []
    for i, raw_row in enumerate(rows_iter, start=2):
        if raw_row is None:
            continue
        if all(v is None or (isinstance(v, str) and not v.strip()) for v in raw_row):
            continue
        row = {h: v for h, v in zip(headers, raw_row)}
        try:
            wiz_id = (row.get("ID") or "").strip()
            asset_name = (row.get("AssetName") or "").strip()
            asset_id = (row.get("AssetID") or asset_name).strip()
            if not asset_name:
                raise UploadError(f"Row {i}: AssetName missing.")
            if not wiz_id:
                raise UploadError(f"Row {i}: ID missing (Wiz finding id).")

            canonical_id, cve_id = _canonical(row)
            sev = _wiz_severity(row)
            status_raw = (row.get("FindingStatus") or row.get("Status") or "open").strip().lower()
            status = _WIZ_STATUS.get(status_raw, "open")

            detailed = (row.get("DetailedName") or "").strip()
            component = component_key = None
            if detailed.startswith("pkg:") and "/" in detailed:
                component_key = detailed
                component = detailed.rsplit("/", 1)[-1]
            elif detailed:
                component = detailed
                component_key = purl(None, detailed)

            asset = NormalizedAsset(
                source_asset_id=asset_id,
                name=asset_name,
                asset_type=(row.get("AssetType") or None),
                os_name=(row.get("OperatingSystem") or None),
                ip_address=_ip(row),
                cloud_provider=(row.get("CloudPlatform") or None),
                cloud_account=(row.get("SubscriptionName") or None),
                region=(row.get("AssetRegion") or None),
                tags={"wiz_tags": str(row["Tags"])} if row.get("Tags") else {},
            )

            score = row.get("Score")
            vuln = NormalizedVuln(
                canonical_id=canonical_id,
                cve_id=cve_id,
                title=(row.get("Name") or canonical_id),
                description=(row.get("CVEDescription") or row.get("Description") or None),
                cvss_score=_coerce_float(score),
                severity=sev,
                epss_score=_coerce_float(row.get("Exploitation Probability (EPSS)")),
                kev=bool(_coerce_bool(row.get("HasCisaKevExploit"))),
                remediation=(row.get("Remediation") or None),
            )

            records.append(NormalizedRecord(
                source_finding_id=wiz_id,
                category=_category(row),
                asset=asset,
                vuln=vuln,
                severity=sev,
                source_severity=(row.get("Severity") or None),
                status=status,
                component=component,
                component_version=(row.get("Version") or None),
                component_key=component_key,
                location=(row.get("LocationPath") or None),
                fix_available=bool(row.get("FixedVersion")),
                fix_version=(row.get("FixedVersion") or None),
                first_detected=parse_ts(row.get("FirstDetected")),
                last_seen=parse_ts(row.get("LastDetected")),
                resolved_at=parse_ts(row.get("ResolvedAt")),
                source_url=(row.get("WizURL") or row.get("Link") or None),
                raw={"uploaded": True, "source_row": i, "wiz_export": True},
            ))
        except UploadError as e:
            errors.append({"row": i, "message": str(e)})
        except Exception as e:
            errors.append({"row": i, "message": f"Parse error: {e}"})
    return records, errors


def parse_json(data: bytes, default_source: str = "manual") -> tuple[list[NormalizedRecord], list[dict]]:
    """Return (records, errors) from a JSON upload.

    Accepts three shapes:
      * a top-level array of row objects
      * an object with one of `findings`, `vulnerabilities`, `data`,
        `items`, `rows` holding the array
      * JSON Lines (one object per line)

    Each row is the same flat dict the CSV parser expects, so the same
    aliases and required fields apply.
    """
    import json
    text = data.decode("utf-8-sig", errors="replace").strip()
    if not text:
        return [], [{"row": 0, "message": "File is empty."}]

    rows = None
    # Try strict JSON first (array or object wrapper), then fall back to ndjson.
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None

    if parsed is None:
        rows = []
        for i, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                return [], [{"row": i, "message": f"Invalid JSON on line {i}: {e}"}]
            if not isinstance(obj, dict):
                return [], [{"row": i, "message": f"Line {i} is not a JSON object."}]
            rows.append(obj)
    elif isinstance(parsed, list):
        rows = parsed
    elif isinstance(parsed, dict):
        for key in ("findings", "vulnerabilities", "data", "items", "rows", "results"):
            if isinstance(parsed.get(key), list):
                rows = parsed[key]
                break
        if rows is None:
            # Single-row shorthand: treat the whole object as one row.
            rows = [parsed]
    else:
        return [], [{"row": 0, "message": "Top-level JSON must be an array or object."}]

    if not rows:
        return [], [{"row": 0, "message": "No records found in JSON payload."}]

    records: list[NormalizedRecord] = []
    errors: list[dict] = []
    for i, raw in enumerate(rows, start=1):
        if not isinstance(raw, dict):
            errors.append({"row": i, "message": "Row is not an object."})
            continue
        # Flatten any nested asset / vuln sub-objects so the same aliases apply.
        row = _flatten_row(raw)
        # Re-map aliased keys to canonical names.
        header_map = _normalize_headers(row.keys())
        canonical_row = {header_map.get(k, k.lower()): v for k, v in row.items()}
        try:
            records.append(_row_to_record(canonical_row, i, default_source))
        except UploadError as e:
            errors.append({"row": i, "message": str(e)})
    return records, errors


def _flatten_row(obj: dict) -> dict:
    """Flatten shallow nesting like {asset: {name: ..., owner: ...}} so the
    alias table matches. The sub-object's canonical name (e.g. the asset's
    `name`) becomes the parent key's value so `asset` stays a flat string.
    Scalar keys win over nested ones on collision."""
    flat: dict = {}
    # First pass: scalar keys at top level.
    for k, v in obj.items():
        if not isinstance(v, dict):
            flat[k] = v

    # Second pass: lift nested sub-objects. Known containers get their
    # identifying field promoted to the parent key.
    identity_field = {
        "asset": ("name", "hostname", "id"),
        "resource": ("name", "id"),
        "host": ("name", "hostname"),
        "vuln": ("canonical_id", "cve_id", "id"),
        "vulnerability": ("canonical_id", "cve_id", "id"),
    }
    for k, v in obj.items():
        if not isinstance(v, dict):
            continue
        # Lift every sub-key at the top level (so owner, severity, etc.
        # from an asset/vuln block pick up their aliases) but do not
        # overwrite a scalar the caller set explicitly.
        for sub_k, sub_v in v.items():
            flat.setdefault(sub_k, sub_v)
        if k in identity_field and not flat.get(k):
            for candidate in identity_field[k]:
                if v.get(candidate):
                    flat[k] = v[candidate]
                    break
    return flat


def parse_xml(data: bytes, default_source: str = "manual") -> tuple[list[NormalizedRecord], list[dict]]:
    """Return (records, errors) from an XML upload.

    Autodetects three common shapes:
      * Nessus report (``<ReportHost>`` / ``<ReportItem>`` with hostname
        on ``ReportHost``).
      * A container element whose children are the repeating records
        (e.g. ``<findings><finding>...</finding></findings>`` or
        ``<vulnerabilities><vulnerability>...</vulnerability></vulnerabilities>``).
      * Any root whose immediate children share a tag; those children
        are treated as records.

    Each record's XML attributes and simple child elements become flat
    row fields, so the same alias table and required fields apply.
    """
    try:
        from defusedxml import ElementTree as ET
    except ImportError:
        return [], [{"row": 0, "message": ("defusedxml is not installed on this server. "
                                            "Install defusedxml or convert the file to CSV/JSON.")}]

    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        return [], [{"row": 0, "message": f"XML parse error: {e}"}]
    if root is None:
        return [], [{"row": 0, "message": "Empty XML document."}]

    # Nessus has a very specific shape: expand each ReportItem with its host.
    is_nessus = _strip_ns(root.tag) == "NessusClientData_v2" or \
        any(_strip_ns(e.tag) == "ReportHost" for e in root.iter())

    row_dicts: list[dict] = []
    if is_nessus:
        for host in root.iter():
            if _strip_ns(host.tag) != "ReportHost":
                continue
            hostname = host.get("name") or host.get("hostname") or ""
            # Properties live under HostProperties.
            props = {}
            hp = next((c for c in host if _strip_ns(c.tag) == "HostProperties"), None)
            if hp is not None:
                for tag in hp:
                    name = tag.get("name")
                    if name and tag.text:
                        props[name.lower()] = tag.text.strip()
            for item in host:
                if _strip_ns(item.tag) != "ReportItem":
                    continue
                row = _xml_element_to_row(item)
                row.setdefault("asset", hostname or props.get("host-fqdn") or props.get("host-ip") or "")
                row.setdefault("ip_address", props.get("host-ip"))
                row.setdefault("os_name", props.get("operating-system"))
                row.setdefault("canonical_id",
                                row.get("cve") or row.get("cve_id") or
                                f"nessus:{row.get('pluginid') or row.get('id', 'unknown')}")
                # Nessus severity is 0-4 numeric: map to names.
                sev = row.get("severity")
                if sev in ("0", "1", "2", "3", "4"):
                    row["severity"] = {
                        "0": "info", "1": "low", "2": "medium",
                        "3": "high", "4": "critical",
                    }[sev]
                row_dicts.append(row)
    else:
        # Generic shape: find the repeating container.
        children = list(root)
        # If the root itself only has one container child whose grandchildren
        # repeat (findings > finding), step into it.
        if len(children) == 1 and len(list(children[0])) > 0 and \
                _all_same_tag(list(children[0])):
            children = list(children[0])
        for el in children:
            row_dicts.append(_xml_element_to_row(el))

    if not row_dicts:
        return [], [{"row": 0, "message": "No repeating record elements found in XML."}]

    records: list[NormalizedRecord] = []
    errors: list[dict] = []
    for i, raw in enumerate(row_dicts, start=1):
        header_map = _normalize_headers(raw.keys())
        row = {header_map.get(k, k.lower()): v for k, v in raw.items()}
        try:
            records.append(_row_to_record(row, i, default_source))
        except UploadError as e:
            errors.append({"row": i, "message": str(e)})
    return records, errors


def _strip_ns(tag: str) -> str:
    """Strip the ``{namespace}`` prefix an XML parser leaves on tags."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _all_same_tag(elements) -> bool:
    if not elements:
        return False
    first = _strip_ns(elements[0].tag)
    return all(_strip_ns(e.tag) == first for e in elements)


def _xml_element_to_row(el) -> dict:
    """Flatten one XML element into a dict of attributes + simple-child text."""
    row: dict = {}
    # Attributes.
    for k, v in el.attrib.items():
        row[k.lower()] = v
    # Child text; collapse repeated children into a comma-joined list.
    for child in el:
        tag = _strip_ns(child.tag).lower()
        text = (child.text or "").strip()
        if not text and child.attrib:
            # e.g. <severity level="high"/> — fall back to its first attr value.
            text = next(iter(child.attrib.values()), "")
        if tag in row and row[tag]:
            row[tag] = f"{row[tag]}, {text}" if text else row[tag]
        elif text:
            row[tag] = text
    return row


def parse_upload(filename: str, data: bytes, default_source: str = "manual"):
    """Dispatch on filename extension."""
    name = (filename or "").lower()
    if name.endswith(".xlsx"):
        return parse_xlsx(data, default_source)
    if name.endswith(".json") or name.endswith(".jsonl") or name.endswith(".ndjson"):
        return parse_json(data, default_source)
    if name.endswith(".xml") or name.endswith(".nessus"):
        return parse_xml(data, default_source)
    # Default to CSV — covers .csv, .tsv-ish, unknown extensions.
    return parse_csv(data, default_source)


# ---------- preview ----------

def preview(db, records: list[NormalizedRecord], source: str) -> dict:
    """Dry-run counts without writing anything.

    All rows in `records` land under the same source bucket (the one the
    reviewer chose on the upload form). Dedup is decided against
    existing rows in that source using (source, source_finding_id)."""
    from sqlalchemy import select
    from .models import Finding

    severities: dict[str, int] = {}
    categories: dict[str, int] = {}
    for r in records:
        severities[r.severity] = severities.get(r.severity, 0) + 1
        categories[r.category] = categories.get(r.category, 0) + 1

    sfids = [r.source_finding_id for r in records]
    existing_sfids: set[str] = set()
    # Pull in chunks of 500 to stay well under SQLite's IN-list limit.
    for i in range(0, len(sfids), 500):
        chunk = sfids[i:i + 500]
        rows = db.execute(
            select(Finding.source_finding_id)
            .where(Finding.source == source, Finding.source_finding_id.in_(chunk))
        ).scalars().all()
        existing_sfids.update(rows)

    new_records = [r for r in records if r.source_finding_id not in existing_sfids]
    sample_new = [
        {"canonical_id": r.vuln.canonical_id, "asset": r.asset.name,
         "severity": r.severity, "source_finding_id": r.source_finding_id}
        for r in new_records[:10]
    ]
    return {
        "total": len(records),
        "new": len(new_records),
        "existing": len(records) - len(new_records),
        "source": source,
        "severities": severities,
        "categories": categories,
        "sample_new": sample_new,
    }
