"""Persistence model.

Three layers, kept deliberately separate:

  Asset          the thing that has the problem   (host, cloud resource, repo)
  Vuln           the problem itself               (CVE, GHSA, CodeQL rule)
  Finding        one instance of a problem on a thing, as reported by one tool

Risk decisions live in Adjudication, which attaches to a *scope* rather than
directly to a Finding. That is what lets one decision cover 4,000 findings and
keep covering findings that arrive next week.
"""
from __future__ import annotations

import datetime as dt

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey, Index, Integer,
    String, Text, UniqueConstraint, JSON,
)
from sqlalchemy.orm import relationship

from .compression import CompressedJSON
from .db import Base


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True)
    source = Column(String(16), nullable=False, index=True)
    source_asset_id = Column(String(256), nullable=False)

    name = Column(String(512), nullable=False)          # hostname / resource name / repo full name
    asset_type = Column(String(64))                     # endpoint, server, vm, container_image, repository, storage_account...
    os_name = Column(String(128))
    ip_address = Column(String(64))

    cloud_provider = Column(String(32))                 # azure, aws
    cloud_account = Column(String(256))                 # subscription id / account id
    region = Column(String(64))

    # Enrichment we do NOT currently have a reliable feed for. Left null on
    # purpose; the scoring engine reports them as "not applied" rather than
    # assuming a value. See docs/SCORING.md.
    environment = Column(String(32), default="unknown")
    internet_facing = Column(Boolean, nullable=True)
    data_classification = Column(String(64), nullable=True)

    business_unit = Column(String(256), nullable=True, index=True)
    asset_group_id = Column(Integer, ForeignKey("asset_groups.id"), nullable=True, index=True)

    owner = Column(String(256))
    tags = Column(JSON, default=dict)
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)

    findings = relationship("Finding", back_populates="asset")
    group = relationship("AssetGroup", back_populates="assets")

    __table_args__ = (
        UniqueConstraint("source", "source_asset_id", name="uq_asset_source"),
        Index("ix_asset_name", "name"),
        # Drill-down filters from the Grouped Findings view (group by owner /
        # asset type). Business_unit already has a per-column index.
        Index("ix_asset_owner", "owner"),
        Index("ix_asset_type", "asset_type"),
    )


class AssetGroup(Base):
    """Logical grouping of assets by business unit, team, or function.

    Lets you scope decisions, reports, and SLA tracking by organizational unit
    instead of individual assets.
    """
    __tablename__ = "asset_groups"
    id = Column(Integer, primary_key=True)
    name = Column(String(256), nullable=False, unique=True)
    description = Column(Text)
    business_unit = Column(String(256), index=True)
    owner = Column(String(256))
    criticality = Column(String(32), default="medium")
    tags = Column(JSON, default=dict)
    created_by = Column(String(256))
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    assets = relationship("Asset", back_populates="group")


class Vuln(Base):
    __tablename__ = "vulns"
    id = Column(Integer, primary_key=True)
    # Canonical key: CVE where one exists, otherwise the source's own stable id
    # (GHSA-xxxx, a CodeQL rule id, a Wiz cloud config rule id).
    canonical_id = Column(String(128), nullable=False, unique=True)
    cve_id = Column(String(32), index=True, nullable=True)

    title = Column(String(1024))
    description = Column(Text)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(256), nullable=True)
    severity = Column(String(16), nullable=False, default="info", index=True)

    # Exploitability enrichment. epss_* are null until an EPSS feed is wired up.
    epss_score = Column(Float, nullable=True)
    epss_percentile = Column(Float, nullable=True)
    kev = Column(Boolean, default=False, index=True)     # CISA KEV / BOD 22-01
    kev_due_date = Column(DateTime, nullable=True)

    published_at = Column(DateTime, nullable=True)
    remediation = Column(Text)
    references = Column(JSON, default=list)

    findings = relationship("Finding", back_populates="vuln")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    source = Column(String(16), nullable=False, index=True)
    source_finding_id = Column(String(512), nullable=False)

    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False, index=True)
    vuln_id = Column(Integer, ForeignKey("vulns.id"), nullable=False, index=True)

    category = Column(String(32), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="open", index=True)

    # What is actually vulnerable, at a finer grain than the asset.
    component = Column(String(512))         # package name, image layer, service
    component_version = Column(String(128))
    component_key = Column(String(512), index=True)  # normalized, e.g. pkg:npm/lodash
    location = Column(String(1024))         # file path[:line] for code findings

    source_severity = Column(String(64))    # verbatim, for traceability
    severity = Column(String(16), nullable=False, index=True)  # normalized base severity

    fix_available = Column(Boolean, default=False, index=True)
    fix_version = Column(String(256))

    first_detected = Column(DateTime, default=utcnow, index=True)
    # last_seen is the source's own timestamp; last_synced_at is when a RiskDesk
    # sync last received this finding. Staleness keys off the latter, because
    # sources report "last updated", which can be months old on a live alert.
    last_seen = Column(DateTime, default=utcnow, index=True)
    last_synced_at = Column(DateTime, nullable=True, index=True)
    closed_at = Column(DateTime, nullable=True)
    reopened_count = Column(Integer, default=0, nullable=False)

    verified_by = Column(String(256), nullable=True)
    verified_at = Column(DateTime, nullable=True)

    source_url = Column(String(1024))
    raw = Column(CompressedJSON, default=dict)   # untouched source payload (auto-gzipped above 512 B)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)

    asset = relationship("Asset", back_populates="findings")
    vuln = relationship("Vuln", back_populates="findings")

    __table_args__ = (
        UniqueConstraint("source", "source_finding_id", name="uq_finding_source"),
        Index("ix_finding_triage", "status", "severity", "source"),
        # Hot-path indexes for the Grouped view, remediation reporting, and
        # SLA queries. Each one targets a query pattern that currently does a
        # full table scan: group-by-component, remediated-since-date, and
        # age-based scoring.
        Index("ix_finding_component", "component"),
        Index("ix_finding_closed_at", "closed_at"),
        Index("ix_finding_asset_status", "asset_id", "status"),
        Index("ix_finding_status_first_detected", "status", "first_detected"),
    )


class FindingEvent(Base):
    """One status transition in a finding's lifecycle (fixed, stale, reopened,
    verified). First detection is not stored here; it is Finding.first_detected."""
    __tablename__ = "finding_events"
    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False, index=True)
    ts = Column(DateTime, default=utcnow, nullable=False, index=True)
    event = Column(String(32), nullable=False, index=True)
    from_status = Column(String(32))
    to_status = Column(String(32))
    actor = Column(String(256), nullable=False)
    sync_run_id = Column(Integer, ForeignKey("sync_runs.id"), nullable=True)
    note = Column(String(1024))


class Adjudication(Base):
    """A recorded human decision about risk.

    scope_type / scope_key decide what it covers:
      finding        -> scope_key = str(finding.id)
      vuln_on_asset  -> scope_key = "<canonical_id>::<asset.id>"
      vuln           -> scope_key = "<canonical_id>"
      component      -> scope_key = "<component_key>"
    """
    __tablename__ = "adjudications"
    id = Column(Integer, primary_key=True)

    scope_type = Column(String(32), nullable=False, index=True)
    scope_key = Column(String(512), nullable=False, index=True)
    scope_label = Column(String(512))       # human-readable, for the register
    # Snapshot of the filter used when this was created in bulk, so the basis of
    # the decision is reconstructable later.
    scope_filter = Column(CompressedJSON, nullable=True)

    disposition = Column(String(32), nullable=False, index=True)
    state = Column(String(32), nullable=False, default="draft", index=True)

    justification = Column(Text, nullable=False)
    compensating_controls = Column(Text)

    # ADJUST_RISK payload
    adjusted_severity = Column(String(16), nullable=True)
    adjusted_priority = Column(String(8), nullable=True)   # P1..P4

    # Routing payload
    assigned_to = Column(String(256))
    remediation_due = Column(DateTime, nullable=True)

    requested_by = Column(String(256), nullable=False)
    requested_at = Column(DateTime, default=utcnow, nullable=False)
    approver = Column(String(256))          # intended approver
    approved_by = Column(String(256))       # who actually decided
    decided_at = Column(DateTime, nullable=True)
    decision_note = Column(Text)

    review_due = Column(DateTime, nullable=True, index=True)   # next periodic review
    expires_at = Column(DateTime, nullable=True, index=True)   # decision lapses
    # A renewal points at the decision it replaces. The predecessor stays in
    # force until the renewal is approved, so coverage never gaps.
    supersedes_id = Column(Integer, ForeignKey("adjudications.id"), nullable=True)

    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    applications = relationship(
        "AdjudicationApplication", back_populates="adjudication",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("ix_adj_scope", "scope_type", "scope_key", "state"),
    )

    def is_active(self, now: dt.datetime | None = None) -> bool:
        now = now or utcnow()
        if self.state != "approved":
            return False
        if self.expires_at is not None:
            exp = self.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=dt.timezone.utc)
            if exp <= now:
                return False
        return True


class AdjudicationApplication(Base):
    """Immutable record of which findings a decision touched at the moment it
    was made. Scope resolution is dynamic, so this is the evidence of intent."""
    __tablename__ = "adjudication_applications"
    id = Column(Integer, primary_key=True)
    adjudication_id = Column(Integer, ForeignKey("adjudications.id"), nullable=False, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False, index=True)
    applied_at = Column(DateTime, default=utcnow)

    adjudication = relationship("Adjudication", back_populates="applications")

    __table_args__ = (
        UniqueConstraint("adjudication_id", "finding_id", name="uq_adj_application"),
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(Integer, primary_key=True)
    ts = Column(DateTime, default=utcnow, index=True)
    actor = Column(String(256), nullable=False, index=True)
    action = Column(String(64), nullable=False, index=True)
    entity_type = Column(String(32), index=True)
    entity_id = Column(String(64), index=True)
    summary = Column(String(1024))
    detail = Column(CompressedJSON, default=dict)


class SyncRun(Base):
    __tablename__ = "sync_runs"
    id = Column(Integer, primary_key=True)
    source = Column(String(16), nullable=False, index=True)
    started_at = Column(DateTime, default=utcnow, index=True)
    finished_at = Column(DateTime, nullable=True)
    status = Column(String(32), default="running")   # running, ok, error
    assets_upserted = Column(Integer, default=0)
    findings_upserted = Column(Integer, default=0)
    findings_new = Column(Integer, default=0)
    findings_closed = Column(Integer, default=0)
    error = Column(Text)
    triggered_by = Column(String(256))
    # Delta summary written by the sync engine for the review surface.
    delta = Column(CompressedJSON, default=dict)


class ImportRule(Base):
    """Rule applied to findings at sync / upload time to pre-dispose them.

    When a rule matches a finding (and no other decision governs it yet),
    an adjudication in the rule's disposition is created automatically.
    The classic example is "OS and 3rd-party software patches less than
    60 days old → routine_fix with a 30-day review" so routine patching
    work doesn't sit in the adjudication queue.

    Rules run in priority order (lowest number first). The first
    matching rule wins; subsequent rules are skipped for that finding.
    """
    __tablename__ = "import_rules"
    id = Column(Integer, primary_key=True)
    name = Column(String(256), nullable=False)
    description = Column(Text)
    enabled = Column(Boolean, default=True, nullable=False, index=True)
    priority = Column(Integer, default=100, nullable=False)

    # Match criteria -- all non-empty conditions must hold for the rule to fire.
    categories = Column(JSON, default=list)
    severities = Column(JSON, default=list)
    sources = Column(JSON, default=list)
    max_age_days = Column(Integer, nullable=True)
    kev_only = Column(Boolean, default=False, nullable=False)
    internet_facing_only = Column(Boolean, default=False, nullable=False)
    component_key_prefix = Column(String(256))

    # Action.
    disposition = Column(String(32), nullable=False)
    review_days = Column(Integer, nullable=True)
    expires_days = Column(Integer, nullable=True)
    justification = Column(Text)
    assigned_to = Column(String(256))

    applied_count = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    created_by = Column(String(256))
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class DashboardRollup(Base):
    """Singleton row holding the materialized dashboard payload.

    The dashboard computation walks every open finding and resolves
    adjudication per-row to derive effective severity. At scale that loop
    dominates. We cache the result in a single row and mark it stale on
    any mutation that would change the numbers; the next read rebuilds.
    """
    __tablename__ = "dashboard_rollup"
    id = Column(Integer, primary_key=True)
    generated_at = Column(DateTime, nullable=True)
    stale = Column(Boolean, default=True, nullable=False)
    data = Column(JSON, default=dict)


class SyncSchedule(Base):
    """Per-source import schedule.

    The background scheduler checks these every minute. A schedule is
    independent of whether the connector is currently configured -- you can
    set up a daily cadence before credentials arrive, and it will skip with a
    warning until they are present.
    """
    __tablename__ = "sync_schedules"
    id = Column(Integer, primary_key=True)
    source = Column(String(16), nullable=False, unique=True)
    enabled = Column(Boolean, default=False, nullable=False)
    interval_hours = Column(Integer, default=24, nullable=False)
    # Optional time-of-day preference. Null means "any time the interval fires."
    preferred_hour_utc = Column(Integer, nullable=True)       # 0-23
    last_run_at = Column(DateTime, nullable=True)
    next_run_at = Column(DateTime, nullable=True)
    last_status = Column(String(32), nullable=True)
    last_error = Column(Text, nullable=True)
    created_by = Column(String(256))
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    # Limit for scheduled runs; null means all.
    limit = Column(Integer, nullable=True)


class AssignmentRule(Base):
    """Criteria-based auto-routing.

    Rules evaluate in `priority` order (lowest number first) against each
    finding. The first match sets `assigned_to` on the finding and -- when
    `create_decision` is true -- also creates a routing adjudication so the
    assignment shows up in the register alongside risk decisions.

    Criteria use AND logic: every non-null column must match. Patterns
    (asset_pattern, component_pattern) are SQL LIKE with % wildcards.
    """
    __tablename__ = "assignment_rules"
    id = Column(Integer, primary_key=True)
    name = Column(String(256), nullable=False)
    description = Column(Text)
    enabled = Column(Boolean, default=True, nullable=False)
    priority = Column(Integer, default=100, nullable=False, index=True)

    # Criteria -- all non-null columns must match (AND).
    source = Column(String(16), nullable=True)                # wiz | falcon | github
    severity = Column(String(128), nullable=True)             # comma-separated: "critical,high"
    category = Column(String(128), nullable=True)             # comma-separated
    asset_pattern = Column(String(512), nullable=True)        # SQL LIKE, e.g. "pli-prod-%"
    component_pattern = Column(String(512), nullable=True)    # SQL LIKE
    environment = Column(String(64), nullable=True)           # production | non_production
    kev_only = Column(Boolean, default=False, nullable=False)
    fix_available_only = Column(Boolean, default=False, nullable=False)

    # Action
    assign_to = Column(String(256), nullable=False)
    disposition = Column(String(32), default="fix_immediately")  # which routing disposition
    remediation_days = Column(Integer, nullable=True)            # due = first_detected + this
    justification_template = Column(Text)                        # pre-filled justification

    created_by = Column(String(256))
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index("ix_rule_priority", "enabled", "priority"),
    )


# =========================================================================
# Authentication and exception workflow
# =========================================================================

class User(Base):
    """Local user account. SSO users are auto-provisioned on first login."""
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(128), nullable=False, unique=True, index=True)
    display_name = Column(String(256))
    email = Column(String(256))
    password_hash = Column(String(256), nullable=True)   # null for SSO-only users
    role = Column(String(32), nullable=False, default="team")  # admin, security, team, viewer
    team = Column(String(128))                           # e.g. "engineering", "infrastructure"
    active = Column(Boolean, default=True, nullable=False)
    auth_method = Column(String(32), default="local")    # local, sso, both
    last_login = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class Session(Base):
    """Browser session. Token is stored in an httpOnly cookie."""
    __tablename__ = "sessions"
    id = Column(Integer, primary_key=True)
    token = Column(String(256), nullable=False, unique=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=utcnow)
    expires_at = Column(DateTime, nullable=False)
    ip_address = Column(String(64))
    user_agent = Column(String(512))


class ExceptionRequest(Base):
    """A vulnerability exception submitted by a team member for security review.

    Lifecycle:
      draft -> submitted -> under_review -> approved | rejected | info_requested
                                                          |
                                                    (submitter responds)
                                                          |
                                                    under_review -> ...

    An approved exception creates an Adjudication record automatically, so it
    flows into the risk register and gets the same expiry/review treatment.
    """
    __tablename__ = "exception_requests"
    id = Column(Integer, primary_key=True)

    # What is being excepted
    title = Column(String(512), nullable=False)
    finding_ids = Column(JSON, default=list)            # list of finding ids
    scope = Column(String(32), default="finding")       # same scope model as adjudication
    scope_key = Column(String(512))
    scope_label = Column(String(512))

    # What the submitter wants
    requested_disposition = Column(String(32), nullable=False)  # accept_risk, adjust_risk, false_positive
    justification = Column(Text, nullable=False)
    business_impact = Column(Text)                      # why this matters to the business
    compensating_controls = Column(Text)
    adjusted_severity = Column(String(16), nullable=True)
    requested_duration_days = Column(Integer)            # how long the exception should last

    # Who
    submitted_by = Column(String(256), nullable=False, index=True)
    submitter_team = Column(String(128))
    submitter_email = Column(String(256))

    # Review
    status = Column(String(32), default="draft", nullable=False, index=True)
    # draft, submitted, under_review, info_requested, approved, rejected, withdrawn
    assigned_reviewer = Column(String(256), index=True)
    reviewed_by = Column(String(256))
    review_decision = Column(String(32))                # approved, rejected
    review_note = Column(Text)
    review_date = Column(DateTime, nullable=True)

    # Link to the adjudication created on approval
    adjudication_id = Column(Integer, ForeignKey("adjudications.id"), nullable=True)

    # Timestamps
    submitted_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index("ix_exception_status", "status", "submitted_by"),
    )


class ExceptionComment(Base):
    """Threaded conversation on an exception request."""
    __tablename__ = "exception_comments"
    id = Column(Integer, primary_key=True)
    exception_id = Column(Integer, ForeignKey("exception_requests.id"), nullable=False, index=True)
    author = Column(String(256), nullable=False)
    body = Column(Text, nullable=False)
    is_internal = Column(Boolean, default=False)         # security-only note, hidden from submitter
    created_at = Column(DateTime, default=utcnow)


# =========================================================================
# CIS / STIG compliance tracking
# =========================================================================

class ComplianceBenchmark(Base):
    """A benchmark definition (e.g. CIS Cisco IOS XE 17.x, DISA STIG Windows Server 2022)."""
    __tablename__ = "compliance_benchmarks"
    id = Column(Integer, primary_key=True)
    framework = Column(String(32), nullable=False, index=True)   # cis | stig
    name = Column(String(512), nullable=False)                   # "CIS Cisco IOS XE 17.x Benchmark"
    version = Column(String(64))                                 # "2.2.1"
    xccdf_id = Column(String(512), nullable=True)                # full XCCDF benchmark id
    profile = Column(String(128))                                # "Level 1", "Level 2", "CAT I"
    profile_xccdf_id = Column(String(512), nullable=True)
    description = Column(Text)
    created_at = Column(DateTime, default=utcnow)

    __table_args__ = (
        UniqueConstraint("framework", "name", "version", "profile", name="uq_benchmark"),
    )


class ComplianceScan(Base):
    """One import of benchmark results against a set of hosts."""
    __tablename__ = "compliance_scans"
    id = Column(Integer, primary_key=True)
    benchmark_id = Column(Integer, ForeignKey("compliance_benchmarks.id"), nullable=False, index=True)
    scan_date = Column(DateTime, nullable=False, index=True)
    source_file = Column(String(512))
    imported_by = Column(String(256))
    imported_at = Column(DateTime, default=utcnow)
    total_checks = Column(Integer, default=0)
    total_pass = Column(Integer, default=0)
    total_fail = Column(Integer, default=0)
    total_manual = Column(Integer, default=0)
    total_error = Column(Integer, default=0)
    total_not_selected = Column(Integer, default=0)
    score_percent = Column(Float, nullable=True)          # from the summary row, or computed
    host_count = Column(Integer, default=0)
    notes = Column(Text)


class ComplianceCheck(Base):
    """One rule result on one host from one scan."""
    __tablename__ = "compliance_checks"
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("compliance_scans.id"), nullable=False, index=True)
    benchmark_id = Column(Integer, ForeignKey("compliance_benchmarks.id"), nullable=False)
    hostname = Column(String(256), nullable=False, index=True)
    rule_id = Column(String(512), nullable=False, index=True)    # "1.1.1" or STIG VID
    rule_xccdf_id = Column(String(512))                          # full XCCDF rule id
    rule_title = Column(String(1024), nullable=False)
    result = Column(String(32), nullable=False, index=True)      # pass, fail, manual, error, notselected, unknown
    references = Column(Text)                                    # URL or reference string
    profile = Column(String(128))
    scan_date = Column(DateTime)

    __table_args__ = (
        Index("ix_check_scan_host", "scan_id", "hostname", "rule_id"),
    )


# =========================================================================
# Asset correlation
# =========================================================================

class AssetCorrelation(Base):
    """Maps assets from different sources to a single canonical identity.

    Correlation can be manual (an admin says "these are the same device") or
    rule-based (hostname match, IP match). The canonical_name is the
    human-friendly label shown in cross-source views.
    """
    __tablename__ = "asset_correlations"
    id = Column(Integer, primary_key=True)
    canonical_name = Column(String(512), nullable=False, index=True)
    asset_ids = Column(JSON, default=list)         # list of asset table ids
    match_method = Column(String(32), default="manual")  # manual, hostname, ip, rule
    environment = Column(String(64))
    data_classification = Column(String(64))
    owner = Column(String(256))
    notes = Column(Text)
    created_by = Column(String(256))
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


# =========================================================================
# Saved views
# =========================================================================

class SavedView(Base):
    """A named, reusable filter configuration."""
    __tablename__ = "saved_views"
    id = Column(Integer, primary_key=True)
    name = Column(String(256), nullable=False)
    description = Column(Text)
    filters = Column(JSON, nullable=False, default=dict)   # FindingFilter as dict
    owner = Column(String(256), nullable=False, index=True)
    shared = Column(Boolean, default=False)                # visible to all users
    pinned = Column(Boolean, default=False)                # shows in the rail
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


# =========================================================================
# API tokens
# =========================================================================

class ApiToken(Base):
    """Long-lived bearer token for automation (CI pipelines, scripts)."""
    __tablename__ = "api_tokens"
    id = Column(Integer, primary_key=True)
    name = Column(String(256), nullable=False)
    token_hash = Column(String(256), nullable=False, unique=True, index=True)
    token_prefix = Column(String(16), nullable=False)      # first 8 chars, for identification
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    scopes = Column(JSON, default=list)                    # list of permission names, empty = all user perms
    last_used = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utcnow)


# =========================================================================
# Compliance targets
# =========================================================================

class ComplianceTarget(Base):
    """A target compliance percentage for a benchmark by a deadline."""
    __tablename__ = "compliance_targets"
    id = Column(Integer, primary_key=True)
    benchmark_id = Column(Integer, ForeignKey("compliance_benchmarks.id"), nullable=False, index=True)
    target_percent = Column(Float, nullable=False)         # e.g. 100.0
    target_date = Column(DateTime, nullable=False)         # e.g. April 2027
    baseline_percent = Column(Float)                       # starting point, e.g. 47.0
    baseline_date = Column(DateTime)
    description = Column(Text)
    created_by = Column(String(256))
    created_at = Column(DateTime, default=utcnow)

    __table_args__ = (
        UniqueConstraint("benchmark_id", name="uq_target_benchmark"),
    )


# =========================================================================
# Connector configuration (admin-editable from the UI)
# =========================================================================

class ConnectorConfig(Base):
    """Encrypted-at-rest connector credentials, editable from the admin UI.

    Values are stored as JSON. Sensitive fields (secrets, tokens) should be
    encrypted before storage in production; this version stores them as
    plaintext in SQLite, same as .env. The advantage over .env is that an
    admin can change them without restarting the app or touching the filesystem.
    """
    __tablename__ = "connector_configs"
    id = Column(Integer, primary_key=True)
    source = Column(String(32), nullable=False, unique=True, index=True)
    config = Column(JSON, nullable=False, default=dict)
    updated_by = Column(String(256))
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


# =========================================================================
# Ticket tracking (Jira integration)
# =========================================================================

class TicketFinding(Base):
    """Join table linking tickets to findings (replaces JSON array)."""
    __tablename__ = "ticket_findings"
    id = Column(Integer, primary_key=True)
    ticket_id = Column(Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("ticket_id", "finding_id", name="uq_ticket_finding"),
    )


class DecisionTemplate(Base):
    """A reusable preset for the Decide dialog.

    An approver picks a template and the Decide form fills in disposition,
    justification, suggested scope, expiry, compensating controls, and any
    adjust-risk severity override. Templates are the house pattern for the
    80% of decisions that share a shape, so reviewers aren't re-typing the
    same rationale sentence by sentence.
    """
    __tablename__ = "decision_templates"
    id = Column(Integer, primary_key=True)
    name = Column(String(256), nullable=False)
    description = Column(Text)
    disposition = Column(String(32), nullable=False)
    scope = Column(String(32), default="finding")       # default scope suggestion
    justification_text = Column(Text, nullable=False)
    compensating_controls = Column(Text)
    adjusted_severity = Column(String(16), nullable=True)
    adjusted_priority = Column(String(8), nullable=True)
    expiry_days = Column(Integer, nullable=True)        # for risk decisions
    remediation_days = Column(Integer, nullable=True)   # for routing decisions
    enabled = Column(Boolean, default=True, nullable=False)
    created_by = Column(String(256))
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class Ticket(Base):
    """An external ticket (Jira, ServiceNow, etc.) linked to one or more findings.

    Tracks the full lifecycle: discovery in RiskDesk -> ticket creation ->
    assignment -> resolution. Status is synced from the external system or
    updated manually.
    """
    __tablename__ = "tickets"
    id = Column(Integer, primary_key=True)
    external_id = Column(String(128), nullable=False, index=True)   # e.g. "VULN-1234"
    external_url = Column(String(1024))                             # link to Jira
    provider = Column(String(32), nullable=False, default="jira")   # jira | servicenow | manual
    project_key = Column(String(64))                                # Jira project key
    issue_type = Column(String(64))                                 # Bug, Task, Story
    summary = Column(String(1024), nullable=False)
    description = Column(Text)
    status = Column(String(64), nullable=False, default="open", index=True)   # open, in_progress, resolved, closed, won't_fix
    priority = Column(String(32))                                   # P1-P4 or Jira priority name
    assignee = Column(String(256))
    reporter = Column(String(256))

    vuln_ids = Column(JSON, default=list)        # list of vuln canonical_ids for grouping context
    finding_count = Column(Integer, default=0)
    severity = Column(String(16))                # highest severity among linked findings

    created_by = Column(String(256), nullable=False)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    resolved_at = Column(DateTime, nullable=True)
    synced_at = Column(DateTime, nullable=True)  # last time status was synced from external

    ticket_findings = relationship("TicketFinding", backref="ticket", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_ticket_status", "status", "provider"),
        Index("ix_ticket_external", "provider", "external_id"),
    )
