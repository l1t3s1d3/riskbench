"""Import-time rule engine.

For every open finding with no governing decision, walk the enabled
rules in priority order and let the first matching one create an
adjudication. The goal is to absorb routine work into the standard
patching cadence so decision-makers only see exceptions.

Rules match on category / severity / source / age / KEV / component
prefix. The action sets disposition (typically routine_fix), optional
review and expiry windows, an optional justification, and an optional
assignee.

Results are idempotent: findings that already carry a scoped decision
are skipped so a human decision always wins over a rule.
"""
from __future__ import annotations

import datetime as dt
from typing import Iterable

from sqlalchemy import select

from .enums import (
    AdjudicationState, Disposition, FindingCategory, RISK_DECISION_DISPOSITIONS,
    ScopeType,
)
from .models import (
    Adjudication, AdjudicationApplication, AuditEvent, Finding, ImportRule,
    Vuln, utcnow,
)
from .queries import build_resolution_map


SYSTEM_ACTOR = "system:import-rule"


def _aware(d: dt.datetime | None) -> dt.datetime | None:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _match(rule: ImportRule, f: Finding, vuln: Vuln, now: dt.datetime) -> bool:
    if rule.categories and f.category not in (rule.categories or []):
        return False
    if rule.severities and f.severity not in (rule.severities or []):
        return False
    if rule.sources and f.source not in (rule.sources or []):
        return False
    if rule.kev_only and not (vuln and vuln.kev):
        return False
    if rule.internet_facing_only and not (f.asset and f.asset.internet_facing):
        return False
    if rule.component_key_prefix:
        if not (f.component_key and f.component_key.startswith(rule.component_key_prefix)):
            return False
    if rule.max_age_days is not None:
        first = _aware(f.first_detected)
        if first is None:
            return False
        age_days = (now - first).total_seconds() / 86400.0
        if age_days > rule.max_age_days:
            return False
    return True


def apply_rules(db, finding_ids: Iterable[int] | None = None,
                now: dt.datetime | None = None, actor: str = SYSTEM_ACTOR) -> dict:
    """Run every enabled rule across the candidate findings.

    If `finding_ids` is None, considers every open finding without a
    governing decision. Otherwise, restricts to that set (used after a
    sync or upload to only process the rows that just arrived).

    Returns `{"applied": N, "by_rule": {rule_id: count}}`.
    """
    now = now or utcnow()
    rules = db.execute(
        select(ImportRule)
        .where(ImportRule.enabled.is_(True))
        .order_by(ImportRule.priority.asc(), ImportRule.id.asc())
    ).scalars().all()
    if not rules:
        return {"applied": 0, "by_rule": {}}

    resolution = build_resolution_map(db, now)

    stmt = select(Finding, Vuln).join(Vuln, Finding.vuln_id == Vuln.id) \
        .where(Finding.status == "open")
    if finding_ids is not None:
        ids = list(finding_ids)
        if not ids:
            return {"applied": 0, "by_rule": {}}
        stmt = stmt.where(Finding.id.in_(ids))
    rows = db.execute(stmt).all()

    counts: dict[int, int] = {}
    total = 0
    for f, vuln in rows:
        if f.id in resolution:
            continue
        for rule in rules:
            if not _match(rule, f, vuln, now):
                continue
            adj = _create_adjudication(db, rule, f, now, actor)
            if adj is None:
                break
            counts[rule.id] = counts.get(rule.id, 0) + 1
            rule.applied_count = (rule.applied_count or 0) + 1
            total += 1
            break

    if total:
        db.commit()
        from .cache import invalidate_all
        invalidate_all()
        from .rollup import mark_stale
        mark_stale(db)
    return {"applied": total, "by_rule": counts}


def _create_adjudication(db, rule: ImportRule, f: Finding,
                         now: dt.datetime, actor: str) -> Adjudication | None:
    try:
        disposition = Disposition(rule.disposition)
    except ValueError:
        return None
    is_risk = disposition in RISK_DECISION_DISPOSITIONS
    state = (AdjudicationState.PENDING_APPROVAL.value if is_risk
             else AdjudicationState.APPROVED.value)

    expires_at = None
    if rule.expires_days:
        expires_at = now + dt.timedelta(days=int(rule.expires_days))
    review_due = None
    if rule.review_days:
        review_due = now + dt.timedelta(days=int(rule.review_days))

    justification = (rule.justification or
                     f"Auto-applied by import rule '{rule.name}'.").strip()

    adj = Adjudication(
        scope_type=ScopeType.FINDING.value,
        scope_key=str(f.id),
        scope_label=f"{rule.name} on finding #{f.id}",
        disposition=disposition.value,
        state=state,
        justification=justification,
        assigned_to=(rule.assigned_to or None),
        requested_by=actor,
        approver=None,
        approved_by=(actor if not is_risk else None),
        decided_at=(now if not is_risk else None),
        review_due=review_due,
        expires_at=expires_at,
    )
    db.add(adj)
    db.flush()
    db.add(AdjudicationApplication(adjudication_id=adj.id, finding_id=f.id))
    db.add(AuditEvent(
        actor=actor, action="adjudication.import_rule",
        entity_type="adjudication", entity_id=str(adj.id),
        summary=f"Rule '{rule.name}' tagged finding #{f.id} as {disposition.value}",
        detail={"rule_id": rule.id, "rule_name": rule.name,
                "finding_id": f.id,
                "expires_at": expires_at.isoformat() if expires_at else None,
                "review_due": review_due.isoformat() if review_due else None},
    ))
    return adj


def preview(db, rule: ImportRule, now: dt.datetime | None = None,
            sample: int = 25) -> dict:
    """Dry-run: how many open findings would this rule match if applied now,
    and a small sample list of them."""
    now = now or utcnow()
    resolution = build_resolution_map(db, now)
    rows = db.execute(
        select(Finding, Vuln).join(Vuln, Finding.vuln_id == Vuln.id)
        .where(Finding.status == "open")
    ).all()
    hits = []
    for f, vuln in rows:
        if f.id in resolution:
            continue
        if _match(rule, f, vuln, now):
            hits.append(f)
    return {
        "match_count": len(hits),
        "sample": [{"finding_id": h.id, "category": h.category,
                     "severity": h.severity, "source": h.source}
                    for h in hits[:sample]],
    }


# ---------- defaults ----------------------------------------------------------

def _default_rules() -> list[dict]:
    """Rules seeded on first boot (and additively on later upgrades) so a
    fresh install has sensible defaults. Users can edit or disable them
    from the admin UI -- the seeded `name` is the key we check against,
    so once a rule is customised its default copy won't be re-added."""
    return [
        # Public-facing KEVs are the highest-urgency bucket: an exploited
        # vulnerability reachable from the internet should go straight to
        # "fix immediately" with a short review window so SecOps sees it
        # before anything else. Priority 10 ensures this wins over the
        # routine-fix rule when both would otherwise match.
        {
            "name": "Public-facing KEV → fix immediately",
            "description": (
                "A vulnerability on CISA's Known Exploited Vulnerabilities "
                "list AND on an internet-facing asset. These are the ones "
                "attackers actually use first; the finding is routed to "
                "immediate-fix rather than the routine patching cadence."
            ),
            "enabled": True,
            "priority": 10,
            "kev_only": True,
            "internet_facing_only": True,
            "disposition": Disposition.FIX_IMMEDIATELY.value,
            "review_days": 7,
            "expires_days": 14,
            "justification": (
                "Internet-facing KEV auto-tagged for immediate remediation. "
                "If this cannot be patched inside the SLA, replace this "
                "decision with an explicit accept_risk + compensating "
                "controls."
            ),
        },
        {
            "name": "OS and 3rd-party patches inside 60 days → routine fix",
            "description": (
                "OS vulnerabilities and dependency findings that are still "
                "fresh (<=60 days) fall into routine patching. They get a "
                "30-day review reminder so unpatched ones resurface before "
                "they age out."
            ),
            "enabled": True,
            "priority": 100,
            "categories": [FindingCategory.OS_VULN.value,
                           FindingCategory.DEPENDENCY.value,
                           FindingCategory.CONTAINER.value],
            "max_age_days": 60,
            "disposition": Disposition.ROUTINE_FIX.value,
            "review_days": 30,
            "expires_days": 60,
            "justification": (
                "Within standard patching window. Auto-tagged by import rule; "
                "replace with an explicit decision if this needs faster handling."
            ),
        },
    ]


def seed_defaults(db) -> int:
    """Seed default rules additively: on first boot every default goes in;
    on later upgrades only rules whose `name` isn't already present are
    added, so a customised rule keeps its edits and a new default (like
    the KEV one) can ship without disturbing them."""
    existing = {name for name, in db.execute(select(ImportRule.name)).all()}
    created = 0
    for row in _default_rules():
        if row["name"] in existing:
            continue
        db.add(ImportRule(created_by="system", **row))
        created += 1
    if created:
        db.commit()
    return created
