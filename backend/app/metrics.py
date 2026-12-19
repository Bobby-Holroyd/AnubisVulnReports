"""MTTR, acceptance-state maintenance, and reporting filter helpers."""
from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from typing import Iterable

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, selectinload

from .audit import write_audit
from .models import (
    STATUS_ACCEPTED,
    STATUS_OPEN,
    STATUS_RESOLVED,
    Asset,
    Finding,
    RiskAcceptance,
    Tag,
    User,
    Vulnerability,
)
from .utils import utcnow
from .vpr import VPR_BANDS

ALL_STATUSES = (STATUS_OPEN, STATUS_ACCEPTED, STATUS_RESOLVED)
BAND_ORDER = ("Critical", "High", "Medium", "Low", "Unknown")


@dataclass
class FindingFilters:
    date_from: date | None = None
    date_to: date | None = None
    departments: list[str] = field(default_factory=list)
    environments: list[str] = field(default_factory=list)
    vpr_bands: list[str] = field(default_factory=list)
    cvss_min: float | None = None
    cvss_max: float | None = None
    patch_statuses: list[str] = field(default_factory=list)
    threat_flag: bool | None = None
    kev: bool | None = None
    statuses: list[str] = field(default_factory=list)
    q: str | None = None
    asset_id: int | None = None


def parse_csv_values(raw: str | None) -> list[str]:
    if not raw:
        return []
    seen: set[str] = set()
    values: list[str] = []
    for item in raw.split(","):
        item = item.strip()
        if item and item not in seen:
            seen.add(item)
            values.append(item)
    return values


def active_acceptance(acceptances: Iterable[RiskAcceptance], at: datetime) -> RiskAcceptance | None:
    for acceptance in acceptances:
        if acceptance.revoked_at is None and acceptance.accepted_at <= at < acceptance.expires_at:
            return acceptance
    return None


def sync_acceptance_states(session: Session, *, now: datetime | None = None) -> int:
    """Return expired/revoked accepted findings to the open population.

    Risk acceptance periods remain in the history table and continue to be
    subtracted from MTTR calculations.
    """
    now = now or utcnow()
    changed = 0
    accepted_findings = session.scalars(
        select(Finding).where(Finding.status == STATUS_ACCEPTED)
    ).all()
    for finding in accepted_findings:
        if active_acceptance(finding.acceptances, now) is None:
            expired = [
                acceptance
                for acceptance in finding.acceptances
                if acceptance.revoked_at is None and acceptance.expires_at <= now
            ]
            finding.status = STATUS_OPEN
            finding.updated_at = now
            changed += 1
            write_audit(
                session,
                "finding.risk_acceptance_expired",
                actor_username="system:acceptance-expiry",
                entity_type="finding",
                entity_id=finding.id,
                details={
                    "asset": finding.asset.hostname if finding.asset else None,
                    "cve": finding.vulnerability.cve if finding.vulnerability else None,
                    "expired_acceptance_ids": [acceptance.id for acceptance in expired],
                    "expired_at": max((acceptance.expires_at for acceptance in expired), default=now),
                    "returned_to": STATUS_OPEN,
                },
            )
    if changed:
        session.flush()
    return changed


def acceptance_seconds(finding: Finding, start: datetime, end: datetime) -> float:
    """Total time in [start, end] covered by any risk-acceptance period."""
    total = 0.0
    if end <= start:
        return 0.0
    for acceptance in finding.acceptances:
        acc_start = max(acceptance.accepted_at, start)
        acc_end = min(acceptance.revoked_at or acceptance.expires_at, end)
        if acc_end > acc_start:
            total += (acc_end - acc_start).total_seconds()
    return total


def episode_open_seconds(finding: Finding, *, now: datetime | None = None) -> float:
    """Open duration for an episode, excluding accepted-risk periods.

    For resolved episodes this is ``resolved_at - first_seen_at`` less any
    acceptance overlap. For unresolved episodes it is measured to ``now``.
    """
    now = now or utcnow()
    end = finding.resolved_at if finding.status == STATUS_RESOLVED and finding.resolved_at is not None else now
    start = finding.first_seen_at
    if end <= start:
        return 0.0
    return max(0.0, (end - start).total_seconds() - acceptance_seconds(finding, start, end))


def tag_names(asset: Asset, tag_type: str) -> list[str]:
    return sorted(tag.name for tag in asset.tags if tag.tag_type == tag_type)


def asset_department(asset: Asset) -> str | None:
    names = tag_names(asset, "dept")
    return names[0] if names else None


def asset_environment(asset: Asset) -> str | None:
    names = tag_names(asset, "env")
    return names[0] if names else None


def scope_condition_for_user(user: User):
    """SQL condition limiting assets to the user's tag scope.

    Admin role bypasses tag scoping (returns None). Non-admin users see assets
    sharing at least one exact tag; a user with no tags matches nothing.
    """
    if user.role == "admin":
        return None
    tag_ids = [tag.id for tag in user.tags]
    if not tag_ids:
        return False  # type: ignore[return-value]  # SQLAlchemy false() is clearer:
    return Asset.tags.any(Tag.id.in_(tag_ids))


def _ensure_sql_false(condition):
    if condition is False:
        from sqlalchemy import false
        return false()
    return condition


def filter_conditions(filters: FindingFilters, user: User) -> list:
    conditions: list = []
    scope = _ensure_sql_false(scope_condition_for_user(user))
    if scope is not None:
        conditions.append(scope)

    if filters.date_from:
        conditions.append(Finding.first_seen_at >= datetime.combine(filters.date_from, time.min))
    if filters.date_to:
        conditions.append(Finding.first_seen_at < datetime.combine(filters.date_to + timedelta(days=1), time.min))
    if filters.departments:
        slugs = [f"dept:{name}" for name in filters.departments]
        conditions.append(Asset.tags.any(Tag.slug.in_(slugs)))
    if filters.environments:
        slugs = [f"env:{name}" for name in filters.environments]
        conditions.append(Asset.tags.any(Tag.slug.in_(slugs)))
    if filters.vpr_bands:
        conditions.append(Vulnerability.vpr_band.in_(filters.vpr_bands))
    if filters.cvss_min is not None:
        conditions.append(Vulnerability.cvss_score.is_not(None))
        conditions.append(Vulnerability.cvss_score >= filters.cvss_min)
    if filters.cvss_max is not None:
        conditions.append(Vulnerability.cvss_score.is_not(None))
        conditions.append(Vulnerability.cvss_score <= filters.cvss_max)
    if filters.patch_statuses:
        conditions.append(Vulnerability.patch_status.in_(filters.patch_statuses))
    if filters.threat_flag is not None:
        conditions.append(Vulnerability.threat_flag.is_(filters.threat_flag))
    if filters.kev is not None:
        conditions.append(Vulnerability.kev.is_(filters.kev))
    if filters.statuses:
        conditions.append(Finding.status.in_(filters.statuses))
    if filters.asset_id is not None:
        conditions.append(Finding.asset_id == filters.asset_id)
    if filters.q:
        needle = f"%{filters.q.strip().lower()}%"
        conditions.append(or_(
            func.lower(Asset.hostname).like(needle),
            func.lower(Asset.ip_address).like(needle),
            func.lower(Vulnerability.cve).like(needle),
            func.lower(Vulnerability.name).like(needle),
            func.lower(Vulnerability.plugin_id).like(needle),
        ))
    return conditions


def _base_query():
    return (
        select(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .options(selectinload(Finding.asset).selectinload(Asset.tags))
        .options(selectinload(Finding.vulnerability))
        .options(selectinload(Finding.acceptances))
    )


def query_findings(
    session: Session,
    user: User,
    filters: FindingFilters,
    *,
    limit: int | None = None,
    offset: int | None = None,
):
    conditions = filter_conditions(filters, user)
    stmt = _base_query().where(*conditions)
    stmt = stmt.order_by(
        Vulnerability.vpr_score.desc().nulls_last(),
        Vulnerability.cvss_score.desc().nulls_last(),
        Finding.first_seen_at.desc(),
        Finding.id.desc(),
    )
    if limit is not None:
        stmt = stmt.limit(limit)
    if offset:
        stmt = stmt.offset(offset)
    return session.scalars(stmt).unique().all()


def count_findings(session: Session, user: User, filters: FindingFilters) -> int:
    conditions = filter_conditions(filters, user)
    stmt = (
        select(func.count(Finding.id))
        .select_from(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .where(*conditions)
    )
    return int(session.scalar(stmt) or 0)


def get_visible_finding(session: Session, user: User, finding_id: int) -> Finding | None:
    conditions = filter_conditions(FindingFilters(), user)
    stmt = _base_query().where(Finding.id == finding_id, *conditions)
    return session.scalars(stmt).unique().first()


def group_open_counts(findings: Iterable[Finding], key_fn, default_label: str = "Unclassified") -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        if finding.status != STATUS_OPEN:
            continue
        label = key_fn(finding)
        if isinstance(label, list):
            labels = label or [default_label]
        else:
            labels = [label or default_label]
        for item in labels:
            counts[item] = counts.get(item, 0) + 1
    return counts


def mttr_stats(findings: Iterable[Finding], *, now: datetime | None = None) -> dict[str, float | int | None]:
    now = now or utcnow()
    durations: list[float] = []
    for finding in findings:
        if finding.status != STATUS_RESOLVED or finding.resolved_at is None:
            continue
        seconds = episode_open_seconds(finding, now=now)
        durations.append(seconds / 86400.0)
    if not durations:
        return {"resolved_count": 0, "mean_days": None, "median_days": None}
    return {
        "resolved_count": len(durations),
        "mean_days": round(statistics.fmean(durations), 2),
        "median_days": round(statistics.median(durations), 2),
    }


def compute_summary(session: Session, user: User, filters: FindingFilters, *, now: datetime | None = None) -> dict:
    now = now or utcnow()
    sync_acceptance_states(session, now=now)
    findings = query_findings(session, user, filters)
    status_counts = {status: 0 for status in ALL_STATUSES}
    band_counts = {band: 0 for band in BAND_ORDER}
    patch_counts = {"available": 0, "not_yet_available": 0, "unknown": 0}
    by_department: dict[str, int] = {}
    by_environment: dict[str, int] = {}
    threat_open = 0
    kev_open = 0
    cvss_high_open = 0
    top_assets_map: dict[int, dict] = {}
    vuln_open: dict[str, dict] = {}

    for finding in findings:
        status_counts[finding.status] = status_counts.get(finding.status, 0) + 1
        if finding.status != STATUS_OPEN:
            continue
        vuln = finding.vulnerability
        asset = finding.asset
        band = vuln.vpr_band if vuln.vpr_band in band_counts else "Unknown"
        band_counts[band] += 1
        patch_counts[vuln.patch_status if vuln.patch_status in patch_counts else "unknown"] += 1
        dept = asset_department(asset) or "Unclassified"
        env = asset_environment(asset) or "Unclassified"
        by_department[dept] = by_department.get(dept, 0) + 1
        by_environment[env] = by_environment.get(env, 0) + 1
        if vuln.threat_flag:
            threat_open += 1
        if vuln.kev:
            kev_open += 1
        if vuln.cvss_score is not None and vuln.cvss_score >= 7.0:
            cvss_high_open += 1
        entry = top_assets_map.setdefault(asset.id, {
            "asset_id": asset.id,
            "hostname": asset.hostname,
            "department": dept,
            "environment": env,
            "open_count": 0,
            "critical_count": 0,
            "high_count": 0,
            "highest_vpr": None,
            "highest_band": "Unknown",
        })
        entry["open_count"] += 1
        if band == "Critical":
            entry["critical_count"] += 1
        if band == "High":
            entry["high_count"] += 1
        if vuln.vpr_score is not None and (entry["highest_vpr"] is None or vuln.vpr_score > entry["highest_vpr"]):
            entry["highest_vpr"] = vuln.vpr_score
            entry["highest_band"] = band
        if vuln.cve or vuln.plugin_id:
            vkey = vuln.cve or f"plugin:{vuln.plugin_id}"
            ventry = vuln_open.setdefault(vkey, {
                "cve": vuln.cve,
                "plugin_id": vuln.plugin_id,
                "name": vuln.name,
                "vpr_band": band,
                "vpr_score": vuln.vpr_score,
                "cvss_score": vuln.cvss_score,
                "patch_status": vuln.patch_status,
                "threat_flag": vuln.threat_flag,
                "kev": vuln.kev,
                "open_count": 0,
            })
            ventry["open_count"] += 1

    top_assets = sorted(
        top_assets_map.values(),
        key=lambda item: (-item["open_count"], -(item["highest_vpr"] or -1), item["hostname"]),
    )[:5]
    top_vulnerabilities = sorted(
        vuln_open.values(),
        key=lambda item: (-item["open_count"], -(item["vpr_score"] or -1), item["cve"] or ""),
    )[:6]

    return {
        "total_findings": len(findings),
        "status_counts": status_counts,
        "open_total": status_counts.get(STATUS_OPEN, 0),
        "accepted_total": status_counts.get(STATUS_ACCEPTED, 0),
        "resolved_total": status_counts.get(STATUS_RESOLVED, 0),
        "open_by_band": {band: band_counts.get(band, 0) for band in BAND_ORDER},
        "open_by_department": dict(sorted(by_department.items())),
        "open_by_environment": dict(sorted(by_environment.items())),
        "patch_status_open": patch_counts,
        "threat_open": threat_open,
        "kev_open": kev_open,
        "cvss_high_open": cvss_high_open,
        "mttr": mttr_stats(findings, now=now),
        "top_assets": top_assets,
        "top_vulnerabilities": top_vulnerabilities,
    }
