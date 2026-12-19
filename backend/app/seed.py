"""Idempotent PoC seeding: local accounts, central-style inventory, demo scans and enrichments."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .acceptance import AcceptanceError, accept_finding
from .audit import write_audit
from .config import Settings
from .ingestion import MODE_EXISTING_DATA, run_existing_data_ingestion
from .inventory import ensure_standard_tags, import_inventory_csv, write_inventory_csv
from .kev import KevError, load_kev_snapshot
from .models import (
    STATUS_OPEN,
    STATUS_RESOLVED,
    Asset,
    Finding,
    IngestionRun,
    RiskAcceptance,
    Scan,
    Tag,
    User,
    Vulnerability,
)
from .patch import PatchProviderError, load_patch_snapshot
from .security import generate_password, hash_password
from .threat_intel import WatchlistError, sync_watchlist
from .utils import utcnow
from .vpr import vpr_band

# (username, display name, role, active, tag slugs)
SEED_USERS: tuple[tuple[str, str, str, bool, tuple[str, ...]], ...] = (
    ("admin", "Anubis Administrator", "admin", True, ()),
    ("dept_it", "IT Department User", "user", True, ("dept:IT",)),
    ("dept_powerbi", "PowerBI Department User", "user", True, ("dept:PowerBI",)),
    ("dept_hr", "HR Department User", "user", True, ("dept:HR",)),
    ("dept_salesusedevices", "SalesUseDevices Department User", "user", True, ("dept:SalesUseDevices",)),
    ("dept_entradevices", "EntraDevices Department User", "user", True, ("dept:EntraDevices",)),
    ("dept_compliancedevices", "ComplianceDevices Department User", "user", True, ("dept:ComplianceDevices",)),
    ("env_production", "Production Environment User", "user", True, ("env:Production",)),
    ("hr_staging", "HR + Staging Cross-Scope User", "user", True, ("dept:HR", "env:Staging")),
    ("untagged_user", "Untagged Active User", "user", True, ()),
    ("disabled_user", "Disabled Local Account", "user", False, ()),
)

# Fixed synthetic demo scan dates spanning 75 days (>= 60 days required).
DEMO_SCAN_DATES: tuple[date, ...] = (
    date(2026, 9, 1),
    date(2026, 9, 22),
    date(2026, 10, 16),
    date(2026, 11, 15),
)
DEMO_SCAN_TIME = (2, 0, 0)  # 02:00:00 UTC on each scan date

# Historical accepted-then-resolved case: (hostname, cve) resolved on scan 2,
# accepted for 10 days during the open episode so MTTR excludes that period.
HISTORICAL_ACCEPTANCE: tuple[str, str, str, str, str, int, int] = (
    "compliancedevices-win11-24h2-02",
    "CVE-2024-43451",
    "Compensating controls (SMB signing enforcement) active while the monthly patch ring is validated.",
    "Compliance IT Coordinator",
    "admin",
    5,   # accepted 5 days after first seen
    10,  # revoked 10 days later (finding returns to open backlog)
)

# Active acceptances applied after demo ingestion (hostname, cve, owner, reason, expiry).
ACTIVE_ACCEPTANCES: tuple[tuple[str, str, str, str, date], ...] = (
    (
        "it-win11-23h2-02",
        "CVE-2025-21298",
        "IT Patch Manager",
        "Patch deployment held for vendor compatibility validation; compensating firewall controls in place.",
        date(2027, 6, 30),
    ),
    (
        "hr-win11-24h2-02",
        "CVE-2024-49138",
        "HR IT Liaison",
        "Line-of-business HR application requires vendor re-certification before the update can ship.",
        date(2027, 3, 31),
    ),
    (
        "salesusedevices-win11-25h2-01",
        "CVE-2025-24054",
        "Sales Engineering Lead",
        "NTLM disclosure mitigated by network segmentation and SMB signing enforcement.",
        date(2027, 1, 31),
    ),
)


@dataclass
class SeedUsersResult:
    created: int = 0
    existing: int = 0
    credentials: dict[str, str] = field(default_factory=dict)
    credentials_path: str | None = None


@dataclass
class SeedDemoResult:
    users: SeedUsersResult
    inventory_total: int = 0
    ingested_scans: int = 0
    skipped_scans: int = 0
    failed_scans: int = 0
    total_findings: int = 0
    open_findings: int = 0
    accepted_findings: int = 0
    resolved_findings: int = 0
    threat_flagged_open: int = 0
    kev_open: int = 0
    patches_loaded: int = 0
    watchlist_version: str | None = None
    kev_catalog_version: str | None = None


def _write_credentials_file(path: Path, credentials: dict[str, str], usernames: list[str]) -> None:
    """Write local-only demo credentials with owner-only permissions."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "Anubis PoC local accounts (generated one-time passwords)",
        "LOCAL/DEMO USE ONLY - never commit this file or reuse these passwords.",
        f"Generated at: {utcnow().isoformat()}Z",
        "",
    ]
    order = [username for username, *_ in SEED_USERS]
    for username in order:
        if username in credentials:
            lines.append(f"{username}: {credentials[username]}")
    lines.append("")
    existing: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if ": " in line and not line.startswith(("Anubis", "LOCAL", "Generated")):
                key, _, value = line.partition(": ")
                existing[key.strip()] = value.strip()
    existing.update(credentials)
    lines = lines[:4]
    for username in order:
        if username in existing:
            lines.append(f"{username}: {existing[username]}")
    lines.append("")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)


def seed_users(
    session: Session,
    *,
    settings: Settings | None = None,
    passwords: dict[str, str] | None = None,
    admin_password: str | None = None,
    credentials_path: Path | None = None,
    write_credentials: bool = True,
) -> SeedUsersResult:
    """Create the seeded local accounts with Argon2id hashes.

    Passwords are generated at seed time (or supplied via ``passwords`` /
    ``admin_password`` for tests / local opt-in). No default password exists in
    source control. Existing usernames are left untouched (idempotent).
    """
    ensure_standard_tags(session)
    tags = {tag.slug: tag for tag in session.scalars(select(Tag)).all()}
    result = SeedUsersResult()
    override_admin = admin_password or (settings.seed_admin_password if settings else None) or None
    supplied = dict(passwords or {})
    if override_admin and "admin" not in supplied:
        supplied["admin"] = override_admin
    now = utcnow()

    for username, display_name, role, active, tag_slugs in SEED_USERS:
        existing = session.scalar(select(User).where(User.username == username))
        if existing is not None:
            result.existing += 1
            continue
        raw_password = supplied.get(username) or generate_password(18)
        user = User(
            username=username,
            display_name=display_name,
            password_hash=hash_password(raw_password),
            role=role,
            is_active=active,
            failed_login_count=0,
            created_at=now,
            updated_at=now,
        )
        user.tags = [tags[slug] for slug in tag_slugs if slug in tags]
        session.add(user)
        session.flush()
        write_audit(
            session,
            "user.created",
            actor_username="system:seed",
            entity_type="user",
            entity_id=user.id,
            details={
                "username": username,
                "role": role,
                "is_active": active,
                "tags": list(tag_slugs),
                "password_hash": "argon2id",
            },
        )
        result.created += 1
        if username in supplied:
            # Caller-supplied passwords are never echoed in result.credentials.
            pass
        else:
            result.credentials[username] = raw_password

    credentials_to_write = dict(result.credentials)
    if supplied and not write_credentials:
        credentials_to_write = {}
    if write_credentials and credentials_to_write:
        target = Path(credentials_path) if credentials_path else (
            (settings.data_dir if settings else Path("data")) / "seed_credentials.txt"
        )
        _write_credentials_file(target, credentials_to_write, [u[0] for u in SEED_USERS])
        result.credentials_path = str(target)
    elif write_credentials and supplied and result.created:
        target = Path(credentials_path) if credentials_path else (
            (settings.data_dir if settings else Path("data")) / "seed_credentials.txt"
        )
        _write_local_only_supplied(target, supplied)
        result.credentials_path = str(target)
    session.flush()
    return result


def _write_local_only_supplied(path: Path, supplied: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "Anubis PoC local accounts (caller-supplied passwords)\n"
        "LOCAL/DEMO USE ONLY - never commit this file.\n"
        + "\n".join(f"{username}: {password}" for username, password in supplied.items())
        + "\n",
        encoding="utf-8",
    )
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _demo_scan_moment(index: int) -> datetime:
    day = DEMO_SCAN_DATES[index]
    return datetime(day.year, day.month, day.day, *DEMO_SCAN_TIME)


def _find_asset(session: Session, hostname: str) -> Asset | None:
    return session.scalar(select(Asset).where(func.lower(Asset.hostname) == hostname.lower()))


def _finding_by_host_cve(session: Session, hostname: str, cve: str) -> Finding | None:
    asset = _find_asset(session, hostname)
    if asset is None:
        return None
    return session.scalars(
        select(Finding)
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .where(Finding.asset_id == asset.id, Vulnerability.cve == cve)
        .order_by(Finding.id.desc())
    ).first()


def _seed_historical_acceptance(session: Session, admin: User, *, now: datetime) -> int:
    hostname, cve, reason, owner, accepted_by, accepted_offset, revoked_offset = HISTORICAL_ACCEPTANCE
    finding = _finding_by_host_cve(session, hostname, cve)
    if finding is None or finding.status != STATUS_RESOLVED or finding.resolved_at is None:
        return 0
    if finding.acceptances:
        return 0
    accepted_at = finding.first_seen_at + timedelta(days=accepted_offset)
    revoked_at = min(accepted_at + timedelta(days=revoked_offset), finding.resolved_at)
    if revoked_at <= accepted_at:
        return 0
    acceptance = RiskAcceptance(
        finding_id=finding.id,
        reason=reason,
        owner=owner,
        accepted_by=accepted_by,
        accepted_at=accepted_at,
        expires_at=accepted_at + timedelta(days=45),
        revoked_at=revoked_at,
        revoked_by=accepted_by,
    )
    session.add(acceptance)
    session.flush()
    session.add(
        _audit_row(
            "finding.risk_accepted",
            actor_username=accepted_by,
            entity_type="finding",
            entity_id=finding.id,
            details={
                "asset": hostname,
                "cve": cve,
                "reason": reason,
                "owner": owner,
                "accepted_at": accepted_at.isoformat() + "Z",
                "expires_at": acceptance.expires_at.isoformat() + "Z",
                "source": "seed_history",
            },
            created_at=accepted_at,
        )
    )
    session.add(
        _audit_row(
            "finding.risk_acceptance_revoked",
            actor_username=accepted_by,
            entity_type="finding",
            entity_id=finding.id,
            details={
                "asset": hostname,
                "cve": cve,
                "revoked_at": revoked_at.isoformat() + "Z",
                "source": "seed_history",
            },
            created_at=revoked_at,
        )
    )
    return 1


def _audit_row(action: str, *, actor_username: str, entity_type: str, entity_id: int, details: dict, created_at: datetime):
    from .models import AuditLog

    return AuditLog(
        created_at=created_at,
        actor_user_id=None,
        actor_username=actor_username,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id),
        details=details,
    )


def _seed_active_acceptances(session: Session, admin: User, *, now: datetime) -> int:
    accepted = 0
    for hostname, cve, owner, reason, expires_on in ACTIVE_ACCEPTANCES:
        finding = _finding_by_host_cve(session, hostname, cve)
        if finding is None or finding.status == STATUS_RESOLVED:
            continue
        if any(a.revoked_at is None and a.expires_at > now for a in finding.acceptances):
            continue
        expiry = max(expires_on, now.date() + timedelta(days=90))
        try:
            accept_finding(
                session,
                finding,
                admin,
                reason=reason,
                owner=owner,
                expires_on=expiry,
                ip_address="127.0.0.1",
                user_agent="anubis-seed",
                now=now,
            )
            accepted += 1
        except AcceptanceError:
            continue
    return accepted


def seed_demo(
    session: Session,
    settings: Settings,
    *,
    passwords: dict[str, str] | None = None,
    credentials_path: Path | None = None,
    write_credentials: bool = True,
    now: datetime | None = None,
) -> SeedDemoResult:
    """Seed accounts, inventory, demo scans, patch/KEV/watchlist enrichment and acceptances.

    Idempotent: re-running does not create duplicate users, assets, scans,
    vulnerabilities or acceptance rows.
    """
    now = now or utcnow()
    users_result = seed_users(
        session,
        settings=settings,
        passwords=passwords,
        credentials_path=credentials_path,
        write_credentials=write_credentials,
    )

    result = SeedDemoResult(users=users_result)

    # Central-style inventory import (generates the CSV if it is absent).
    if session.scalar(select(func.count(Asset.id))) == 0:
        inventory_path = settings.inventory_seed_path
        if not inventory_path.exists():
            write_inventory_csv(inventory_path)
            write_audit(
                session, "inventory.seed_csv_generated", actor_username="system:seed",
                entity_type="inventory", details={"path": str(inventory_path)},
            )
        imp = import_inventory_csv(session, inventory_path)
        write_audit(
            session,
            "inventory.imported",
            actor_username="system:seed",
            entity_type="inventory",
            details={
                "source": str(inventory_path),
                "rows": imp.total_rows,
                "created": imp.created,
                "updated": imp.updated,
                "classified": imp.classified,
                "unclassified": imp.unclassified,
                "tag_changes": imp.tag_changes,
            },
        )
        result.inventory_total = imp.total_rows
    else:
        result.inventory_total = int(session.scalar(select(func.count(Asset.id))) or 0)

    # Existing-data ingestion: no Nessus API call required.
    if session.scalar(select(func.count(Scan.id))) == 0:
        before = set(session.scalars(select(Scan.id)).all())
        run = run_existing_data_ingestion(
            session,
            settings,
            requested_by="system:seed",
            now=now,
        )
        session.flush()
        result.ingested_scans = run.imported_scans
        result.skipped_scans = run.skipped_scans
        result.failed_scans = run.failed_scans
        after = set(session.scalars(select(Scan.id)).all())
        # Keep only scans created by this seed run in the audit detail.
        created_ids = sorted(after - before)
        write_audit(
            session,
            "ingestion.run",
            actor_username="system:seed",
            entity_type="ingestion_run",
            entity_id=run.id,
            details={
                "mode": MODE_EXISTING_DATA,
                "status": run.status,
                "imported_scans": run.imported_scans,
                "skipped_scans": run.skipped_scans,
                "failed_scans": run.failed_scans,
                "new_findings": run.new_findings,
                "resolved_findings": run.resolved_findings,
                "scan_ids": created_ids,
            },
        )

    # Enrichment: CISA KEV, Anubis Mortgage Threat Watchlist, vendor patch snapshot.
    if settings.kev_snapshot_path.exists():
        try:
            kev_stats = load_kev_snapshot(session, settings.kev_snapshot_path, now=now)
            result.kev_catalog_version = kev_stats.catalog_version
            write_audit(
                session, "intel.kev_loaded", actor_username="system:seed",
                entity_type="kev_catalog",
                details={
                    "catalog_version": kev_stats.catalog_version,
                    "entries": kev_stats.entries,
                    "matched_vulnerabilities": kev_stats.matched_vulnerabilities,
                },
            )
        except KevError:
            pass

    if settings.watchlist_path.exists():
        try:
            wl_stats = sync_watchlist(session, settings.watchlist_path, now=now)
            result.watchlist_version = wl_stats.version
            write_audit(
                session, "intel.watchlist_loaded", actor_username="system:seed",
                entity_type="threat_watchlist",
                details={
                    "version": wl_stats.version,
                    "actors": wl_stats.actor_count,
                    "mappings": wl_stats.mapping_count,
                    "flagged_vulnerabilities": wl_stats.flagged_vulnerabilities,
                },
            )
        except WatchlistError:
            pass

    if settings.msrc_snapshot_path.exists():
        try:
            result.patches_loaded = load_patch_snapshot(session, settings.msrc_snapshot_path, fallback_now=now)
            write_audit(
                session, "intel.patches_loaded", actor_username="system:seed",
                entity_type="patch_snapshot",
                details={"applied": result.patches_loaded, "source": "MSRC SUG snapshot"},
            )
        except PatchProviderError:
            pass

    admin = session.scalar(select(User).where(User.username == "admin"))
    active_accepted = 0
    if admin is not None:
        _seed_historical_acceptance(session, admin, now=now)
        active_accepted = _seed_active_acceptances(session, admin, now=now)

    session.flush()
    # Refresh flags for any vulnerabilities created after the watchlist load
    # (normally not needed, but safe for idempotent mixed-order reruns).
    from .threat_intel import recompute_threat_flags

    recompute_threat_flags(session)
    session.flush()

    result.total_findings = int(session.scalar(select(func.count(Finding.id))) or 0)
    result.open_findings = int(session.scalar(select(func.count(Finding.id)).where(Finding.status == "open")) or 0)
    result.accepted_findings = int(session.scalar(select(func.count(Finding.id)).where(Finding.status == "accepted")) or 0)
    result.resolved_findings = int(session.scalar(select(func.count(Finding.id)).where(Finding.status == "resolved")) or 0)
    result.threat_flagged_open = int(
        session.scalar(
            select(func.count(Finding.id))
            .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
            .where(Finding.status == "open", Vulnerability.threat_flag.is_(True))
        ) or 0
    )
    result.kev_open = int(
        session.scalar(
            select(func.count(Finding.id))
            .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
            .where(Finding.status == "open", Vulnerability.kev.is_(True))
        ) or 0
    )
    return result
