"""Report ingestion orchestration and scan evaluation.

Two sources are supported:
* ``nessus_api`` — discover completed scan histories in a date range and export
  each as Nessus XML through the Nessus API.
* ``existing_data`` — ingest ``.nessus`` files already staged in the configured
  existing-data directory.

Re-importing the same report content is idempotent (deduplicated by SHA-256).
A finding is resolved only when a later completed scan covers that asset and
the finding is absent from it. Hosts missing from a scan are left untouched.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any, Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import Settings
from .models import (
    STATUS_ACCEPTED,
    STATUS_OPEN,
    STATUS_RESOLVED,
    Asset,
    Finding,
    IngestionItem,
    IngestionRun,
    RiskAcceptance,
    Scan,
    Vulnerability,
)
from .nessus_client import NessusClient, NessusError, NessusReportRef
from .nessus_parser import NessusParseError, ParsedReport, parse_nessus_bytes
from .utils import sanitize_error, utcnow
from .vpr import vpr_band

MODE_NESSUS_API = "nessus_api"
MODE_EXISTING_DATA = "existing_data"


@dataclass
class ScanIngestStats:
    duplicate: bool
    scan_id: int
    findings_seen: int = 0
    new_findings: int = 0
    resolved_findings: int = 0
    hosts: int = 0


def _sqlite_safe_error(exc: Exception) -> str:
    text = f"{type(exc).__name__}: {exc}"
    return sanitize_error(text)


def _archive_raw(data: bytes, settings: Settings, checksum: str) -> str:
    raw_dir = Path(settings.raw_archive_dir or (Path(settings.data_dir) / "raw"))
    raw_dir.mkdir(parents=True, exist_ok=True)
    target = raw_dir / f"{checksum}.nessus"
    if not target.exists():
        temp = raw_dir / f".{checksum}.tmp"
        temp.write_bytes(data)
        temp.replace(target)
    return str(target)


def _scan_moment(parsed: ParsedReport) -> datetime:
    if parsed.scan_started_at is not None:
        return parsed.scan_started_at
    return datetime.combine(parsed.scan_date, time.min)


def _safe_os_fields(host_os_text: str | None) -> tuple[str, str, str]:
    text = (host_os_text or "").strip()
    lowered = text.lower()
    if "windows server" in lowered or "server" in lowered:
        name = "Windows Server"
    elif "windows 11" in lowered:
        name = "Windows 11"
    elif "windows 10" in lowered:
        name = "Windows 10"
    elif "windows" in lowered:
        name = "Windows"
    else:
        name = text or "Unknown"
    return "Windows" if "windows" in lowered or not text else "Unknown", name, ""


def _find_asset(session: Session, hostname: str, ip_address: str | None) -> Asset | None:
    normalized = hostname.strip().lower()
    asset = session.scalar(select(Asset).where(func.lower(Asset.hostname) == normalized))
    if asset is not None:
        return asset
    if ip_address:
        return session.scalar(select(Asset).where(Asset.ip_address == ip_address).order_by(Asset.id))
    return None


def _update_vulnerability(vuln: Vulnerability, finding, now: datetime) -> None:
    vuln.plugin_id = finding.plugin_id
    vuln.cve = finding.cve
    vuln.name = finding.plugin_name
    vuln.family = finding.plugin_family
    vuln.severity = finding.severity
    vuln.synopsis = finding.synopsis
    vuln.description = finding.description
    vuln.solution = finding.solution
    if finding.cvss_score is not None:
        vuln.cvss_score = finding.cvss_score
        vuln.cvss_version = finding.cvss_version
        vuln.cvss_vector = finding.cvss_vector
    if finding.vpr_score is not None:
        vuln.vpr_score = finding.vpr_score
        vuln.vpr_band = vpr_band(finding.vpr_score)
    else:
        vuln.vpr_band = vpr_band(vuln.vpr_score)
    vuln.updated_at = now


def _ingest_parsed_report(
    session: Session,
    parsed: ParsedReport,
    *,
    checksum: str,
    source: str,
    filename: str | None,
    raw_path: str | None,
    external_scan_id: str | None,
    external_history_id: str | None,
    run_id: int | None,
    now: datetime,
) -> ScanIngestStats:
    existing = session.scalar(select(Scan).where(Scan.checksum == checksum))
    if existing is not None:
        return ScanIngestStats(duplicate=True, scan_id=existing.id)

    scan_moment = _scan_moment(parsed)
    scan = Scan(
        checksum=checksum,
        source=source,
        external_scan_id=external_scan_id,
        external_history_id=external_history_id,
        filename=filename,
        report_name=parsed.report_name,
        scan_date=parsed.scan_date,
        raw_path=raw_path,
        imported_at=now,
        ingestion_run_id=run_id,
    )
    session.add(scan)
    session.flush()

    vuln_by_key: dict[str, Vulnerability] = {
        vuln.vuln_key: vuln for vuln in session.scalars(select(Vulnerability)).all()
    }
    # Aggregate observations per asset (a report can technically repeat a host).
    observations: dict[int, dict[str, Any]] = {}
    for host in parsed.hosts:
        asset = _find_asset(session, host.hostname, host.ip_address)
        if asset is None:
            family, os_name, os_version = _safe_os_fields(host.os_text)
            asset = Asset(
                hostname=host.hostname.strip().lower(),
                ip_address=host.ip_address,
                os_family=family,
                os_name=os_name,
                os_version=os_version,
                inventory_source="nessus_discovery",
                classification_source="unclassified",
                classified_at=None,
                created_at=now,
                updated_at=now,
            )
            session.add(asset)
            session.flush()
        obs = observations.setdefault(asset.id, {"asset": asset, "findings": {}})
        if host.ip_address and not obs["asset"].ip_address:
            obs["asset"].ip_address = host.ip_address
        for finding in host.findings:
            obs["findings"][finding.vuln_key] = finding
        obs["asset"].last_seen_at = scan_moment
        obs["asset"].updated_at = now

    findings_seen = 0
    new_findings = 0
    resolved_findings = 0
    for asset_id, obs in observations.items():
        asset: Asset = obs["asset"]
        observed_findings = obs["findings"]
        observed_vuln_ids: set[int] = set()
        for vuln_key, pd_finding in observed_findings.items():
            vuln = vuln_by_key.get(vuln_key)
            if vuln is None:
                vuln = Vulnerability(
                    vuln_key=vuln_key,
                    plugin_id=pd_finding.plugin_id,
                    cve=pd_finding.cve,
                    name=pd_finding.plugin_name,
                    family=pd_finding.plugin_family,
                    severity=pd_finding.severity,
                    vpr_score=pd_finding.vpr_score,
                    vpr_band=vpr_band(pd_finding.vpr_score),
                    created_at=now,
                    updated_at=now,
                )
                _update_vulnerability(vuln, pd_finding, now)
                session.add(vuln)
                session.flush()
                vuln_by_key[vuln_key] = vuln
            else:
                _update_vulnerability(vuln, pd_finding, now)
            observed_vuln_ids.add(vuln.id)
            findings_seen += 1

            active = session.scalar(
                select(Finding)
                .where(
                    Finding.asset_id == asset_id,
                    Finding.vulnerability_id == vuln.id,
                    Finding.status.in_([STATUS_OPEN, STATUS_ACCEPTED]),
                )
                .order_by(Finding.id.desc())
            )
            if active is None:
                # New episode, including re-appearance after a prior resolution.
                session.add(Finding(
                    asset_id=asset_id,
                    vulnerability_id=vuln.id,
                    first_seen_scan_id=scan.id,
                    first_seen_at=scan_moment,
                    last_seen_scan_id=scan.id,
                    last_seen_at=scan_moment,
                    status=STATUS_OPEN,
                    created_at=now,
                    updated_at=now,
                ))
                new_findings += 1
            else:
                active.last_seen_scan_id = scan.id
                active.last_seen_at = max(active.last_seen_at, scan_moment)
                active.updated_at = now

        # Only assets present in this report are evaluated for resolution.
        missing = session.scalars(
            select(Finding).where(
                Finding.asset_id == asset_id,
                Finding.status.in_([STATUS_OPEN, STATUS_ACCEPTED]),
            )
        ).all()
        for finding in missing:
            if finding.vulnerability_id in observed_vuln_ids:
                continue
            finding.status = STATUS_RESOLVED
            finding.resolved_scan_id = scan.id
            finding.resolved_at = scan_moment
            finding.updated_at = now
            # Close an active acceptance at the resolution moment; acceptance
            # time is still subtracted from MTTR by the metrics service.
            for acceptance in finding.acceptances:
                if acceptance.revoked_at is None:
                    acceptance.revoked_at = scan_moment
                    acceptance.revoked_by = "system:resolved_by_scan"
            resolved_findings += 1

    scan.host_count = len(observations)
    scan.finding_count = findings_seen
    session.flush()
    return ScanIngestStats(
        duplicate=False,
        scan_id=scan.id,
        findings_seen=findings_seen,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        hosts=len(observations),
    )


def _record_item_failure(item: IngestionItem, message: str) -> None:
    item.status = "failed"
    item.error_message = message[:1000]


def _finalize_run(run: IngestionRun, now: datetime) -> IngestionRun:
    if run.failed_scans == 0:
        run.status = "completed"
    elif run.imported_scans > 0:
        run.status = "partial"
    else:
        run.status = "failed"
    run.finished_at = now
    return run


def _begin_run(
    session: Session,
    mode: str,
    date_from: date | None,
    date_to: date | None,
    requested_by: str | None,
    now: datetime,
    *,
    retry_of_run_id: int | None = None,
) -> IngestionRun:
    run = IngestionRun(
        mode=mode,
        date_from=date_from,
        date_to=date_to,
        status="running",
        started_at=now,
        requested_by=requested_by,
        retry_of_run_id=retry_of_run_id,
    )
    session.add(run)
    session.flush()
    return run


def _process_report_bytes(
    session: Session,
    settings: Settings,
    run: IngestionRun,
    *,
    data: bytes,
    source: str,
    filename: str,
    source_ref: str,
    display_name: str,
    external_scan_id: str | None,
    external_history_id: str | None,
    date_from: date | None,
    date_to: date | None,
    now: datetime,
) -> IngestionItem:
    item = IngestionItem(
        run_id=run.id,
        source_ref=source_ref,
        display_name=display_name,
        status="discovered",
        created_at=now,
    )
    session.add(item)
    session.flush()
    run.total_items += 1

    checksum = hashlib.sha256(data).hexdigest()
    item.checksum = checksum
    try:
        parsed = parse_nessus_bytes(data, fallback_scan_date=now.date())
    except NessusParseError as exc:
        _record_item_failure(item, str(exc))
        run.failed_scans += 1
        session.flush()
        return item

    if date_from and parsed.scan_date < date_from:
        item.status = "skipped_out_of_range"
        run.skipped_scans += 1
        session.flush()
        return item
    if date_to and parsed.scan_date > date_to:
        item.status = "skipped_out_of_range"
        run.skipped_scans += 1
        session.flush()
        return item

    try:
        raw_path = _archive_raw(data, settings, checksum)
    except OSError as exc:
        _record_item_failure(item, f"Raw archive write failed: {exc}")
        run.failed_scans += 1
        session.flush()
        return item

    try:
        with session.begin_nested():
            stats = _ingest_parsed_report(
                session,
                parsed,
                checksum=checksum,
                source=source,
                filename=filename,
                raw_path=raw_path,
                external_scan_id=external_scan_id,
                external_history_id=external_history_id,
                run_id=run.id,
                now=now,
            )
            if stats.duplicate:
                item.status = "skipped_duplicate"
                item.scan_id = stats.scan_id
                run.skipped_scans += 1
            else:
                item.status = "imported"
                item.scan_id = stats.scan_id
                run.imported_scans += 1
                run.findings_seen += stats.findings_seen
                run.new_findings += stats.new_findings
                run.resolved_findings += stats.resolved_findings
    except Exception as exc:  # noqa: BLE001 - isolate one report failure from the run
        # Nested transaction rolled back. Reload-safe: item fields may have been
        # rolled back, so set final failure state here.
        existing = session.get(IngestionItem, item.id)
        if existing is not None:
            _record_item_failure(existing, f"Report ingestion failed: {_sqlite_safe_error(exc)}")
        run.failed_scans += 1
    session.flush()
    return session.get(IngestionItem, item.id) or item


def list_existing_data_files(settings: Settings) -> list[Path]:
    directory = Path(settings.existing_data_dir or "")
    if not directory.exists() or not directory.is_dir():
        return []
    files = [
        path for path in directory.rglob("*")
        if path.is_file() and path.suffix.lower() in {".nessus", ".xml"}
    ]
    return sorted(files, key=lambda path: str(path).lower())


def run_existing_data_ingestion(
    session: Session,
    settings: Settings,
    *,
    date_from: date | None = None,
    date_to: date | None = None,
    requested_by: str | None = None,
    now: datetime | None = None,
    retry_of_run_id: int | None = None,
) -> IngestionRun:
    now = now or utcnow()
    run = _begin_run(session, MODE_EXISTING_DATA, date_from, date_to, requested_by, now, retry_of_run_id=retry_of_run_id)
    directory = Path(settings.existing_data_dir or "")
    if not directory.exists() or not directory.is_dir():
        run.error_message = f"Existing-data directory not found: {directory}"
        run.status = "failed"
        run.finished_at = now
        session.flush()
        return run
    files = list_existing_data_files(settings)
    for path in files:
        try:
            data = path.read_bytes()
        except OSError as exc:
            item = IngestionItem(
                run_id=run.id,
                source_ref=str(path.relative_to(directory)),
                display_name=path.name,
                status="failed",
                error_message=f"Unable to read file: {exc}",
                created_at=now,
            )
            session.add(item)
            run.total_items += 1
            run.failed_scans += 1
            continue
        _process_report_bytes(
            session,
            settings,
            run,
            data=data,
            source=MODE_EXISTING_DATA,
            filename=path.name,
            source_ref=str(path.relative_to(directory)),
            display_name=path.name,
            external_scan_id=None,
            external_history_id=None,
            date_from=date_from,
            date_to=date_to,
            now=now,
        )
    _finalize_run(run, now)
    session.flush()
    return run


def run_nessus_ingestion(
    session: Session,
    settings: Settings,
    *,
    date_from: date,
    date_to: date,
    requested_by: str | None = None,
    client: NessusClient | None = None,
    now: datetime | None = None,
    retry_of_run_id: int | None = None,
) -> IngestionRun:
    now = now or utcnow()
    run = _begin_run(session, MODE_NESSUS_API, date_from, date_to, requested_by, now, retry_of_run_id=retry_of_run_id)
    own_client = client is None
    try:
        if client is None:
            client = NessusClient(
                settings.nessus_url,
                settings.nessus_access_key,
                settings.nessus_secret_key,
                verify_tls=settings.nessus_verify_tls,
                poll_interval=settings.nessus_poll_interval_seconds,
                export_timeout=settings.nessus_export_timeout_seconds,
            )
        refs: list[NessusReportRef] = client.find_completed_reports(date_from, date_to)
    except (NessusError, Exception) as exc:  # noqa: B014 - mark run failed on discovery/config errors
        run.error_message = f"Nessus scan discovery failed: {_sqlite_safe_error(exc)}"
        run.status = "failed"
        run.finished_at = now
        session.flush()
        if own_client and client is not None:
            client.close()
        return run

    try:
        for ref in refs:
            display_name = f"{ref.name} — scan {ref.scan_id}" + (f" history {ref.history_id}" if ref.history_id else "")
            try:
                data = client.export_scan(ref)
            except (NessusError, Exception) as exc:  # noqa: B014
                item = IngestionItem(
                    run_id=run.id,
                    source_ref=ref.source_ref,
                    display_name=display_name,
                    status="failed",
                    error_message=_sqlite_safe_error(exc),
                    created_at=now,
                )
                session.add(item)
                run.total_items += 1
                run.failed_scans += 1
                session.flush()
                continue
            _process_report_bytes(
                session,
                settings,
                run,
                data=data,
                source=MODE_NESSUS_API,
                filename=f"nessus-scan-{ref.scan_id}-history-{ref.history_id or 'latest'}.nessus",
                source_ref=ref.source_ref,
                display_name=display_name,
                external_scan_id=ref.scan_id,
                external_history_id=ref.history_id,
                date_from=date_from,
                date_to=date_to,
                now=now,
            )
    finally:
        if own_client:
            client.close()
    _finalize_run(run, now)
    session.flush()
    return run


def retry_ingestion_run(
    session: Session,
    settings: Settings,
    run: IngestionRun,
    *,
    requested_by: str | None = None,
    now: datetime | None = None,
    client: NessusClient | None = None,
) -> IngestionRun:
    now = now or utcnow()
    if run.mode == MODE_NESSUS_API:
        if run.date_from is None or run.date_to is None:
            raise ValueError("Cannot retry a Nessus API run without a date range")
        return run_nessus_ingestion(
            session, settings, date_from=run.date_from, date_to=run.date_to,
            requested_by=requested_by, client=client, now=now, retry_of_run_id=run.id,
        )
    return run_existing_data_ingestion(
        session, settings, date_from=run.date_from, date_to=run.date_to,
        requested_by=requested_by, now=now, retry_of_run_id=run.id,
    )


def validate_date_range(date_from: date | None, date_to: date | None) -> tuple[date | None, date | None]:
    if date_from and date_to and date_from > date_to:
        raise ValueError("date_from must be on or before date_to")
    return date_from, date_to
