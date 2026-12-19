"""API serializers (naive-UTC database values become ISO-8601 with Z)."""
from __future__ import annotations

from datetime import datetime

from .metrics import active_acceptance, asset_department, asset_environment, tag_names
from .models import (
    Asset,
    AuditLog,
    Finding,
    IngestionItem,
    IngestionRun,
    RiskAcceptance,
    User,
    Vulnerability,
)
from .utils import iso_utc, utcnow


def serialize_user(user: User, *, csrf_token: str | None = None) -> dict:
    payload = {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "is_active": user.is_active,
        "tags": [{"slug": tag.slug, "type": tag.tag_type, "name": tag.name} for tag in user.tags],
        "last_login_at": iso_utc(user.last_login_at),
    }
    if csrf_token is not None:
        payload["csrf_token"] = csrf_token
    return payload


def serialize_acceptance(acceptance: RiskAcceptance, *, now: datetime | None = None) -> dict:
    now = now or utcnow()
    active = acceptance.revoked_at is None and acceptance.accepted_at <= now < acceptance.expires_at
    return {
        "id": acceptance.id,
        "reason": acceptance.reason,
        "owner": acceptance.owner,
        "accepted_by": acceptance.accepted_by,
        "accepted_at": iso_utc(acceptance.accepted_at),
        "expires_at": iso_utc(acceptance.expires_at),
        "revoked_at": iso_utc(acceptance.revoked_at),
        "revoked_by": acceptance.revoked_by,
        "active": active,
    }


def serialize_asset(asset: Asset, *, counts: dict | None = None) -> dict:
    payload = {
        "id": asset.id,
        "hostname": asset.hostname,
        "ip_address": asset.ip_address,
        "os_family": asset.os_family,
        "os_name": asset.os_name,
        "os_version": asset.os_version,
        "department": asset_department(asset),
        "environment": asset_environment(asset),
        "tags": [tag.slug for tag in asset.tags],
        "classification_source": asset.classification_source,
        "inventory_source": asset.inventory_source,
        "classified_at": iso_utc(asset.classified_at),
        "last_seen_at": iso_utc(asset.last_seen_at),
        "created_at": iso_utc(asset.created_at),
        "updated_at": iso_utc(asset.updated_at),
        "classified": asset_department(asset) is not None and asset_environment(asset) is not None,
    }
    if counts is not None:
        payload["counts"] = counts
    return payload


def serialize_vulnerability(vuln: Vulnerability) -> dict:
    return {
        "id": vuln.id,
        "vuln_key": vuln.vuln_key,
        "plugin_id": vuln.plugin_id,
        "cve": vuln.cve,
        "name": vuln.name,
        "family": vuln.family,
        "severity": vuln.severity,
        "synopsis": vuln.synopsis,
        "description": vuln.description,
        "solution": vuln.solution,
        "cvss_score": vuln.cvss_score,
        "cvss_version": vuln.cvss_version,
        "cvss_vector": vuln.cvss_vector,
        "vpr_score": vuln.vpr_score,
        "vpr_band": vuln.vpr_band or "Unknown",
        "patch": {
            "status": vuln.patch_status,
            "kb": vuln.patch_kb,
            "url": vuln.patch_url,
            "source": vuln.patch_source,
            "checked_at": iso_utc(vuln.patch_checked_at),
            "details": vuln.patch_details,
        },
        "kev": {
            "listed": vuln.kev,
            "date_added": iso_utc(vuln.kev_date_added),
            "ransomware_use": vuln.kev_ransomware,
            "synced_at": iso_utc(vuln.kev_synced_at),
        },
        "threat": {
            "flag": vuln.threat_flag,
            "as_of": iso_utc(vuln.threat_as_of),
            "matches": vuln.threat_details or [],
        },
    }


def serialize_finding(finding: Finding, *, now: datetime | None = None) -> dict:
    now = now or utcnow()
    acceptance = active_acceptance(finding.acceptances, now)
    return {
        "id": finding.id,
        "status": finding.status,
        "first_seen_at": iso_utc(finding.first_seen_at),
        "last_seen_at": iso_utc(finding.last_seen_at),
        "resolved_at": iso_utc(finding.resolved_at),
        "created_at": iso_utc(finding.created_at),
        "updated_at": iso_utc(finding.updated_at),
        "asset": serialize_asset(finding.asset),
        "vulnerability": serialize_vulnerability(finding.vulnerability),
        "acceptance": serialize_acceptance(acceptance, now=now) if acceptance else None,
        "acceptance_history": [serialize_acceptance(a, now=now) for a in finding.acceptances],
        "links": {
            "criticality": "critical" if (finding.vulnerability.vpr_band == "Critical" or (finding.vulnerability.cvss_score or 0) >= 9.0) else None,
        },
    }


def serialize_ingestion_item(item: IngestionItem) -> dict:
    return {
        "id": item.id,
        "source_ref": item.source_ref,
        "display_name": item.display_name,
        "checksum": item.checksum,
        "scan_id": item.scan_id,
        "status": item.status,
        "error_message": item.error_message,
        "created_at": iso_utc(item.created_at),
    }


def serialize_ingestion_run(run: IngestionRun, *, include_items: bool = False) -> dict:
    payload = {
        "id": run.id,
        "mode": run.mode,
        "date_from": iso_utc(run.date_from),
        "date_to": iso_utc(run.date_to),
        "status": run.status,
        "started_at": iso_utc(run.started_at),
        "finished_at": iso_utc(run.finished_at),
        "requested_by": run.requested_by,
        "total_items": run.total_items,
        "imported_scans": run.imported_scans,
        "skipped_scans": run.skipped_scans,
        "failed_scans": run.failed_scans,
        "findings_seen": run.findings_seen,
        "new_findings": run.new_findings,
        "resolved_findings": run.resolved_findings,
        "error_message": run.error_message,
        "retry_of_run_id": run.retry_of_run_id,
    }
    if include_items:
        payload["items"] = [serialize_ingestion_item(item) for item in run.items]
    return payload


def serialize_audit(log: AuditLog) -> dict:
    return {
        "id": log.id,
        "created_at": iso_utc(log.created_at),
        "actor_username": log.actor_username,
        "actor_user_id": log.actor_user_id,
        "action": log.action,
        "entity_type": log.entity_type,
        "entity_id": log.entity_id,
        "details": log.details,
        "ip_address": log.ip_address,
        "user_agent": log.user_agent,
    }
