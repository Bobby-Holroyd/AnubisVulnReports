"""CISA Known Exploited Vulnerabilities (KEV) catalog sync.

KEV is an exploitation indicator only. Membership never sets the
mortgage-broker threat flag — that requires a curated watchlist match.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .models import KevEntry, Vulnerability
from .utils import normalize_cve, parse_date, utcnow


class KevError(RuntimeError):
    pass


@dataclass
class KevSyncStats:
    catalog_version: str | None
    entries: int
    matched_vulnerabilities: int
    checked_at: datetime


def _parse_date(value: Any) -> date | None:
    try:
        return parse_date(value) if value else None
    except ValueError:
        return None


def apply_kev_catalog(session: Session, payload: dict[str, Any], *, now: datetime | None = None) -> KevSyncStats:
    now = now or utcnow()
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise KevError("KEV catalog is missing the vulnerabilities list")

    catalog: dict[str, dict[str, Any]] = {}
    for raw in payload["vulnerabilities"]:
        if not isinstance(raw, dict):
            continue
        cve = normalize_cve(raw.get("cveID"))
        if not cve:
            continue
        catalog[cve] = {
            "cve": cve,
            "vendor_project": raw.get("vendorProject"),
            "product": raw.get("product"),
            "vulnerability_name": raw.get("vulnerabilityName"),
            "date_added": _parse_date(raw.get("dateAdded")),
            "short_description": raw.get("shortDescription"),
            "required_action": raw.get("requiredAction"),
            "due_date": _parse_date(raw.get("dueDate")),
            "known_ransomware_use": raw.get("knownRansomwareCampaignUse"),
            "notes": raw.get("notes"),
        }

    session.execute(delete(KevEntry))
    for entry in catalog.values():
        session.add(KevEntry(**entry, synced_at=now))
    session.flush()

    matched = 0
    for vuln in session.scalars(select(Vulnerability)).all():
        cve = normalize_cve(vuln.cve)
        entry = catalog.get(cve or "")
        if entry:
            vuln.kev = True
            vuln.kev_date_added = entry["date_added"]
            vuln.kev_ransomware = entry["known_ransomware_use"]
            vuln.kev_synced_at = now
            matched += 1
        else:
            vuln.kev = False
            vuln.kev_date_added = None
            vuln.kev_ransomware = None
            vuln.kev_synced_at = now
    session.flush()
    return KevSyncStats(
        catalog_version=str(payload.get("catalogVersion")) if payload.get("catalogVersion") else None,
        entries=len(catalog),
        matched_vulnerabilities=matched,
        checked_at=now,
    )


def load_kev_snapshot(session: Session, path: Path, *, now: datetime | None = None) -> KevSyncStats:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise KevError(f"KEV snapshot not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise KevError(f"KEV snapshot is not valid JSON: {exc}") from exc
    return apply_kev_catalog(session, payload, now=now)


def sync_kev_from_url(
    session: Session,
    url: str,
    *,
    timeout: float = 30.0,
    transport: httpx.BaseTransport | None = None,
    now: datetime | None = None,
) -> KevSyncStats:
    try:
        with httpx.Client(timeout=timeout, transport=transport, headers={"User-Agent": "Anubis/1.0"}) as client:
            response = client.get(url)
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise KevError(f"Unable to fetch KEV catalog: {exc}") from exc
    if not isinstance(payload, dict):
        raise KevError("KEV catalog response was not a JSON object")
    return apply_kev_catalog(session, payload, now=now)
