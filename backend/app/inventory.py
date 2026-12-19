"""Central-inventory CSV import and the deterministic 120-asset PoC seed."""
from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import (
    DEPARTMENTS,
    ENVIRONMENTS,
    Asset,
    Tag,
)
from .utils import utcnow

INVENTORY_COLUMNS = [
    "hostname",
    "ip_address",
    "os_family",
    "os_name",
    "os_version",
    "department",
    "environment",
    "classification_source",
    "inventory_source",
]

# Per department (20 assets): 14 Windows 11, 3 Windows 10, 3 Windows Server.
_WIN11_VERSIONS = ["23H2"] * 5 + ["24H2"] * 5 + ["25H2"] * 4
_WIN10_VERSIONS = ["21H2", "22H2", "22H2"]
_SERVER_VERSIONS = ["2019", "2022", "2025"]

# 12 Production, 5 Staging, 3 Development, deliberately mixed across OS versions.
_ENV_PATTERN = [
    "Production", "Production", "Staging", "Production", "Development",
    "Production", "Production", "Staging", "Production", "Production",
    "Development", "Production", "Staging", "Production", "Production",
    "Staging", "Development", "Production", "Production", "Staging",
]


def tag_slug(tag_type: str, name: str) -> str:
    return f"{tag_type}:{name}"


def poc_inventory_rows() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for dept_index, dept in enumerate(DEPARTMENTS):
        dept_slug = dept.lower()
        entries: list[tuple[str, str, str]] = []
        for version in _WIN11_VERSIONS:
            entries.append(("Windows", "Windows 11", version))
        for version in _WIN10_VERSIONS:
            entries.append(("Windows", "Windows 10", version))
        for version in _SERVER_VERSIONS:
            entries.append(("Windows", "Windows Server", version))
        counters: dict[tuple[str, str], int] = {}
        for index, (family, os_name, os_version) in enumerate(entries):
            prefix = {
                "Windows 11": "win11",
                "Windows 10": "win10",
                "Windows Server": "srv",
            }[os_name]
            counters[(prefix, os_version)] = counters.get((prefix, os_version), 0) + 1
            seq = counters[(prefix, os_version)]
            hostname = f"{dept_slug}-{prefix}-{os_version.lower()}-{seq:02d}"
            ip_address = f"10.{20 + dept_index}.{index + 1}.{seq}"
            rows.append({
                "hostname": hostname,
                "ip_address": ip_address,
                "os_family": family,
                "os_name": os_name,
                "os_version": os_version,
                "department": dept,
                "environment": _ENV_PATTERN[index],
                "classification_source": "poc_seed_inventory",
                "inventory_source": "central_inventory_csv",
            })
    return rows


def write_inventory_csv(path: Path, rows: Iterable[dict[str, str]] | None = None) -> int:
    rows = list(rows if rows is not None else poc_inventory_rows())
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=INVENTORY_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def ensure_tag(session: Session, tag_type: str, name: str) -> Tag:
    slug = tag_slug(tag_type, name)
    tag = session.scalar(select(Tag).where(Tag.slug == slug))
    if tag is None:
        tag = Tag(slug=slug, tag_type=tag_type, name=name)
        session.add(tag)
        session.flush()
    return tag


def ensure_standard_tags(session: Session) -> dict[str, Tag]:
    tags: dict[str, Tag] = {}
    for dept in DEPARTMENTS:
        tags[tag_slug("dept", dept)] = ensure_tag(session, "dept", dept)
    for env in ENVIRONMENTS:
        tags[tag_slug("env", env)] = ensure_tag(session, "env", env)
    return tags


@dataclass
class InventoryImportResult:
    total_rows: int = 0
    created: int = 0
    updated: int = 0
    classified: int = 0
    unclassified: int = 0
    tag_changes: int = 0


def import_inventory_csv(
    session: Session,
    csv_path: Path,
    *,
    inventory_source_default: str = "central_inventory_csv",
) -> InventoryImportResult:
    """Import/update assets from the central inventory CSV.

    Blank department or environment produces an unclassified asset (visible in
    the exception queue); unknown non-blank values are rejected.
    """
    result = InventoryImportResult()
    tags = ensure_standard_tags(session)
    now = utcnow()

    with Path(csv_path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError("Inventory CSV has no header row")
        missing = {"hostname", "ip_address", "os_family", "os_name", "os_version", "department", "environment"} - set(reader.fieldnames)
        if missing:
            raise ValueError(f"Inventory CSV missing required columns: {', '.join(sorted(missing))}")
        for line_number, raw in enumerate(reader, start=2):
            row = {key: (value.strip() if isinstance(value, str) else value) for key, value in raw.items()}
            hostname = (row.get("hostname") or "").strip()
            if not hostname:
                raise ValueError(f"Row {line_number}: hostname is required")
            department = (row.get("department") or "").strip()
            environment = (row.get("environment") or "").strip()
            if department and department not in DEPARTMENTS:
                raise ValueError(f"Row {line_number}: unknown department '{department}'")
            if environment and environment not in ENVIRONMENTS:
                raise ValueError(f"Row {line_number}: unknown environment '{environment}'")

            desired_tags: list[Tag] = []
            classified = bool(department and environment)
            if department:
                desired_tags.append(tags[tag_slug("dept", department)])
            if environment:
                desired_tags.append(tags[tag_slug("env", environment)])

            asset = session.scalar(select(Asset).where(Asset.hostname == hostname))
            created = asset is None
            if asset is None:
                asset = Asset(
                    hostname=hostname,
                    created_at=now,
                    updated_at=now,
                )
                session.add(asset)
                session.flush()
            old_tag_slugs = sorted(tag.slug for tag in asset.tags)
            new_tag_slugs = sorted(tag.slug for tag in desired_tags)
            if old_tag_slugs != new_tag_slugs:
                result.tag_changes += 1
                asset.tags = desired_tags
            asset.ip_address = (row.get("ip_address") or "").strip() or None
            asset.os_family = (row.get("os_family") or "Windows").strip() or "Windows"
            asset.os_name = (row.get("os_name") or "Windows").strip() or "Windows"
            asset.os_version = (row.get("os_version") or "").strip()
            asset.inventory_source = (row.get("inventory_source") or inventory_source_default).strip() or inventory_source_default
            if classified:
                asset.classification_source = (row.get("classification_source") or "central_inventory").strip() or "central_inventory"
                asset.classified_at = now
            else:
                asset.classification_source = "unclassified"
                asset.classified_at = None
            asset.updated_at = now
            result.total_rows += 1
            if created:
                result.created += 1
            else:
                result.updated += 1
            if classified:
                result.classified += 1
            else:
                result.unclassified += 1
    session.flush()
    return result
