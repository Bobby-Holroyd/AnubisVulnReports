"""Tag-scoped asset inventory endpoints."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..deps import AuthContext, get_db, require_auth
from ..metrics import parse_csv_values
from ..models import Asset, Finding, Tag
from ..serializers import serialize_asset

router = APIRouter(prefix="/api/assets", tags=["assets"])


def _scoped_asset_query(user):
    stmt = select(Asset)
    if user.role == "admin":
        return stmt
    tag_ids = [tag.id for tag in user.tags]
    if not tag_ids:
        return stmt.where(False)
    return stmt.where(Asset.tags.any(Tag.id.in_(tag_ids)))


def _counts_by_asset(session: Session, asset_ids: list[int]) -> dict[int, dict[str, int]]:
    result: dict[int, dict[str, int]] = {}
    if not asset_ids:
        return result
    rows = session.execute(
        select(Finding.asset_id, Finding.status, func.count(Finding.id))
        .where(Finding.asset_id.in_(asset_ids))
        .group_by(Finding.asset_id, Finding.status)
    ).all()
    for asset_id, finding_status, count in rows:
        result.setdefault(asset_id, {"open": 0, "accepted": 0, "resolved": 0})[finding_status] = int(count)
    return result


@router.get("")
def list_assets(
    department: Optional[str] = Query(None, description="Comma-separated departments"),
    environment: Optional[str] = Query(None, description="Comma-separated environments"),
    q: Optional[str] = Query(None, max_length=200),
    context: AuthContext = Depends(require_auth),
    session: Session = Depends(get_db),
):
    stmt = _scoped_asset_query(context.user)
    departments = parse_csv_values(department)
    environments = parse_csv_values(environment)
    if departments:
        stmt = stmt.where(Asset.tags.any(Tag.slug.in_([f"dept:{name}" for name in departments])))
    if environments:
        stmt = stmt.where(Asset.tags.any(Tag.slug.in_([f"env:{name}" for name in environments])))
    if q and q.strip():
        needle = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(
            func.lower(Asset.hostname).like(needle),
            func.lower(Asset.ip_address).like(needle),
            func.lower(Asset.os_name).like(needle),
            func.lower(Asset.os_version).like(needle),
        ))
    assets = session.scalars(stmt.order_by(Asset.hostname)).unique().all()
    counts = _counts_by_asset(session, [asset.id for asset in assets])
    items = [
        serialize_asset(asset, counts=counts.get(asset.id, {"open": 0, "accepted": 0, "resolved": 0}))
        for asset in assets
    ]
    classified = sum(1 for item in items if item["classified"])
    return {
        "items": items,
        "total": len(items),
        "summary": {
            "total": len(items),
            "classified": classified,
            "unclassified": len(items) - classified,
        },
        "vocabulary": {
            "departments": sorted({tag.name for tag in session.scalars(select(Tag).where(Tag.tag_type == "dept")).all()}),
            "environments": sorted({tag.name for tag in session.scalars(select(Tag).where(Tag.tag_type == "env")).all()}),
        },
    }


@router.get("/{asset_id}")
def get_asset(
    asset_id: int,
    context: AuthContext = Depends(require_auth),
    session: Session = Depends(get_db),
):
    stmt = _scoped_asset_query(context.user).where(Asset.id == asset_id)
    asset = session.scalars(stmt).unique().one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    counts = _counts_by_asset(session, [asset.id]).get(asset.id, {"open": 0, "accepted": 0, "resolved": 0})
    return serialize_asset(asset, counts=counts)
