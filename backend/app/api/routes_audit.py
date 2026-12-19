"""Append-only audit log viewing endpoint (admin only)."""
from __future__ import annotations

import math
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..deps import AuthContext, get_db, require_admin
from ..models import AuditLog
from ..serializers import serialize_audit

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def list_audit(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    action: Optional[str] = Query(None, description="Optional action prefix filter"),
    context: AuthContext = Depends(require_admin),
    session: Session = Depends(get_db),
):
    conditions = []
    if action and action.strip():
        conditions.append(AuditLog.action.like(f"{action.strip()}%"))
    total = int(session.scalar(select(func.count(AuditLog.id)).where(*conditions)) or 0)
    logs = session.scalars(
        select(AuditLog).where(*conditions).order_by(AuditLog.id.desc())
        .limit(page_size).offset((page - 1) * page_size)
    ).all()
    return {
        "items": [serialize_audit(log) for log in logs],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, math.ceil(total / page_size)) if total else 1,
    }
