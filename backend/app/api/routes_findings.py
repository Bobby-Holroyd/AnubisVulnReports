"""Finding listing, detail, risk acceptance and CSV export endpoints."""
from __future__ import annotations

import dataclasses
import math
from datetime import date, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from ..acceptance import AcceptanceError, accept_finding, revoke_finding_acceptance
from ..audit import write_audit
from ..deps import AuthContext, get_db, require_admin_csrf, require_auth
from ..exporting import build_findings_csv
from ..metrics import (
    FindingFilters,
    count_findings,
    get_visible_finding,
    query_findings,
    sync_acceptance_states,
)
from ..schemas import AcceptanceRequest
from ..serializers import serialize_finding
from ..utils import iso_utc, utcnow
from .filter_params import finding_filters

router = APIRouter(prefix="/api/findings", tags=["findings"])


@router.get("")
def list_findings(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    context: AuthContext = Depends(require_auth),
    filters: FindingFilters = Depends(finding_filters),
    session: Session = Depends(get_db),
):
    now = utcnow()
    if sync_acceptance_states(session, now=now):
        session.commit()
    total = count_findings(session, context.user, filters)
    items = query_findings(
        session, context.user, filters,
        limit=page_size, offset=(page - 1) * page_size,
    )
    pages = max(1, math.ceil(total / page_size)) if total else 1
    return {
        "items": [serialize_finding(item, now=now) for item in items],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


@router.get("/export.csv")
def export_findings_csv(
    request: Request,
    context: AuthContext = Depends(require_auth),
    filters: FindingFilters = Depends(finding_filters),
    session: Session = Depends(get_db),
):
    now = utcnow()
    if sync_acceptance_states(session, now=now):
        session.commit()
    findings = query_findings(session, context.user, filters)
    data = build_findings_csv(findings, now=now)
    write_audit(
        session,
        "findings.csv_exported",
        actor=context.user,
        entity_type="findings",
        details={
            "row_count": len(findings),
            "filters": {
                key: (iso_utc(value) if isinstance(value, (date, datetime)) else value)
                for key, value in dataclasses.asdict(filters).items()
            },
        },
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    session.commit()
    filename = f"anubis-findings-{now.strftime('%Y%m%d-%H%M%S')}.csv"
    return Response(
        content=data,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition",
            "Cache-Control": "no-store",
        },
    )


@router.get("/{finding_id}")
def get_finding(
    finding_id: int,
    context: AuthContext = Depends(require_auth),
    session: Session = Depends(get_db),
):
    now = utcnow()
    if sync_acceptance_states(session, now=now):
        session.commit()
    finding = get_visible_finding(session, context.user, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return serialize_finding(finding, now=now)


@router.post("/{finding_id}/accept")
def accept_finding_endpoint(
    finding_id: int,
    payload: AcceptanceRequest,
    request: Request,
    context: AuthContext = Depends(require_admin_csrf),
    session: Session = Depends(get_db),
):
    finding = get_visible_finding(session, context.user, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    now = utcnow()
    try:
        accept_finding(
            session, finding, context.user,
            reason=payload.reason,
            owner=payload.owner,
            expires_on=payload.expires_on,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            now=now,
        )
        session.commit()
    except AcceptanceError as exc:
        session.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    session.expire_all()
    refreshed = get_visible_finding(session, context.user, finding_id)
    return serialize_finding(refreshed, now=now)


@router.post("/{finding_id}/acceptance/revoke")
def revoke_finding_acceptance_endpoint(
    finding_id: int,
    request: Request,
    context: AuthContext = Depends(require_admin_csrf),
    session: Session = Depends(get_db),
):
    finding = get_visible_finding(session, context.user, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    now = utcnow()
    try:
        revoke_finding_acceptance(
            session, finding, context.user,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            now=now,
        )
        session.commit()
    except AcceptanceError as exc:
        session.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    session.expire_all()
    refreshed = get_visible_finding(session, context.user, finding_id)
    return serialize_finding(refreshed, now=now)
