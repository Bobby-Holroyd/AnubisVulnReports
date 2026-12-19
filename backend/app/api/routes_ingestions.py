"""Report ingestion endpoints (admin only)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..audit import write_audit
from ..deps import AuthContext, get_db, get_settings, require_admin, require_admin_csrf
from ..config import Settings
from ..ingestion import (
    MODE_EXISTING_DATA,
    MODE_NESSUS_API,
    retry_ingestion_run,
    run_existing_data_ingestion,
    run_nessus_ingestion,
    validate_date_range,
)
from ..models import IngestionRun
from ..schemas import IngestionRequest
from ..serializers import serialize_ingestion_run

router = APIRouter(prefix="/api/ingestions", tags=["ingestions"])


def _load_run(session: Session, run_id: int) -> IngestionRun | None:
    stmt = select(IngestionRun).options(selectinload(IngestionRun.items)).where(IngestionRun.id == run_id)
    return session.scalars(stmt).unique().one_or_none()


@router.get("")
def list_ingestions(
    limit: int = Query(50, ge=1, le=200),
    context: AuthContext = Depends(require_admin),
    session: Session = Depends(get_db),
):
    runs = session.scalars(
        select(IngestionRun).order_by(IngestionRun.started_at.desc(), IngestionRun.id.desc()).limit(limit)
    ).all()
    return {"items": [serialize_ingestion_run(run) for run in runs]}


@router.get("/{run_id}")
def get_ingestion(
    run_id: int,
    context: AuthContext = Depends(require_admin),
    session: Session = Depends(get_db),
):
    run = _load_run(session, run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion run not found")
    return serialize_ingestion_run(run, include_items=True)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_ingestion(
    payload: IngestionRequest,
    request: Request,
    context: AuthContext = Depends(require_admin_csrf),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    try:
        date_from, date_to = validate_date_range(payload.date_from, payload.date_to)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if payload.mode == MODE_NESSUS_API and (date_from is None or date_to is None):
        raise HTTPException(status_code=422, detail="A date range is required for Nessus API ingestion")

    if payload.mode == MODE_NESSUS_API:
        run = run_nessus_ingestion(
            session, settings, date_from=date_from, date_to=date_to,  # type: ignore[arg-type]
            requested_by=context.user.username,
        )
    else:
        run = run_existing_data_ingestion(
            session, settings, date_from=date_from, date_to=date_to,
            requested_by=context.user.username,
        )
    write_audit(
        session,
        "ingestion.run",
        actor=context.user,
        entity_type="ingestion_run",
        entity_id=run.id,
        details={
            "mode": run.mode,
            "status": run.status,
            "date_from": run.date_from,
            "date_to": run.date_to,
            "total_items": run.total_items,
            "imported_scans": run.imported_scans,
            "skipped_scans": run.skipped_scans,
            "failed_scans": run.failed_scans,
            "new_findings": run.new_findings,
            "resolved_findings": run.resolved_findings,
        },
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    session.commit()
    run_id = run.id
    session.expire_all()
    loaded = _load_run(session, run_id)
    return serialize_ingestion_run(loaded, include_items=True)  # type: ignore[arg-type]


@router.post("/{run_id}/retry", status_code=status.HTTP_201_CREATED)
def retry_ingestion(
    run_id: int,
    request: Request,
    context: AuthContext = Depends(require_admin_csrf),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    original = _load_run(session, run_id)
    if original is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion run not found")
    if original.failed_scans == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Run has no failed items to retry")
    try:
        new_run = retry_ingestion_run(
            session, settings, original, requested_by=context.user.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    write_audit(
        session,
        "ingestion.retry",
        actor=context.user,
        entity_type="ingestion_run",
        entity_id=new_run.id,
        details={
            "retry_of_run_id": original.id,
            "mode": new_run.mode,
            "status": new_run.status,
            "failed_scans": new_run.failed_scans,
        },
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    session.commit()
    new_id = new_run.id
    session.expire_all()
    loaded = _load_run(session, new_id)
    return serialize_ingestion_run(loaded, include_items=True)  # type: ignore[arg-type]
