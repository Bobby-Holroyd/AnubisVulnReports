"""Dashboard summary metrics endpoint."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..deps import AuthContext, get_db, require_auth
from ..metrics import FindingFilters, compute_summary
from ..utils import iso_utc, utcnow
from .filter_params import finding_filters

router = APIRouter(prefix="/api/metrics", tags=["metrics"])


@router.get("/summary")
def metrics_summary(
    context: AuthContext = Depends(require_auth),
    filters: FindingFilters = Depends(finding_filters),
    session: Session = Depends(get_db),
):
    now = utcnow()
    summary = compute_summary(session, context.user, filters, now=now)
    session.commit()
    summary["generated_at"] = iso_utc(now)
    return summary
