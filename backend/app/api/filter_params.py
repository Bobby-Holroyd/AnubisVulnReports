"""Shared query-parameter parsing for dashboard/finding filters."""
from __future__ import annotations

from datetime import date
from typing import Optional

from fastapi import Query

from ..metrics import FindingFilters, parse_csv_values


def finding_filters(
    date_from: Optional[date] = Query(None),
    date_to: Optional[date] = Query(None),
    department: Optional[str] = Query(None, description="Comma-separated departments"),
    environment: Optional[str] = Query(None, description="Comma-separated environments"),
    vpr_band: Optional[str] = Query(None, description="Comma-separated VPR bands"),
    cvss_min: Optional[float] = Query(None, ge=0.0, le=10.0),
    cvss_max: Optional[float] = Query(None, ge=0.0, le=10.0),
    patch_status: Optional[str] = Query(None, description="Comma-separated patch statuses"),
    threat_flag: Optional[bool] = Query(None),
    kev: Optional[bool] = Query(None),
    status: Optional[str] = Query(None, description="Comma-separated finding statuses"),
    q: Optional[str] = Query(None, max_length=200),
    asset_id: Optional[int] = Query(None),
) -> FindingFilters:
    return FindingFilters(
        date_from=date_from,
        date_to=date_to,
        departments=parse_csv_values(department),
        environments=parse_csv_values(environment),
        vpr_bands=parse_csv_values(vpr_band),
        cvss_min=cvss_min,
        cvss_max=cvss_max,
        patch_statuses=parse_csv_values(patch_status),
        threat_flag=threat_flag,
        kev=kev,
        statuses=parse_csv_values(status),
        q=q.strip() if q and q.strip() else None,
        asset_id=asset_id,
    )
