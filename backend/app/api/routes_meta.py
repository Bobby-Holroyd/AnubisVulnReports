"""Health, metadata and vocabulary endpoints."""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ..config import Settings
from ..deps import AuthContext, get_db, get_settings, require_auth
from ..models import KevEntry, ThreatActor, ThreatCveMapping, ThreatTargetingEvidence
from ..threat_intel import WatchlistError, load_watchlist_file
from ..utils import iso_utc, utcnow
from ..vpr import VPR_BANDS
from ..models import DEPARTMENTS, ENVIRONMENTS, PATCH_STATUSES

router = APIRouter(prefix="/api", tags=["meta"])

APP_VERSION = "1.0.0"


@router.get("/health")
def health(request: Request, session: Session = Depends(get_db)):
    try:
        session.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(status_code=503, content={"status": "error", "app": "Anubis", "database": "unavailable"})
    return {
        "status": "ok",
        "app": "Anubis",
        "version": APP_VERSION,
        "database": "ok",
        "time": iso_utc(utcnow()),
    }


@router.get("/meta")
def meta(
    context: AuthContext = Depends(require_auth),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
):
    watchlist_info = None
    if settings.watchlist_path.exists():
        try:
            normalized = load_watchlist_file(settings.watchlist_path)
            next_review = normalized.get("next_review_due")
            watchlist_info = {
                "version": normalized["version"],
                "updated_at": normalized["updated_at"].isoformat(),
                "next_review_due": next_review.isoformat() if next_review else None,
                "review_overdue": bool(next_review and date.today() > next_review),
                "actors_in_file": len(normalized["actors"]),
                "mappings_in_file": normalized["mapping_total"],
            }
        except WatchlistError as exc:
            watchlist_info = {"error": str(exc)}

    kev_count = int(session.scalar(select(func.count(KevEntry.cve))) or 0)
    kev_synced_at = session.scalar(select(func.max(KevEntry.synced_at)))
    actor_count = int(session.scalar(select(func.count(ThreatActor.id))) or 0)
    mapping_count = int(session.scalar(select(func.count(ThreatCveMapping.id))) or 0)
    evidence_count = int(session.scalar(select(func.count(ThreatTargetingEvidence.id))) or 0)
    return {
        "app_name": "Anubis",
        "version": APP_VERSION,
        "departments": list(DEPARTMENTS),
        "environments": list(ENVIRONMENTS),
        "vpr_bands": list(VPR_BANDS),
        "patch_statuses": list(PATCH_STATUSES),
        "intel": {
            "watchlist": watchlist_info,
            "actors_loaded": actor_count,
            "mappings_loaded": mapping_count,
            "evidence_loaded": evidence_count,
            "kev_entries": kev_count,
            "kev_synced_at": iso_utc(kev_synced_at),
        },
        "capabilities": {
            "acceptance_workflow": context.user.role == "admin",
            "reports": context.user.role == "admin",
            "audit_log": context.user.role == "admin",
        },
    }


@router.get("/threat-watchlist")
def threat_watchlist(
    context: AuthContext = Depends(require_auth),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
):
    """Curated watchlist with citations, available to any authenticated user."""
    file_info = None
    if settings.watchlist_path.exists():
        try:
            file_info = load_watchlist_file(settings.watchlist_path)
        except WatchlistError:
            file_info = None
    actors = session.scalars(select(ThreatActor).order_by(ThreatActor.name)).all()
    items = []
    flagged_cves: set[str] = set()
    for actor in actors:
        mappings = []
        for mapping in actor.cve_mappings:
            flagged_cves.add(mapping.cve)
            mappings.append({
                "cve": mapping.cve,
                "title": mapping.title,
                "source_name": mapping.source_name,
                "source_url": mapping.source_url,
                "published_date": mapping.published_date.isoformat() if mapping.published_date else None,
                "retrieved_at": mapping.retrieved_at.isoformat() if mapping.retrieved_at else None,
                "confidence": mapping.confidence,
            })
        items.append({
            "key": actor.actor_key,
            "name": actor.name,
            "actor_type": actor.actor_type,
            "confidence": actor.confidence,
            "aliases": actor.aliases or [],
            "summary": actor.summary,
            "targeting_evidence": [
                {
                    "title": ev.title,
                    "source_name": ev.source_name,
                    "source_url": ev.source_url,
                    "published_date": ev.published_date.isoformat() if ev.published_date else None,
                    "retrieved_at": ev.retrieved_at.isoformat() if ev.retrieved_at else None,
                    "excerpt": ev.excerpt,
                }
                for ev in actor.targeting_evidence
            ],
            "cve_mappings": sorted(mappings, key=lambda item: item["cve"]),
        })
    return {
        "name": "Anubis Mortgage Threat Watchlist",
        "sector": file_info["sector"] if file_info else "Mortgage brokers and mortgage lending",
        "version": file_info["version"] if file_info else None,
        "updated_at": file_info["updated_at"].isoformat() if file_info else None,
        "next_review_due": file_info["next_review_due"].isoformat() if file_info and file_info.get("next_review_due") else None,
        "review_overdue": bool(file_info and file_info.get("next_review_due") and date.today() > file_info["next_review_due"]),
        "actor_count": len(items),
        "mapping_count": sum(len(item["cve_mappings"]) for item in items),
        "flagged_cves": sorted(flagged_cves),
        "actors": items,
        "notes": [
            "A mortgage-broker threat flag requires a match in this curated, cited watchlist.",
            "CISA KEV membership is tracked separately and never sets the mortgage-broker flag by itself.",
            "Mappings list the actor, source URL, publication date and retrieval date; review at least every 30 days.",
        ],
    }
