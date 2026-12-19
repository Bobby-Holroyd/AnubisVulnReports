"""Anubis Mortgage Threat Watchlist loading and matching.

The watchlist is deliberately curated and cited. CISA KEV is tracked
separately and never sets the mortgage-broker threat flag by itself.

Every targeting evidence record and every CVE mapping must carry a public
http(s) source URL and a retrieval date so a reviewer can reproduce it.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import ThreatActor, ThreatCveMapping, ThreatTargetingEvidence, Vulnerability
from .utils import normalize_cve, parse_date, utcnow

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


class WatchlistError(ValueError):
    pass


@dataclass
class WatchlistStats:
    version: str
    updated_at: date
    next_review_due: date | None
    actor_count: int
    mapping_count: int
    flagged_vulnerabilities: int
    review_overdue: bool = False


def _require_url(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.startswith(("http://", "https://")):
        raise WatchlistError(f"{context}: a public http(s) source_url is required")
    return value


def _require_text(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise WatchlistError(f"{context}: non-empty text is required")
    return value.strip()


def _optional_date(value: Any, context: str) -> date | None:
    if value in (None, ""):
        return None
    try:
        return parse_date(value)
    except (TypeError, ValueError) as exc:
        raise WatchlistError(f"{context}: expected YYYY-MM-DD date, got {value!r}") from exc


def validate_watchlist(payload: Any, *, today: date | None = None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise WatchlistError("Watchlist must be a JSON object")
    version = _require_text(payload.get("version"), "version")
    updated_at = _optional_date(payload.get("updated_at"), "updated_at")
    if updated_at is None:
        raise WatchlistError("updated_at is required (YYYY-MM-DD)")
    default_retrieved = _optional_date(payload.get("retrieved_at"), "retrieved_at") or updated_at
    next_review = _optional_date(payload.get("next_review_due"), "next_review_due")
    actors = payload.get("actors")
    if not isinstance(actors, list) or not actors:
        raise WatchlistError("At least one threat actor/campaign profile is required")

    seen_keys: set[str] = set()
    mapping_total = 0
    normalized_actors: list[dict[str, Any]] = []
    for index, actor in enumerate(actors):
        prefix = f"actors[{index}]"
        if not isinstance(actor, dict):
            raise WatchlistError(f"{prefix}: must be an object")
        key = _require_text(actor.get("key"), f"{prefix}.key").lower()
        if key in seen_keys:
            raise WatchlistError(f"Duplicate actor key: {key}")
        seen_keys.add(key)
        evidence_raw = actor.get("targeting_evidence")
        if not isinstance(evidence_raw, list) or not evidence_raw:
            raise WatchlistError(f"{prefix}: at least one targeting evidence source is required")
        evidence: list[dict[str, Any]] = []
        for ev_index, ev in enumerate(evidence_raw):
            ev_prefix = f"{prefix}.targeting_evidence[{ev_index}]"
            if not isinstance(ev, dict):
                raise WatchlistError(f"{ev_prefix}: must be an object")
            published_date = _optional_date(ev.get("published_date"), f"{ev_prefix}.published_date")
            retrieved_at = _optional_date(ev.get("retrieved_at"), f"{ev_prefix}.retrieved_at") or default_retrieved
            evidence.append({
                "title": _require_text(ev.get("title"), f"{ev_prefix}.title"),
                "source_name": _require_text(ev.get("source_name"), f"{ev_prefix}.source_name"),
                "source_url": _require_url(ev.get("source_url"), ev_prefix),
                "published_date": published_date,
                "retrieved_at": retrieved_at,
                "excerpt": (ev.get("excerpt") or "").strip() or None,
            })
        mappings_raw = actor.get("cve_mappings") or []
        if not isinstance(mappings_raw, list):
            raise WatchlistError(f"{prefix}.cve_mappings must be a list")
        mappings: list[dict[str, Any]] = []
        seen_cves: set[str] = set()
        for map_index, mapping in enumerate(mappings_raw):
            map_prefix = f"{prefix}.cve_mappings[{map_index}]"
            if not isinstance(mapping, dict):
                raise WatchlistError(f"{map_prefix}: must be an object")
            cve = normalize_cve(mapping.get("cve"))
            if not cve or not CVE_RE.fullmatch(cve):
                raise WatchlistError(f"{map_prefix}: valid CVE id is required")
            if cve in seen_cves:
                continue
            seen_cves.add(cve)
            mappings.append({
                "cve": cve,
                "title": _require_text(mapping.get("title"), f"{map_prefix}.title"),
                "source_name": _require_text(mapping.get("source_name"), f"{map_prefix}.source_name"),
                "source_url": _require_url(mapping.get("source_url"), map_prefix),
                "published_date": _optional_date(mapping.get("published_date"), f"{map_prefix}.published_date"),
                "retrieved_at": _optional_date(mapping.get("retrieved_at"), f"{map_prefix}.retrieved_at") or default_retrieved,
                "confidence": (mapping.get("confidence") or actor.get("confidence") or "medium").strip().lower(),
            })
            mapping_total += 1
        aliases = actor.get("aliases") or []
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise WatchlistError(f"{prefix}.aliases must be a list of strings")
        normalized_actors.append({
            "key": key,
            "name": _require_text(actor.get("name"), f"{prefix}.name"),
            "actor_type": _require_text(actor.get("actor_type") or "ransomware", f"{prefix}.actor_type"),
            "summary": (actor.get("summary") or "").strip(),
            "confidence": (actor.get("confidence") or "medium").strip().lower(),
            "aliases": aliases,
            "targeting_evidence": evidence,
            "cve_mappings": mappings,
        })

    return {
        "version": version,
        "updated_at": updated_at,
        "retrieved_at": default_retrieved,
        "next_review_due": next_review,
        "sector": (payload.get("sector") or "Mortgage brokers and mortgage lending").strip(),
        "actors": normalized_actors,
        "mapping_total": mapping_total,
    }


def load_watchlist_file(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise WatchlistError(f"Watchlist file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise WatchlistError(f"Watchlist must be valid JSON: {exc}") from exc
    return validate_watchlist(payload)


def _iso(value: date | None) -> str | None:
    return value.isoformat() if value else None


def apply_watchlist(session: Session, normalized: dict[str, Any], *, now: datetime | None = None) -> WatchlistStats:
    now = now or utcnow()
    # Replace the actor set atomically with the watchlist version.
    for existing in session.scalars(select(ThreatActor)).all():
        session.delete(existing)
    session.flush()

    cve_details: dict[str, list[dict[str, Any]]] = {}
    for actor_data in normalized["actors"]:
        actor = ThreatActor(
            actor_key=actor_data["key"],
            name=actor_data["name"],
            actor_type=actor_data["actor_type"],
            summary=actor_data["summary"],
            confidence=actor_data["confidence"],
            aliases=actor_data["aliases"],
            created_at=now,
            updated_at=now,
        )
        session.add(actor)
        session.flush()
        targeting_sources: list[dict[str, Any]] = []
        for ev in actor_data["targeting_evidence"]:
            session.add(ThreatTargetingEvidence(
                actor_id=actor.id,
                title=ev["title"],
                source_name=ev["source_name"],
                source_url=ev["source_url"],
                published_date=ev["published_date"],
                retrieved_at=ev["retrieved_at"],
                excerpt=ev["excerpt"],
            ))
            targeting_sources.append({
                "title": ev["title"],
                "source_name": ev["source_name"],
                "source_url": ev["source_url"],
                "published_date": _iso(ev["published_date"]),
                "retrieved_at": _iso(ev["retrieved_at"]),
            })
        for mapping in actor_data["cve_mappings"]:
            session.add(ThreatCveMapping(
                actor_id=actor.id,
                cve=mapping["cve"],
                title=mapping["title"],
                source_name=mapping["source_name"],
                source_url=mapping["source_url"],
                published_date=mapping["published_date"],
                retrieved_at=mapping["retrieved_at"],
                confidence=mapping["confidence"],
            ))
            cve_details.setdefault(mapping["cve"], []).append({
                "actor_key": actor_data["key"],
                "actor_name": actor_data["name"],
                "actor_type": actor_data["actor_type"],
                "confidence": mapping["confidence"],
                "mapping_title": mapping["title"],
                "source_name": mapping["source_name"],
                "source_url": mapping["source_url"],
                "published_date": _iso(mapping["published_date"]),
                "retrieved_at": _iso(mapping["retrieved_at"]),
                "targeting_evidence": targeting_sources,
            })

    as_of: date = normalized["updated_at"]
    flagged = 0
    for vuln in session.scalars(select(Vulnerability)).all():
        details = cve_details.get(vuln.cve or "", [])
        vuln.threat_flag = bool(details)
        vuln.threat_as_of = as_of
        vuln.threat_details = details or None
        if details:
            flagged += 1
    session.flush()

    next_review = normalized.get("next_review_due")
    return WatchlistStats(
        version=normalized["version"],
        updated_at=as_of,
        next_review_due=next_review,
        actor_count=len(normalized["actors"]),
        mapping_count=normalized["mapping_total"],
        flagged_vulnerabilities=flagged,
        review_overdue=bool(next_review and now.date() > next_review),
    )


def sync_watchlist(session: Session, path: Path, *, now: datetime | None = None) -> WatchlistStats:
    return apply_watchlist(session, load_watchlist_file(path), now=now)


def recompute_threat_flags(session: Session) -> int:
    """Rebuild vulnerability flags from persisted actors/mappings (e.g. after re-ingest)."""
    actors = session.scalars(select(ThreatActor)).all()
    if not actors:
        return 0
    cve_details: dict[str, list[dict[str, Any]]] = {}
    for actor in actors:
        targeting = [
            {
                "title": ev.title,
                "source_name": ev.source_name,
                "source_url": ev.source_url,
                "published_date": _iso(ev.published_date),
                "retrieved_at": _iso(ev.retrieved_at),
            }
            for ev in actor.targeting_evidence
        ]
        for mapping in actor.cve_mappings:
            cve_details.setdefault(mapping.cve, []).append({
                "actor_key": actor.actor_key,
                "actor_name": actor.name,
                "actor_type": actor.actor_type,
                "confidence": mapping.confidence,
                "mapping_title": mapping.title,
                "source_name": mapping.source_name,
                "source_url": mapping.source_url,
                "published_date": _iso(mapping.published_date),
                "retrieved_at": _iso(mapping.retrieved_at),
                "targeting_evidence": targeting,
            })
    flagged = 0
    newest_actor_update = max((a.updated_at for a in actors), default=None)
    fallback_as_of = newest_actor_update.date() if newest_actor_update else None
    for vuln in session.scalars(select(Vulnerability)).all():
        details = cve_details.get(vuln.cve or "", [])
        vuln.threat_flag = bool(details)
        # Preserve the watchlist as-of date written by apply_watchlist so
        # unmatched CVEs can honestly say "not matched as of <date>". Newly
        # seen vulnerabilities fall back to the actor sync date.
        if vuln.threat_as_of is None:
            vuln.threat_as_of = fallback_as_of
        if details:
            flagged += 1
        vuln.threat_details = details or None
    session.flush()
    return flagged
