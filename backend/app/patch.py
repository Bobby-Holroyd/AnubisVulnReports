"""Vendor patch-availability enrichment.

The first adapter uses Microsoft's Security Update Guide (MSRC SUG v2.0) to
answer: does the vendor publish a security update for this CVE, and if so what
KB / advisory URL / fixed build applies? Absence of an advisory record is
reported as ``unknown`` — never as "no patch".
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import PATCH_STATUSES, Vulnerability
from .utils import iso_utc, normalize_cve, utcnow

MSRC_SOURCE_NAME = "Microsoft Security Update Guide (MSRC SUG v2.0)"


class PatchProviderError(RuntimeError):
    pass


@dataclass
class PatchLookupResult:
    status: str
    checked_at: datetime
    source: str = MSRC_SOURCE_NAME
    kb: str | None = None
    url: str | None = None
    details: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "kb": self.kb,
            "url": self.url,
            "source": self.source,
            "checked_at": iso_utc(self.checked_at),
            "details": self.details,
        }


@dataclass
class PatchSyncStats:
    candidates: int = 0
    checked: int = 0
    skipped: int = 0
    available: int = 0
    not_yet_available: int = 0
    unknown: int = 0
    errors: int = 0


class MsrcPatchProvider:
    def __init__(
        self,
        api_base: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self._client = httpx.Client(
            base_url=self.api_base,
            headers={"Accept": "application/json", "User-Agent": "Anubis/1.0"},
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "MsrcPatchProvider":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def _get(self, path: str, **kwargs) -> httpx.Response:
        try:
            return self._client.get(path, **kwargs)
        except httpx.HTTPError as exc:
            raise PatchProviderError(f"MSRC request failed: {exc}") from exc

    @staticmethod
    def _advisory_url(cve: str) -> str:
        return f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"

    def lookup(self, cve: str, *, now: datetime | None = None) -> PatchLookupResult:
        cve = normalize_cve(cve) or ""
        checked_at = now or utcnow()
        advisory_url = self._advisory_url(cve)

        vulnerability_response = self._get(f"/vulnerability/{cve}")
        if vulnerability_response.status_code == 404:
            return PatchLookupResult(
                status="unknown",
                checked_at=checked_at,
                url=advisory_url,
                details={"reason": "not_listed_in_msrc", "source_url": advisory_url},
            )
        if vulnerability_response.status_code >= 500:
            raise PatchProviderError(f"MSRC vulnerability lookup returned HTTP {vulnerability_response.status_code}")
        if vulnerability_response.status_code >= 400:
            raise PatchProviderError(f"MSRC vulnerability lookup returned HTTP {vulnerability_response.status_code}")
        try:
            vulnerability = vulnerability_response.json()
        except ValueError as exc:
            raise PatchProviderError("MSRC vulnerability response was not JSON") from exc

        affected_response = self._get("/affectedProduct", params={"$filter": f"cveNumber eq '{cve}'"})
        if affected_response.status_code >= 500:
            raise PatchProviderError(f"MSRC affectedProduct lookup returned HTTP {affected_response.status_code}")
        if affected_response.status_code >= 400:
            raise PatchProviderError(f"MSRC affectedProduct lookup returned HTTP {affected_response.status_code}")
        try:
            affected_payload = affected_response.json()
        except ValueError as exc:
            raise PatchProviderError("MSRC affectedProduct response was not JSON") from exc
        entries = affected_payload.get("value") if isinstance(affected_payload, dict) else None
        if not isinstance(entries, list):
            entries = []

        # Prefer Windows entries when present, but keep all Microsoft products as fallback.
        windows_entries = [
            entry for entry in entries
            if isinstance(entry, dict)
            and (
                "windows" in str(entry.get("productFamily") or "").lower()
                or str(entry.get("product") or "").lower().startswith("windows")
            )
        ]
        selected = windows_entries or [entry for entry in entries if isinstance(entry, dict)]

        all_articles: list[dict[str, Any]] = []
        concrete_articles: list[dict[str, Any]] = []
        seen_kbs: set[tuple[Any, Any, Any]] = set()
        products: list[str] = []
        for entry in selected:
            product_name = str(entry.get("product") or "").strip()
            if product_name and product_name not in products:
                products.append(product_name)
            for kb in entry.get("kbArticles") or []:
                if not isinstance(kb, dict):
                    continue
                key = (kb.get("articleName"), kb.get("fixedBuildNumber"), product_name)
                if key in seen_kbs:
                    continue
                seen_kbs.add(key)
                article_name = str(kb.get("articleName") or "").strip() or None
                article = {
                    "article_name": article_name,
                    "article_url": kb.get("articleUrl") or kb.get("downloadUrl"),
                    "fixed_build": kb.get("fixedBuildNumber"),
                    "product": product_name,
                    "base_product_name": entry.get("baseProductName"),
                    "severity": entry.get("severity"),
                    "base_score": entry.get("baseScore"),
                }
                all_articles.append(article)
                # Only a concrete security-update KB number proves a patch is
                # available. Generic links such as "Additional Information" or
                # "Release Notes" (even with a fixed build) do not.
                name_is_numeric = bool(article_name and article_name.isdigit() and len(article_name) >= 6)
                if name_is_numeric:
                    concrete_articles.append(article)

        issuing_cna = vulnerability.get("issuingCna") if isinstance(vulnerability, dict) else None
        first_entry = selected[0] if selected else {}
        details = {
            "source_url": advisory_url,
            "cve_title": vulnerability.get("cveTitle") if isinstance(vulnerability, dict) else None,
            "issuing_cna": issuing_cna,
            "release_date": vulnerability.get("releaseDate") if isinstance(vulnerability, dict) else None,
            "release_number": vulnerability.get("releaseNumber") if isinstance(vulnerability, dict) else None,
            "affected_product_count": len(products),
            "affected_products": products[:25],
            "kb_articles": (concrete_articles or all_articles)[:50],
            "concrete_kb_count": len(concrete_articles),
            "severity": first_entry.get("severity"),
            "base_score": first_entry.get("baseScore"),
        }

        if not selected:
            return PatchLookupResult(
                status="unknown", checked_at=checked_at, url=advisory_url,
                details={**details, "reason": "no_affected_product_record"},
            )
        if not concrete_articles:
            if issuing_cna == "Microsoft":
                # Microsoft lists affected products for its own CVE but has not
                # published a security update KB in the advisory yet.
                return PatchLookupResult(
                    status="not_yet_available", checked_at=checked_at, url=advisory_url,
                    details={**details, "reason": "affected_products_without_update_kb"},
                )
            return PatchLookupResult(
                status="unknown", checked_at=checked_at, url=advisory_url,
                details={**details, "reason": "third_party_cve_without_vendor_update_kb"},
            )
        first_kb = concrete_articles[0]
        return PatchLookupResult(
            status="available",
            checked_at=checked_at,
            kb=str(first_kb["article_name"]) if first_kb.get("article_name") else None,
            url=first_kb.get("article_url") or advisory_url,
            details=details,
        )


def apply_patch_result(vulnerability: Vulnerability, result: PatchLookupResult) -> None:
    vulnerability.patch_status = result.status
    vulnerability.patch_kb = result.kb
    vulnerability.patch_url = result.url
    vulnerability.patch_source = result.source
    vulnerability.patch_checked_at = result.checked_at
    vulnerability.patch_details = result.details


def sync_patches(
    session: Session,
    provider: Any,
    *,
    force: bool = False,
    only_cves: set[str] | None = None,
    now: datetime | None = None,
    sleep_between: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
) -> PatchSyncStats:
    stats = PatchSyncStats()
    vulnerabilities = [
        vuln for vuln in session.scalars(select(Vulnerability)).all()
        if vuln.cve
    ]
    for vuln in vulnerabilities:
        if only_cves is not None and vuln.cve not in only_cves:
            continue
        stats.candidates += 1
        if vuln.patch_checked_at is not None and not force:
            stats.skipped += 1
            continue
        try:
            result = provider.lookup(vuln.cve or "", now=now)
        except PatchProviderError:
            stats.errors += 1
            continue
        apply_patch_result(vuln, result)
        stats.checked += 1
        if result.status == "available":
            stats.available += 1
        elif result.status == "not_yet_available":
            stats.not_yet_available += 1
        else:
            stats.unknown += 1
        if sleep_between:
            sleep(sleep_between)
    session.flush()
    return stats


def load_patch_snapshot(session: Session, path: Path, *, fallback_now: datetime | None = None) -> int:
    """Apply an offline MSRC snapshot produced by ``scripts/fetch_patch_snapshot.py``."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = payload.get("entries")
    if not isinstance(entries, dict):
        raise PatchProviderError("Patch snapshot must contain an 'entries' object")
    by_cve = {vuln.cve: vuln for vuln in session.scalars(select(Vulnerability)).all() if vuln.cve}
    applied = 0
    for cve, raw in entries.items():
        vuln = by_cve.get(normalize_cve(cve))
        if vuln is None or not isinstance(raw, dict):
            continue
        status = str(raw.get("status") or "unknown")
        if status not in PATCH_STATUSES:
            status = "unknown"
        checked_raw = raw.get("checked_at")
        checked_at = fallback_now or utcnow()
        if isinstance(checked_raw, str) and checked_raw:
            try:
                checked_at = datetime.fromisoformat(checked_raw.replace("Z", "+00:00")).replace(tzinfo=None)
            except ValueError:
                pass
        result = PatchLookupResult(
            status=status,
            checked_at=checked_at,
            source=str(raw.get("source") or MSRC_SOURCE_NAME),
            kb=raw.get("kb"),
            url=raw.get("url"),
            details=raw.get("details") if isinstance(raw.get("details"), dict) else None,
        )
        apply_patch_result(vuln, result)
        applied += 1
    session.flush()
    return applied
