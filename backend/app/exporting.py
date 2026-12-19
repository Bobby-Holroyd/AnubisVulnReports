"""CSV export for filtered findings."""
from __future__ import annotations

from datetime import datetime
from typing import Iterable

from .metrics import active_acceptance, asset_department, asset_environment
from .models import Finding
from .utils import iso_utc, utcnow, write_csv

CSV_HEADERS = [
    "Finding ID",
    "Hostname",
    "IP Address",
    "Department",
    "Environment",
    "CVE",
    "Plugin ID",
    "Vulnerability",
    "VPR Score",
    "VPR Band",
    "CVSS Score",
    "CVSS Version",
    "Patch Availability",
    "Patch KB",
    "Patch Source URL",
    "Patch Checked At",
    "Mortgage Broker Threat Flag",
    "Threat Actors",
    "Threat Source URLs",
    "CISA KEV",
    "KEV Ransomware Use",
    "Status",
    "First Seen",
    "Last Seen",
    "Resolved At",
    "Accepted Reason",
    "Accepted Owner",
    "Acceptance Expires",
]


def build_findings_csv(findings: Iterable[Finding], *, now: datetime | None = None) -> bytes:
    now = now or utcnow()
    rows: list[list] = []
    for finding in findings:
        asset = finding.asset
        vuln = finding.vulnerability
        acceptance = active_acceptance(finding.acceptances, now)
        matches = vuln.threat_details or []
        actor_names = sorted({str(match.get("actor_name")) for match in matches if match.get("actor_name")})
        source_urls = sorted({str(match.get("source_url")) for match in matches if match.get("source_url")})
        rows.append([
            finding.id,
            asset.hostname,
            asset.ip_address or "",
            asset_department(asset) or "Unclassified",
            asset_environment(asset) or "Unclassified",
            vuln.cve or "",
            vuln.plugin_id or "",
            vuln.name,
            vuln.vpr_score if vuln.vpr_score is not None else "",
            vuln.vpr_band or "Unknown",
            vuln.cvss_score if vuln.cvss_score is not None else "",
            vuln.cvss_version or "",
            vuln.patch_status,
            vuln.patch_kb or "",
            vuln.patch_url or "",
            iso_utc(vuln.patch_checked_at) or "",
            "Yes" if vuln.threat_flag else "No",
            "; ".join(actor_names),
            "; ".join(source_urls),
            "Yes" if vuln.kev else "No",
            vuln.kev_ransomware or "",
            finding.status,
            iso_utc(finding.first_seen_at) or "",
            iso_utc(finding.last_seen_at) or "",
            iso_utc(finding.resolved_at) or "",
            acceptance.reason if acceptance else "",
            acceptance.owner if acceptance else "",
            iso_utc(acceptance.expires_at) if acceptance else "",
        ])
    return write_csv(CSV_HEADERS, rows)
