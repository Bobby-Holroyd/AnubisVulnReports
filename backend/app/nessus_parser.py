"""Defensive parser for Nessus v2 XML reports."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Iterable

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from .utils import clamp_text, normalize_cve, parse_float
from .vpr import vpr_band

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_DATE_FORMATS = ("%a %b %d %H:%M:%S %Y", "%a %b  %d %H:%M:%S %Y", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S")


class NessusParseError(ValueError):
    pass


@dataclass
class ParsedFinding:
    plugin_id: str
    plugin_name: str
    plugin_family: str
    severity: int
    cve: str | None
    vpr_score: float | None
    vpr_band: str
    cvss_score: float | None
    cvss_version: str | None
    cvss_vector: str | None
    synopsis: str | None
    description: str | None
    solution: str | None
    port: int | None = None
    protocol: str | None = None

    @property
    def vuln_key(self) -> str:
        return f"{self.plugin_id}:{self.cve or 'NOCVE'}"


@dataclass
class ParsedHost:
    hostname: str
    ip_address: str | None
    os_text: str | None
    start: datetime | None
    end: datetime | None
    findings: list[ParsedFinding] = field(default_factory=list)


@dataclass
class ParsedReport:
    report_name: str
    scan_date: date
    scan_started_at: datetime | None
    hosts: list[ParsedHost] = field(default_factory=list)

    @property
    def finding_count(self) -> int:
        return sum(len(host.findings) for host in self.hosts)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _children(element, name: str) -> list:
    return [child for child in list(element) if _local(child.tag) == name]


def _first(element, name: str):
    for child in list(element):
        if _local(child.tag) == name:
            return child
    return None


def _text(element, name: str) -> str | None:
    child = _first(element, name)
    if child is None or child.text is None:
        return None
    value = child.text.strip()
    return value or None


def _parse_host_time(value: str | None) -> datetime | None:
    if not value:
        return None
    value = " ".join(value.split())
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _extract_cves(item) -> list[str]:
    found: set[str] = set()
    for cve_el in _children(item, "cve"):
        if cve_el.text:
            for part in re.split(r"[,\s]+", cve_el.text.strip()):
                match = _CVE_RE.fullmatch(part.strip())
                if match:
                    found.add(part.strip().upper())
    for xref_el in _children(item, "xref"):
        if xref_el.text:
            for match in _CVE_RE.findall(xref_el.text):
                found.add(match.upper())
    return sorted(found) or [None]  # type: ignore[list-item]


def _extract_vpr(item) -> float | None:
    for name in ("vpr_score", "vprScore", "vpr"):
        value = parse_float(_text(item, name))
        if value is not None:
            return value
    return None


def _extract_cvss(item) -> tuple[float | None, str | None, str | None]:
    cvss4 = parse_float(_text(item, "cvss4_base_score"))
    if cvss4 is not None:
        return cvss4, "4.0", _text(item, "cvss4_vector")
    cvss3 = parse_float(_text(item, "cvss3_base_score"))
    cvss3_vector = _text(item, "cvss3_vector")
    if cvss3 is not None:
        version = "3.1" if cvss3_vector and cvss3_vector.startswith("CVSS:3.1") else "3.0"
        return cvss3, version, cvss3_vector
    cvss2 = parse_float(_text(item, "cvss2_base_score"))
    if cvss2 is not None:
        return cvss2, "2.0", _text(item, "cvss2_vector") or _text(item, "cvss_vector")
    base = parse_float(_text(item, "cvss_base_score"))
    if base is not None:
        vector = _text(item, "cvss_vector")
        version = "3.1" if vector and vector.startswith("CVSS:3.1") else ("3.0" if vector and vector.startswith("CVSS:3") else "2.0")
        return base, version, vector
    return None, None, None


def _sanitize(value: str | None, limit: int = 6000) -> str | None:
    return clamp_text(value, limit)


def parse_nessus_bytes(data: bytes, *, fallback_scan_date: date | None = None) -> ParsedReport:
    try:
        root = DefusedET.fromstring(data)
    except (DefusedXmlException, Exception) as exc:  # noqa: B014 - explicit wrap for any XML error
        raise NessusParseError(f"Invalid Nessus XML: {exc}") from exc

    report_el = None
    if _local(root.tag) == "Report":
        report_el = root
    else:
        for child in list(root):
            if _local(child.tag) == "Report":
                report_el = child
                break
    if report_el is None:
        report_el = next((el for el in root.iter() if _local(el.tag) == "Report"), None)
    if report_el is None:
        raise NessusParseError("Nessus XML does not contain a Report element")

    report_name = report_el.attrib.get("name", "Unnamed Nessus report").strip() or "Unnamed Nessus report"
    hosts: list[ParsedHost] = []
    host_starts: list[datetime] = []

    for host_el in (el for el in list(report_el) if _local(el.tag) == "ReportHost"):
        props: dict[str, str] = {}
        props_el = _first(host_el, "HostProperties")
        if props_el is not None:
            for tag_el in (el for el in list(props_el) if _local(el.tag) == "tag"):
                key = tag_el.attrib.get("name")
                if key and tag_el.text:
                    props[key] = tag_el.text.strip()
        hostname = props.get("host-fqdn") or props.get("hostname") or props.get("netbios-name") or host_el.attrib.get("name") or "unknown-host"
        ip_address = props.get("host-ip") or None
        os_text = props.get("operating-system") or props.get("os") or None
        start = _parse_host_time(props.get("HOST_START"))
        end = _parse_host_time(props.get("HOST_END"))
        if start:
            host_starts.append(start)

        findings: list[ParsedFinding] = []
        for item in (el for el in list(host_el) if _local(el.tag) == "ReportItem"):
            try:
                severity = int(item.attrib.get("severity", "0"))
            except ValueError:
                severity = 0
            if severity <= 0:
                continue
            plugin_id = str(item.attrib.get("pluginID") or "").strip()
            plugin_name = (item.attrib.get("pluginName") or "Unknown plugin").strip()
            plugin_family = (item.attrib.get("pluginFamily") or "General").strip()
            if not plugin_id:
                # Fall back to a deterministic key based on name so findings are not dropped.
                plugin_id = "name:" + re.sub(r"[^A-Za-z0-9]+", "-", plugin_name).strip("-").lower()[:80]
            port: int | None = None
            try:
                port = int(item.attrib.get("port")) if item.attrib.get("port") else None
            except ValueError:
                port = None
            protocol = item.attrib.get("protocol") or None
            vpr_score = _extract_vpr(item)
            cvss_score, cvss_version, cvss_vector = _extract_cvss(item)
            synopsis = _sanitize(_text(item, "synopsis"))
            description = _sanitize(_text(item, "description"))
            solution = _sanitize(_text(item, "solution"))
            for cve in _extract_cves(item):
                findings.append(ParsedFinding(
                    plugin_id=plugin_id,
                    plugin_name=plugin_name,
                    plugin_family=plugin_family,
                    severity=severity,
                    cve=normalize_cve(cve),
                    vpr_score=vpr_score,
                    vpr_band=vpr_band(vpr_score),
                    cvss_score=cvss_score,
                    cvss_version=cvss_version,
                    cvss_vector=cvss_vector,
                    synopsis=synopsis,
                    description=description,
                    solution=solution,
                    port=port,
                    protocol=protocol,
                ))
        hosts.append(ParsedHost(
            hostname=hostname,
            ip_address=ip_address,
            os_text=os_text,
            start=start,
            end=end,
            findings=findings,
        ))

    if not hosts:
        raise NessusParseError("Nessus XML contains no ReportHost elements")

    # De-duplicate repeated (host, plugin, CVE) rows inside a single report.
    for host in hosts:
        unique: dict[str, ParsedFinding] = {}
        for finding in host.findings:
            unique.setdefault(finding.vuln_key, finding)
        host.findings = list(unique.values())

    scan_started_at = min(host_starts) if host_starts else None
    if scan_started_at is not None:
        scan_date = scan_started_at.date()
    elif fallback_scan_date is not None:
        scan_date = fallback_scan_date
    else:
        raise NessusParseError("Nessus XML has no HOST_START timestamps and no fallback scan date was supplied")

    return ParsedReport(
        report_name=report_name,
        scan_date=scan_date,
        scan_started_at=scan_started_at,
        hosts=hosts,
    )
