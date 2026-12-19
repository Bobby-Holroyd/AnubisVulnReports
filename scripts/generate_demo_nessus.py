#!/usr/bin/env python3
"""Generate deterministic synthetic Nessus v2 demo reports for the Anubis PoC.

The reports are synthetic but valid Nessus v2 XML and are ingested through the
same ``existing_data`` path as real Nessus exports. They cover at least three
completed scans over 60+ days and the required MTTR / accepted-risk scenarios.

Usage:
    PYTHONPATH=backend .venv/bin/python scripts/generate_demo_nessus.py
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from datetime import date, datetime, time, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.config import get_settings  # noqa: E402
from app.inventory import poc_inventory_rows  # noqa: E402
from app.patch import PatchLookupResult, load_patch_snapshot  # noqa: E402
from app.utils import iso_utc  # noqa: E402

SCAN_DATES = (
    date(2026, 9, 1),
    date(2026, 9, 22),
    date(2026, 10, 16),
    date(2026, 11, 15),
)
SCAN_TIME = time(2, 0, 0)

# Fixed scenario hosts / CVEs (all hostnames exist in the 120-asset seed inventory).
HISTORICAL_HOST = "compliancedevices-win11-24h2-02"
HISTORICAL_CVE = "CVE-2024-43451"
SKIPPED_SCAN_INDEX = 1  # scan 2 (zero-based index 1) skips this host entirely
SKIPPED_HOST = "salesusedevices-win10-22h2-02"
SKIPPED_CVE = "CVE-2024-38063"
REAPPEAR_HOST = "compliancedevices-win10-22h2-02"
REAPPEAR_CVE = "CVE-2024-49138"

# (hostname, CVE) findings kept open in every scan for the active acceptance demo.
ACCEPTED_TARGETS = (
    ("it-win11-23h2-02", "CVE-2025-21298"),
    ("hr-win11-24h2-02", "CVE-2024-49138"),
    ("salesusedevices-win11-25h2-01", "CVE-2025-24054"),
)

NO_CVE_PLUGIN = "57608"
NO_CVE_META = {
    "plugin_id": NO_CVE_PLUGIN,
    "name": "Microsoft Windows SMB Signing Not Required",
    "family": "Windows",
    "severity": 2,
    "cvss_score": 5.3,
    "cvss_version": "3.1",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "vpr_score": 3.4,
    "port": 445,
    "synopsis": "The remote SMB server does not require message signing.",
    "description": (
        "The remote Windows host is configured so that SMB signing is not required. "
        "An attacker able to intercept SMB traffic could relay authentication attempts."
    ),
    "solution": "Configure the Microsoft network server and client to always require SMB signing.",
    "cve": None,
}

# Microsoft CVEs carry real CVSS values from MSRC SUG v2.0. VPR values are
# synthetic PoC figures chosen to exercise every severity band and boundary.
CVE_META: dict[str, dict] = {
    "CVE-2024-38063": {
        "plugin_id": "50001", "severity": 4, "cvss_score": 9.8, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "vpr_score": 9.4,
        "name": "Windows TCP/IP Remote Code Execution Vulnerability (CVE-2024-38063)",
        "synopsis": "The remote Windows host is affected by a remote code execution vulnerability in TCP/IP.",
        "port": 445,
    },
    "CVE-2024-43451": {
        "plugin_id": "50002", "severity": 2, "cvss_score": 6.5, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "vpr_score": 6.6,
        "name": "NTLM Hash Disclosure Spoofing Vulnerability (CVE-2024-43451)",
        "synopsis": "The remote Windows host is affected by an NTLM hash disclosure spoofing vulnerability.",
        "port": 445,
    },
    "CVE-2024-49138": {
        "plugin_id": "50003", "severity": 3, "cvss_score": 7.8, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "vpr_score": 8.1,
        "name": "Windows Common Log File System Driver Elevation of Privilege (CVE-2024-49138)",
        "synopsis": "The remote Windows host is affected by a privilege escalation vulnerability in CLFS.",
        "port": 445,
    },
    "CVE-2025-21298": {
        "plugin_id": "50004", "severity": 4, "cvss_score": 9.8, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "vpr_score": 9.2,
        "name": "Windows OLE Remote Code Execution Vulnerability (CVE-2025-21298)",
        "synopsis": "The remote Windows host is affected by a remote code execution vulnerability in OLE.",
        "port": 445,
    },
    "CVE-2025-21391": {
        "plugin_id": "50005", "severity": 3, "cvss_score": 7.1, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H", "vpr_score": 6.9,
        "name": "Windows Storage Elevation of Privilege Vulnerability (CVE-2025-21391)",
        "synopsis": "The remote Windows host is affected by a privilege escalation vulnerability in Storage.",
        "port": 445,
    },
    "CVE-2025-21418": {
        "plugin_id": "50006", "severity": 3, "cvss_score": 7.8, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "vpr_score": 7.8,
        "name": "Windows Ancillary Function Driver for WinSock Elevation of Privilege (CVE-2025-21418)",
        "synopsis": "The remote Windows host is affected by a privilege escalation vulnerability in the AFD driver.",
        "port": 445,
    },
    "CVE-2025-24054": {
        "plugin_id": "50007", "severity": 2, "cvss_score": 6.5, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "vpr_score": 6.4,
        "name": "NTLM Hash Disclosure Spoofing Vulnerability (CVE-2025-24054)",
        "synopsis": "The remote Windows host is affected by an NTLM hash disclosure spoofing vulnerability.",
        "port": 445,
    },
    "CVE-2025-24983": {
        "plugin_id": "50008", "severity": 3, "cvss_score": 7.0, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H", "vpr_score": 7.0,
        "name": "Windows Win32 Kernel Subsystem Elevation of Privilege (CVE-2025-24983)",
        "synopsis": "The remote Windows host is affected by a use-after-free vulnerability in the Win32 kernel subsystem.",
        "port": 445,
    },
    "CVE-2025-26633": {
        "plugin_id": "50009", "severity": 3, "cvss_score": 7.0, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", "vpr_score": 7.4,
        "name": "Microsoft Management Console Security Feature Bypass (CVE-2025-26633)",
        "synopsis": "The remote Windows host is affected by a security feature bypass vulnerability in Microsoft Management Console.",
        "port": 445,
    },
    "CVE-2025-29824": {
        "plugin_id": "50010", "severity": 3, "cvss_score": 7.8, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "vpr_score": 8.3,
        "name": "Windows Common Log File System Driver Elevation of Privilege (CVE-2025-29824)",
        "synopsis": "The remote Windows host is affected by a privilege escalation vulnerability in CLFS.",
        "port": 445,
    },
    "CVE-2025-33053": {
        "plugin_id": "50011", "severity": 3, "cvss_score": 8.8, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "vpr_score": 8.9,
        "name": "Internet Shortcut Files Remote Code Execution (CVE-2025-33053)",
        "synopsis": "The remote Windows host is affected by a remote code execution vulnerability in WebDAV handling of Internet Shortcut files.",
        "port": 445,
    },
    "CVE-2019-0708": {
        "plugin_id": "50020", "severity": 4, "cvss_score": 10.0, "cvss_version": "2.0",
        "cvss_vector": "AV:N/AC:L/Au:N/C:C/I:C/A:C", "vpr_score": 9.8,
        "name": "Microsoft Remote Desktop Services Remote Code Execution (BlueKeep)",
        "synopsis": "The remote Windows host is affected by a remote code execution vulnerability in Remote Desktop Services.",
        "port": 3389,
    },
    "CVE-2020-1472": {
        "plugin_id": "50021", "severity": 4, "cvss_score": 10.0, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "vpr_score": 9.9,
        "name": "Microsoft Netlogon Elevation of Privilege (Zerologon)",
        "synopsis": "The remote Windows domain controller is affected by a Netlogon elevation of privilege vulnerability.",
        "port": 135,
    },
    "CVE-2021-44228": {
        "plugin_id": "50022", "severity": 4, "cvss_score": 10.0, "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "vpr_score": 9.6,
        "name": "Apache Log4j2 Remote Code Execution (Log4Shell)",
        "synopsis": "A Java library on the remote Windows host is affected by a remote code execution vulnerability in Apache Log4j2.",
        "port": 8080,
    },
}

BASE_CVES: tuple[str, ...] = tuple(CVE_META.keys())


def _meta(cve: str | None) -> dict:
    if cve is None:
        return NO_CVE_META
    meta = CVE_META[cve]
    return {
        "plugin_id": meta["plugin_id"],
        "name": meta["name"],
        "family": "Windows",
        "severity": meta["severity"],
        "cvss_score": meta["cvss_score"],
        "cvss_version": meta["cvss_version"],
        "cvss_vector": meta["cvss_vector"],
        "vpr_score": meta["vpr_score"],
        "port": meta["port"],
        "synopsis": meta["synopsis"],
        "description": f"The remote Windows host is affected by {cve}. Apply the vendor security update or documented mitigation.",
        "solution": "",
        "cve": cve,
    }


def _solution(meta: dict, patch: dict | None) -> str:
    if meta["cve"] is None:
        return meta["solution"]
    if patch and patch.get("status") == "available" and patch.get("kb"):
        return (
            f"Apply the vendor security update referenced by KB{patch['kb']} "
            f"({patch.get('url') or 'Microsoft Security Update Guide'})."
        )
    entry = CVE_META[meta["cve"]]
    return (
        f"Apply the latest Microsoft security update for {meta['cve']} (see MSRC advisory)."
        if entry["plugin_id"].startswith("5000") or entry["plugin_id"] == "50011"
        else f"Apply the vendor security update for {meta['cve']} or a documented mitigation."
    )


def _normalize_patch(raw: dict | None) -> dict | None:
    if not raw:
        return None
    if isinstance(raw, PatchLookupResult):
        return raw.as_dict()
    return raw


def build_schedule(rows: list[dict[str, str]]) -> tuple[dict[int, dict[str, set[str]]], dict[str, list[str]]]:
    """Return per-scan host -> set of CVEs and a per-host ordered CVE list for metadata."""
    host_names = [row["hostname"] for row in rows]
    special = {
        HISTORICAL_HOST: {HISTORICAL_CVE: {0}},
        REAPPEAR_HOST: {REAPPEAR_CVE: {0, 2, 3}},
        SKIPPED_HOST: {SKIPPED_CVE: {0}},
    }
    accepted = {(host, cve) for host, cve in ACCEPTED_TARGETS}
    per_scan: dict[int, dict[str, set[str]]] = {index: {} for index in range(len(SCAN_DATES))}
    host_cve_sets: dict[str, list[str]] = {}

    for index, host in enumerate(host_names):
        if host in special:
            presence = special[host]
            ordered = list(presence.keys())
            host_cve_sets[host] = ordered
            for scan_index in range(len(SCAN_DATES)):
                if host == SKIPPED_HOST and scan_index == SKIPPED_SCAN_INDEX:
                    continue  # host not scanned in this report -> findings must remain untouched
                per_scan[scan_index][host] = {cve for cve in ordered if scan_index in presence[cve]}
            continue

        base_one = BASE_CVES[index % len(BASE_CVES)]
        base_two = BASE_CVES[(index * 5 + 3) % len(BASE_CVES)]
        cve_scans: dict[str, set[str]] = {}

        def add(cve: str, scans: set[int]) -> None:
            cve_scans.setdefault(cve, set()).update(scans)

        # base finding one: resolved by scan 2 for one class of hosts (unless protected)
        if index % 7 == 1 and (host, base_one) not in accepted:
            add(base_one, {0})
        else:
            add(base_one, {0, 1, 2, 3})
        # base finding two: resolved by scan 3 for another class of hosts
        if index % 9 == 2 and (host, base_two) not in accepted:
            add(base_two, {0, 1})
        else:
            add(base_two, {0, 1, 2, 3})
        # optional third finding present throughout
        if index % 4 == 0:
            base_three = BASE_CVES[(index * 7 + 5) % len(BASE_CVES)]
            add(base_three, {0, 1, 2, 3})
        # optional newly observed finding starting at scan 2
        if index % 10 == 3:
            extra = BASE_CVES[(index + 4) % len(BASE_CVES)]
            for offset in range(len(BASE_CVES)):
                candidate = BASE_CVES[(index + 4 + offset) % len(BASE_CVES)]
                if candidate not in cve_scans:
                    extra = candidate
                    break
            add(extra, {1, 2, 3})
        # protected accepted targets always present in all scans
        for target_host, target_cve in ACCEPTED_TARGETS:
            if target_host == host:
                add(target_cve, {0, 1, 2, 3})

        host_cve_sets[host] = list(cve_scans.keys())
        for scan_index in range(len(SCAN_DATES)):
            per_scan[scan_index][host] = {cve for cve, scans in cve_scans.items() if scan_index in scans}
    return per_scan, host_cve_sets


def _append_text(parent: ET.Element, tag: str, text: str) -> ET.Element:
    element = ET.SubElement(parent, tag)
    element.text = text
    return element


def build_scan_xml(
    scan_index: int,
    rows: list[dict[str, str]],
    cves_on_host: dict[str, set[str]],
    patches: dict[str, dict],
) -> bytes:
    scan_date = SCAN_DATES[scan_index]
    started = datetime.combine(scan_date, SCAN_TIME)
    ended = started + timedelta(hours=1)
    host_start = started.strftime("%a %b %d %H:%M:%S %Y")
    host_end = ended.strftime("%a %b %d %H:%M:%S %Y")

    root = ET.Element("NessusClientData_v2")
    policy = ET.SubElement(root, "Policy")
    _append_text(policy, "policyName", "Anubis PoC Demo Baseline Audit")
    _append_text(policy, "policyComments", "Synthetic demo policy for Anubis; not a real scan engine export.")
    report = ET.SubElement(root, "Report", {"name": f"Anubis PoC Demo Scan {scan_index + 1} ({scan_date.isoformat()})"})

    by_host = {row["hostname"]: row for row in rows}
    for host in by_host:
        if host not in cves_on_host:
            continue
        row = by_host[host]
        present = sorted(cves_on_host[host])
        meta_items: list[dict] = []
        if host in (HISTORICAL_HOST,):
            # Historical accepted-then-resolved host: resolved by scan 2 (absent then).
            pass
        if host == SKIPPED_HOST:
            # First scan carries the CVE; scan 3 and 4 cover the host without it, resolving the finding.
            pass
        for cve in present:
            meta_items.append(_meta(cve))
        meta_items.append(_meta(None))
        if not meta_items:
            # Host still appears in the report with the SMB baseline finding so it counts as covered.
            meta_items.append(_meta(None))

        host_el = ET.SubElement(report, "ReportHost", {"name": row["ip_address"]})
        props = ET.SubElement(host_el, "HostProperties")
        os_text = f"Microsoft {row['os_name']} {row['os_version']} (x64)".strip()
        for name, value in (
            ("host-ip", row["ip_address"]),
            ("host-fqdn", row["hostname"]),
            ("hostname", row["hostname"]),
            ("operating-system", os_text),
            ("HOST_START", host_start),
            ("HOST_END", host_end),
        ):
            tag = ET.SubElement(props, "tag", {"name": name})
            tag.text = value
        for meta in meta_items:
            item = ET.SubElement(
                host_el,
                "ReportItem",
                {
                    "port": str(meta.get("port", 445)),
                    "svc_name": "microsoft-ds" if meta.get("port", 445) == 445 else "unknown",
                    "protocol": "tcp",
                    "severity": str(meta["severity"]),
                    "pluginID": meta["plugin_id"],
                    "pluginName": meta["name"],
                    "pluginFamily": meta["family"],
                },
            )
            _append_text(item, "synopsis", meta["synopsis"])
            _append_text(item, "description", meta["description"])
            _append_text(item, "solution", _solution(meta, patches.get(meta["cve"] or "")))
            if meta["cvss_version"] == "2.0":
                _append_text(item, "cvss2_base_score", f"{meta['cvss_score']:.1f}")
                _append_text(item, "cvss2_vector", meta["cvss_vector"])
            else:
                _append_text(item, "cvss3_base_score", f"{meta['cvss_score']:.1f}")
                _append_text(item, "cvss3_vector", meta["cvss_vector"])
            _append_text(item, "vpr_score", f"{meta['vpr_score']:.1f}")
            if meta["cve"]:
                _append_text(item, "cve", meta["cve"])
                _append_text(item, "xref", f"CVE:{meta['cve']}")
    ET.indent(root, space="  ")
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return xml_bytes + b"\n"


def generate(output_dir: Path, *, patch_snapshot_path: Path | None = None, manifest_path: Path | None = None) -> dict:
    rows = poc_inventory_rows()
    schedule, host_cve_sets = build_schedule(rows)
    patches: dict[str, dict] = {}
    if patch_snapshot_path and patch_snapshot_path.exists():
        raw = json.loads(patch_snapshot_path.read_text(encoding="utf-8"))
        patches = raw.get("entries") or {}

    output_dir.mkdir(parents=True, exist_ok=True)
    # Remove only previous demo reports generated by this script.
    for old in output_dir.glob("demo-scan-*.nessus"):
        old.unlink()

    files: list[str] = []
    counts: list[dict] = []
    host_by_name = {row["hostname"]: row for row in rows}
    for scan_index, scan_date in enumerate(SCAN_DATES):
        data = build_scan_xml(scan_index, rows, schedule[scan_index], patches)
        filename = f"demo-scan-{scan_index + 1:02d}-{scan_date.isoformat()}.nessus"
        path = output_dir / filename
        path.write_bytes(data)
        files.append(filename)
        counts.append({
            "scan": scan_index + 1,
            "date": scan_date.isoformat(),
            "file": filename,
            "hosts": len(schedule[scan_index]),
            "report_items": sum(len(cves) + 1 for cves in schedule[scan_index].values()),
        })

    def scan_dt(index: int) -> datetime:
        return datetime.combine(SCAN_DATES[index], SCAN_TIME)

    manifest = {
        "description": "Synthetic Nessus v2 demo fixture for Anubis (Windows assets only).",
        "generated_for": "Anubis PoC seed",
        "scan_dates": [scan_date.isoformat() for scan_date in SCAN_DATES],
        "files": files,
        "counts_per_scan": counts,
        "assets": len(rows),
        "scenarios": {
            "resolved_with_acceptance_exclusion": {
                "hostname": HISTORICAL_HOST,
                "department": host_by_name[HISTORICAL_HOST]["department"],
                "cve": HISTORICAL_CVE,
                "first_seen_scan": 1,
                "last_seen_scan": 1,
                "resolved_by_scan": 2,
                "first_seen_at": iso_utc(scan_dt(0)),
                "resolved_at": iso_utc(scan_dt(1)),
                "acceptance_excluded_days": 10,
                "expected_mttr_days": 11,
            },
            "skipped_host_not_resolved_by_skipped_scan": {
                "hostname": SKIPPED_HOST,
                "department": host_by_name[SKIPPED_HOST]["department"],
                "cve": SKIPPED_CVE,
                "first_seen_scan": 1,
                "host_skipped_in_scan": 2,
                "resolved_by_scan": 3,
                "first_seen_at": iso_utc(scan_dt(0)),
                "resolved_at": iso_utc(scan_dt(2)),
                "expected_mttr_days": 45,
            },
            "resolved_then_reappeared": {
                "hostname": REAPPEAR_HOST,
                "department": host_by_name[REAPPEAR_HOST]["department"],
                "cve": REAPPEAR_CVE,
                "first_episode_first_seen_scan": 1,
                "first_episode_resolved_scan": 2,
                "second_episode_first_seen_scan": 3,
                "second_episode_open": True,
                "episode_count": 2,
                "resolved_mttr_days": 21,
            },
            "active_acceptance_targets": [
                {
                    "hostname": host,
                    "department": host_by_name[host]["department"],
                    "cve": cve,
                    "present_in_all_scans": True,
                }
                for host, cve in ACCEPTED_TARGETS
            ],
            "kev_only_not_watchlist": {
                "cve": "CVE-2025-33053",
                "note": "Listed in CISA KEV but not in the curated mortgage watchlist, so threat_flag must stay false.",
            },
            "watchlist_matched_examples": ["CVE-2019-0708", "CVE-2020-1472", "CVE-2021-44228"],
            "patch_unknown_examples": ["CVE-2021-44228"],
        },
        "host_cve_sets": {host: sorted(cves) for host, cves in sorted(host_cve_sets.items())},
    }
    if manifest_path:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {"files": files, "counts": counts, "manifest": manifest}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args()
    settings = get_settings()
    output_dir = args.output_dir or settings.existing_data_dir
    manifest_path = args.manifest or (settings.data_dir / "demo_seed_manifest.json")
    result = generate(output_dir, patch_snapshot_path=settings.msrc_snapshot_path, manifest_path=manifest_path)
    print(json.dumps({"files": result["files"], "counts": result["counts"], "manifest": str(manifest_path)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
