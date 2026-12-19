"""VPR banding, CVSS extraction and defensive Nessus XML parsing tests."""
from __future__ import annotations

import math
from datetime import date

import pytest

from app.nessus_parser import NessusParseError, parse_nessus_bytes
from app.vpr import vpr_band

DATA_DIR = __import__("pathlib").Path(__file__).resolve().parents[2] / "data"


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, "Low"),
        (3.9, "Low"),
        (3.999, "Low"),
        (4.0, "Medium"),
        (6.9, "Medium"),
        (7.0, "High"),
        (8.9, "High"),
        (9.0, "Critical"),
        (10.0, "Critical"),
        (9.999, "Critical"),
    ],
)
def test_vpr_band_confirmed_decimal_boundaries(score, expected):
    assert vpr_band(score) == expected


@pytest.mark.parametrize("score", [None, -0.1, 10.1, float("nan"), float("inf"), "not-a-number"])
def test_vpr_band_unknown_for_missing_or_out_of_range(score):
    assert vpr_band(score) == "Unknown"


def test_vpr_band_handles_zero_and_integer_scores():
    assert vpr_band(0) == "Low"
    assert vpr_band(7) == "High"
    assert vpr_band(9) == "Critical"


def _xml(items: str, hostname: str = "host-a", host_props: str = "", start: str = "Tue Sep 01 02:00:00 2026") -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2>
  <Report name="Unit Test Scan">
    <ReportHost name="10.0.0.5">
      <HostProperties>
        <tag name="host-ip">10.0.0.5</tag>
        <tag name="host-fqdn">{hostname}</tag>
        <tag name="operating-system">Microsoft Windows 11 24H2 (x64)</tag>
        <tag name="HOST_START">{start}</tag>
        <tag name="HOST_END">Tue Sep 01 03:00:00 2026</tag>
        {host_props}
      </HostProperties>
      {items}
    </ReportHost>
  </Report>
</NessusClientData_v2>
""".encode()


def _item(plugin_id="50001", severity="4", cve="CVE-2024-38063", extra="", name="Example Plugin") -> str:
    cve_xml = f"<cve>{cve}</cve>" if cve else ""
    return f"""
      <ReportItem port="445" protocol="tcp" severity="{severity}" pluginID="{plugin_id}" pluginName="{name}" pluginFamily="Windows">
        <synopsis>Synopsis text</synopsis>
        <description>Long description</description>
        <solution>Apply update</solution>
        {extra}
        {cve_xml}
      </ReportItem>
    """


def test_parser_extracts_vpr_cvss_and_cve_and_ignores_info_items():
    items = (
        _item(extra="<cvss3_base_score>9.8</cvss3_base_score><cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector><vpr_score>9.4</vpr_score>")
        + _item(plugin_id="57608", severity="0", cve=None, name="Info only")
    )
    parsed = parse_nessus_bytes(_xml(items))
    assert parsed.report_name == "Unit Test Scan"
    assert parsed.scan_date == date(2026, 9, 1)
    assert len(parsed.hosts) == 1
    host = parsed.hosts[0]
    assert host.hostname == "host-a"
    assert host.ip_address == "10.0.0.5"
    assert len(host.findings) == 1
    finding = host.findings[0]
    assert finding.cve == "CVE-2024-38063"
    assert finding.vuln_key == "50001:CVE-2024-38063"
    assert finding.vpr_score == 9.4 and finding.vpr_band == "Critical"
    assert finding.cvss_score == 9.8 and finding.cvss_version == "3.1"
    assert finding.cvss_vector.startswith("CVSS:3.1/")
    assert finding.port == 445 and finding.protocol == "tcp"


def test_parser_reads_cvss4_cvss3_cvss2_and_unknown_vpr():
    items = (
        _item(plugin_id="1", cve="CVE-2024-0001", extra="<cvss4_base_score>8.8</cvss4_base_score><cvss4_vector>CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N</cvss4_vector><vpr_score>8.9</vpr_score>")
        + _item(plugin_id="2", cve="CVE-2024-0002", extra="<cvss3_base_score>7.0</cvss3_base_score><cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</cvss3_vector>")
        + _item(plugin_id="3", cve=None, extra="<cvss2_base_score>10.0</cvss2_base_score><cvss2_vector>AV:N/AC:L/Au:N/C:C/I:C/A:C</cvss2_vector>")
    )
    host = parse_nessus_bytes(_xml(items)).hosts[0]
    by_id = {finding.plugin_id: finding for finding in host.findings}
    assert by_id["1"].cvss_score == 8.8 and by_id["1"].cvss_version == "4.0"
    assert by_id["1"].vpr_band == "High"
    assert by_id["2"].cvss_version == "3.0"
    # Missing VPR must be explicitly Unknown, never guessed from CVSS.
    assert by_id["2"].vpr_score is None and by_id["2"].vpr_band == "Unknown"
    assert by_id["3"].cvss_version == "2.0" and by_id["3"].cve is None
    assert by_id["3"].vuln_key == "3:NOCVE"


def test_parser_deduplicates_repeated_items_and_splits_multiple_cves():
    items = (
        _item(plugin_id="10", cve="CVE-2025-0002, CVE-2025-0001")
        + _item(plugin_id="10", cve="CVE-2025-0001", extra="<vpr_score>7.0</vpr_score>")
    )
    host = parse_nessus_bytes(_xml(items)).hosts[0]
    keys = sorted(finding.vuln_key for finding in host.findings)
    assert keys == ["10:CVE-2025-0001", "10:CVE-2025-0002"]
    # First observation for a key wins deterministically.
    assert all(finding.vpr_score is None for finding in host.findings)


def test_parser_sanitizes_oversized_text():
    long_name = "x" * 9000
    items = _item(cve=None, extra=f"<vpr_score>3.9</vpr_score>").replace("Long description", long_name)
    finding = parse_nessus_bytes(_xml(items)).hosts[0].findings[0]
    assert len(finding.description or "") <= 6000
    assert finding.vpr_band == "Low"


def test_parser_rejects_doctype_entities_and_malformed_xml():
    evil = b"""<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<NessusClientData_v2><Report name="x"><ReportHost name="h"><HostProperties><tag name="host-fqdn">&xxe;</tag></HostProperties></ReportHost></Report></NessusClientData_v2>"""
    with pytest.raises(NessusParseError):
        parse_nessus_bytes(evil)
    with pytest.raises(NessusParseError):
        parse_nessus_bytes(b"<not-xml")
    with pytest.raises(NessusParseError):
        parse_nessus_bytes(b"<NessusClientData_v2><Report name='x'></Report></NessusClientData_v2>")


def test_parser_requires_scan_date_or_fallback():
    xml = b"""<NessusClientData_v2><Report name="no dates"><ReportHost name="h"><HostProperties><tag name="host-fqdn">h1</tag></HostProperties></ReportHost></Report></NessusClientData_v2>"""
    with pytest.raises(NessusParseError):
        parse_nessus_bytes(xml)
    parsed = parse_nessus_bytes(xml, fallback_scan_date=date(2026, 1, 2))
    assert parsed.scan_date == date(2026, 1, 2)


def test_parser_uses_fallback_plugin_id_when_missing():
    items = _item(plugin_id="", cve="CVE-2024-0001")
    host = parse_nessus_bytes(_xml(items)).hosts[0]
    assert host.findings[0].plugin_id.startswith("name:example-plugin")


def test_committed_demo_scan_fixture_parses_expected_counts():
    import json

    manifest = json.loads((DATA_DIR / "demo_seed_manifest.json").read_text(encoding="utf-8"))
    for index, entry in enumerate(manifest["counts_per_scan"]):
        data = (DATA_DIR / "nessus_existing" / entry["file"]).read_bytes()
        parsed = parse_nessus_bytes(data)
        assert parsed.scan_date == date.fromisoformat(entry["date"])
        assert len(parsed.hosts) == entry["hosts"]
        assert parsed.finding_count == entry["report_items"]
    assert len(manifest["scan_dates"]) >= 3
    first = date.fromisoformat(manifest["scan_dates"][0])
    last = date.fromisoformat(manifest["scan_dates"][-1])
    assert (last - first).days >= 60
    assert manifest["counts_per_scan"][1]["hosts"] == 119
