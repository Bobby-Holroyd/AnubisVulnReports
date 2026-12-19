"""Enrichment, inventory, seeding and CLI tests."""
from __future__ import annotations

import copy
import json
from datetime import date, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select

from app.config import get_settings
from app.db import Database
from app.inventory import (
    import_inventory_csv,
    poc_inventory_rows,
    write_inventory_csv,
)
from app.kev import KevError, apply_kev_catalog, load_kev_snapshot
from app.models import (
    DEPARTMENTS,
    ENVIRONMENTS,
    Asset,
    Finding,
    KevEntry,
    RiskAcceptance,
    Scan,
    ThreatActor,
    ThreatCveMapping,
    User,
    Vulnerability,
)
from app.patch import (
    MSRC_SOURCE_NAME,
    MsrcPatchProvider,
    PatchProviderError,
    load_patch_snapshot,
    sync_patches,
)
from app.seed import SEED_USERS, seed_demo
from app.threat_intel import (
    WatchlistError,
    apply_watchlist,
    load_watchlist_file,
    sync_watchlist,
    validate_watchlist,
)
from app.utils import utcnow
from app.vpr import vpr_band

from .conftest import DATA_DIR, make_settings

FIXED_NOW = datetime(2026, 12, 19, 12, 0, 0)


# --------------------------------------------------------------------------
# Vendor patch availability (MSRC SUG v2.0 adapter)
# --------------------------------------------------------------------------

def _msrc_transport(records: dict[str, dict]):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith("/vulnerability/"):
            cve = path.rsplit("/", 1)[-1]
            record = records.get(cve)
            if record is None:
                return httpx.Response(404, json={"error": "not found"})
            return httpx.Response(200, json=record.get("vulnerability", {"cveNumber": cve, "cveTitle": "Test", "issuingCna": "Microsoft"}))
        if path == "/affectedProduct":
            filter_value = request.url.params.get("$filter", "")
            cve = filter_value.split("'")[1] if "'" in filter_value else ""
            record = records.get(cve, {})
            return httpx.Response(200, json={"value": record.get("affected", [])})
        return httpx.Response(404, json={"error": "unknown route"})

    return httpx.MockTransport(handler)


def _kb_entry(article_name: str | None, product: str = "Windows 11 Version 23H2", **extra) -> dict:
    entry = {
        "product": product,
        "productFamily": "Windows",
        "kbArticles": [{
            "articleName": article_name,
            "articleUrl": f"https://support.microsoft.com/help/{article_name}" if article_name and article_name.isdigit() else "https://example.test/notes",
            "fixedBuildNumber": "10.0.22631.5000",
        }],
    }
    entry.update(extra)
    return entry


def test_msrc_lookup_statuses_and_concrete_kb_rule():
    records = {
        "CVE-2026-1001": {"affected": [_kb_entry("5041234")]},
        # Generic links and short non-numeric article names never count as a patch.
        "CVE-2026-1002": {"affected": [_kb_entry("Release Notes"), _kb_entry("Additional Information"), _kb_entry("12345")]},
        # Microsoft-issued CVE, listed product, no KB => not_yet_available.
        "CVE-2026-1003": {"affected": [{"product": "Windows 11 Version 24H2", "productFamily": "Windows", "kbArticles": []}]},
        # Third-party CVE with no concrete KB => unknown (never "no patch").
        "CVE-2026-1004": {
            "vulnerability": {"cveNumber": "CVE-2026-1004", "cveTitle": "Third party", "issuingCna": "Apache"},
            "affected": [{"product": "Third Party App", "productFamily": "Third Party", "kbArticles": [_kb_entry("Release Notes")]}],
        },
        # Listed CVE but zero affected products => unknown.
        "CVE-2026-1005": {"affected": []},
    }
    provider = MsrcPatchProvider("https://msrc.test", transport=_msrc_transport(records))
    try:
        available = provider.lookup("cve-2026-1001", now=FIXED_NOW)
        assert available.status == "available"
        assert available.kb == "5041234"
        assert available.source == MSRC_SOURCE_NAME
        assert available.checked_at == FIXED_NOW
        assert available.url == "https://support.microsoft.com/help/5041234"
        assert available.details["source_url"] == "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001"

        generic = provider.lookup("CVE-2026-1002", now=FIXED_NOW)
        assert generic.status == "not_yet_available" and generic.kb is None

        no_kb = provider.lookup("CVE-2026-1003", now=FIXED_NOW)
        assert no_kb.status == "not_yet_available" and no_kb.kb is None
        assert no_kb.details["reason"] == "affected_products_without_update_kb"

        third_party = provider.lookup("CVE-2026-1004", now=FIXED_NOW)
        assert third_party.status == "unknown"
        assert third_party.details["reason"] == "third_party_cve_without_vendor_update_kb"

        no_products = provider.lookup("CVE-2026-1005", now=FIXED_NOW)
        assert no_products.status == "unknown"
        assert no_products.details["reason"] == "no_affected_product_record"

        missing = provider.lookup("CVE-2099-9999", now=FIXED_NOW)
        assert missing.status == "unknown"
        assert missing.details["reason"] == "not_listed_in_msrc"
    finally:
        provider.close()


def test_msrc_lookup_errors_are_provider_errors():
    def raise_transport(request):
        raise httpx.ConnectError("connection refused", request=request)

    provider = MsrcPatchProvider("https://msrc.test", transport=httpx.MockTransport(raise_transport))
    try:
        with pytest.raises(PatchProviderError):
            provider.lookup("CVE-2026-1001")
    finally:
        provider.close()

    provider = MsrcPatchProvider(
        "https://msrc.test",
        transport=httpx.MockTransport(lambda request: httpx.Response(503, json={})),
    )
    try:
        with pytest.raises(PatchProviderError):
            provider.lookup("CVE-2026-1001")
    finally:
        provider.close()


def test_sync_patches_updates_vulnerabilities_and_is_resumable(app_bundle):
    # The seeded app already has patch data from the snapshot; reset two CVEs.
    with app_bundle.db.session() as session:
        vulns = session.scalars(select(Vulnerability).order_by(Vulnerability.id)).all()
        target = next(v for v in vulns if v.cve)
        target.patch_status = "unknown"
        target.patch_kb = None
        target.patch_url = None
        target.patch_checked_at = None
        target.patch_details = None
        session.flush()
        provider = MsrcPatchProvider(
            "https://msrc.test",
            transport=_msrc_transport({target.cve: {"affected": [_kb_entry("5050001")]}}),
        )
        try:
            stats = sync_patches(session, provider, only_cves={target.cve}, now=FIXED_NOW)
        finally:
            provider.close()
        assert stats.candidates == 1 and stats.checked == 1 and stats.available == 1
        session.refresh(target)
        assert target.patch_status == "available"
        assert target.patch_kb == "5050001"
        assert target.patch_checked_at == FIXED_NOW
        assert target.patch_source == MSRC_SOURCE_NAME
        # Second pass without force skips already-checked entries.
        provider = MsrcPatchProvider("https://msrc.test", transport=_msrc_transport({}))
        try:
            again = sync_patches(session, provider, only_cves={target.cve}, now=FIXED_NOW)
        finally:
            provider.close()
        assert again.skipped == 1 and again.checked == 0


def test_patch_snapshot_only_applies_seeded_cves(app_bundle):
    payload = json.loads((DATA_DIR / "msrc_patch_snapshot.json").read_text())
    assert len(payload["entries"]) == 18
    with app_bundle.db.session() as session:
        applied = load_patch_snapshot(session, DATA_DIR / "msrc_patch_snapshot.json", fallback_now=FIXED_NOW)
        assert applied == 14
        statuses = {
            v.cve: v.patch_status
            for v in session.scalars(select(Vulnerability)).all()
            if v.cve
        }
        assert all(status in {"available", "not_yet_available", "unknown"} for status in statuses.values())
        assert statuses["CVE-2019-0708"] == "available"
        assert statuses["CVE-2020-1472"] == "available"
        assert statuses["CVE-2021-44228"] == "unknown"
        assert statuses["CVE-2024-38063"] == "available"
        assert statuses["CVE-2025-21298"] == "available"
        # The plugin without a CVE has no vendor mapping and stays unknown.
        no_cve = session.scalars(select(Vulnerability).where(Vulnerability.cve.is_(None))).all()
        assert no_cve and all(v.patch_status == "unknown" for v in no_cve)
        # Snapshot entries for CVEs outside the seeded report set do not
        # create vulnerabilities, but still exist in the committed snapshot.
        snapshot_cves = set(payload["entries"])
        assert {"CVE-2023-27350", "CVE-2023-34362", "CVE-2023-4966", "CVE-2026-20131"} <= snapshot_cves
        assert statuses.get("CVE-2026-20131") is None
        # Available entries always carry a concrete numeric KB and advisory URL.
        for vuln in session.scalars(select(Vulnerability)).all():
            if vuln.patch_status == "available":
                assert vuln.patch_kb and vuln.patch_kb.isdigit() and len(vuln.patch_kb) >= 6
                assert vuln.patch_url and vuln.patch_url.startswith("https://")
            if vuln.cve:
                assert vuln.patch_checked_at is not None
                assert vuln.patch_source
            else:
                assert vuln.patch_status == "unknown" and vuln.patch_checked_at is None


# --------------------------------------------------------------------------
# CISA KEV (separate exploitation signal; never sets mortgage flag alone)
# --------------------------------------------------------------------------

def test_kev_catalog_marks_kev_without_setting_threat_flag(app_bundle):
    with app_bundle.db.session() as session:
        entries = session.scalars(select(KevEntry)).all()
        assert len(entries) == 1861
        vulns = session.scalars(select(Vulnerability)).all()
        kev_vulns = [v for v in vulns if v.kev]
        assert kev_vulns
        for vuln in vulns:
            # KEV alone never creates a mortgage-broker watchlist flag.
            if vuln.kev and not (vuln.threat_details or []):
                assert vuln.threat_flag is False
        assert any(v.threat_flag for v in kev_vulns)
        assert any(v.kev and not v.threat_flag for v in vulns)
        # A non-KEV vulnerability can still be watchlist flagged? (not required,
        # but flags must be derivable independently.)
        session.add(Vulnerability(
            vuln_key="kev-test-only",
            plugin_id=999999,
            cve="CVE-2099-0001",
            name="Synthetic non-KEV test vulnerability",
            family="Test",
            severity=1,
            vpr_score=1.0,
            vpr_band=vpr_band(1.0),
            kev=False,
            threat_flag=False,
            created_at=utcnow(),
            updated_at=utcnow(),
        ))
        session.flush()
        stats = apply_kev_catalog(
            session,
            {"catalogVersion": "test", "vulnerabilities": [{
                "cveID": "CVE-2099-0001",
                "vendorProject": "Test",
                "product": "Widget",
                "vulnerabilityName": "Synthetic test",
                "dateAdded": "2026-01-01",
                "shortDescription": "synthetic",
                "requiredAction": "patch",
                "dueDate": "2026-01-22",
                "knownRansomwareCampaignUse": "Known",
            }]},
            now=FIXED_NOW,
        )
        assert stats.entries == 1 and stats.matched_vulnerabilities == 1
        vuln = session.scalar(select(Vulnerability).where(Vulnerability.cve == "CVE-2099-0001"))
        assert vuln.kev is True and vuln.kev_ransomware == "Known"
        assert vuln.threat_flag is False  # KEV alone must not flag it
        # Reloading the full snapshot flags KEV entries and clears the synthetic one.
        reloaded = load_kev_snapshot(session, DATA_DIR / "kev_snapshot.json", now=FIXED_NOW)
        assert reloaded.entries == 1861
        session.refresh(vuln)
        assert vuln.kev is False


def test_kev_rejects_bad_payload():
    class DummySession:
        pass

    with pytest.raises(KevError):
        apply_kev_catalog(DummySession(), {"wrong": []})
    with pytest.raises(KevError):
        load_kev_snapshot(DummySession(), Path("/nonexistent/kev.json"))


# --------------------------------------------------------------------------
# Anubis Mortgage Threat Watchlist
# --------------------------------------------------------------------------

def test_watchlist_dataset_is_curated_and_cited():
    payload = json.loads((DATA_DIR / "threat_watchlist.json").read_text())
    normalized = validate_watchlist(payload, today=date(2026, 12, 19))
    assert normalized["version"] == "2026.12.18-poc1"
    assert normalized["updated_at"] == date(2026, 12, 18)
    assert normalized["next_review_due"] == date(2027, 1, 17)
    assert len(normalized["actors"]) >= 3
    assert normalized["mapping_total"] >= 5
    actor_keys = {a["key"] for a in normalized["actors"]}
    assert {"interlock", "braincipher", "lockbit"} <= actor_keys
    for actor in normalized["actors"]:
        assert actor["targeting_evidence"], actor["key"]
        for ev in actor["targeting_evidence"]:
            assert ev["source_url"].startswith("https://")
            assert ev["retrieved_at"] is not None
        for mapping in actor["cve_mappings"]:
            assert mapping["source_url"].startswith("https://")
            assert mapping["retrieved_at"] is not None
            assert mapping["cve"].startswith("CVE-")
    by_key = {a["key"]: a for a in normalized["actors"]}
    assert [m["cve"] for m in by_key["interlock"]["cve_mappings"]] == ["CVE-2026-20131"]
    assert by_key["braincipher"]["cve_mappings"] == []


def test_watchlist_validation_rejects_uncited_entries():
    base = json.loads((DATA_DIR / "threat_watchlist.json").read_text())
    # Missing evidence URL.
    bad = copy.deepcopy(base)
    bad["actors"][0]["targeting_evidence"][0]["source_url"] = "not-a-url"
    with pytest.raises(WatchlistError):
        validate_watchlist(bad)
    # Missing mapping URL.
    bad = copy.deepcopy(base)
    bad["actors"][0]["cve_mappings"][0]["source_url"] = ""
    with pytest.raises(WatchlistError):
        validate_watchlist(bad)
    # Invalid CVE.
    bad = copy.deepcopy(base)
    bad["actors"][0]["cve_mappings"][0]["cve"] = "NOT-A-CVE"
    with pytest.raises(WatchlistError):
        validate_watchlist(bad)
    # Duplicate actor key.
    bad = copy.deepcopy(base)
    bad["actors"].append(copy.deepcopy(bad["actors"][0]))
    with pytest.raises(WatchlistError):
        validate_watchlist(bad)
    # No actors.
    bad = copy.deepcopy(base)
    bad["actors"] = []
    with pytest.raises(WatchlistError):
        validate_watchlist(bad)
    # Invalid date.
    bad = copy.deepcopy(base)
    bad["updated_at"] = "18/12/2026"
    with pytest.raises(WatchlistError):
        validate_watchlist(bad)
    # Bad stored file.
    with pytest.raises(WatchlistError):
        load_watchlist_file(Path("/nonexistent/watchlist.json"))


def test_watchlist_flags_seeded_cves_with_source_metadata(app_bundle):
    with app_bundle.db.session() as session:
        actors = session.scalars(select(ThreatActor)).all()
        assert len(actors) == 3
        mappings = session.scalars(select(ThreatCveMapping)).all()
        assert len(mappings) == 7
        flagged = session.scalars(select(Vulnerability).where(Vulnerability.threat_flag.is_(True))).all()
        assert {v.cve for v in flagged} == {"CVE-2019-0708", "CVE-2020-1472", "CVE-2021-44228"}
        for vuln in flagged:
            assert vuln.threat_as_of == date(2026, 12, 18)
            details = vuln.threat_details
            assert isinstance(details, list) and details
            entry = details[0]
            assert entry["actor_key"] == "lockbit"
            assert entry["source_url"].startswith("https://")
            assert entry["retrieved_at"] == "2026-12-18"
            assert entry["targeting_evidence"]
            for ev in entry["targeting_evidence"]:
                assert ev["source_url"].startswith("https://") and ev["retrieved_at"] == "2026-12-18"
        # Unmatched CVEs keep the watchlist as-of date for an honest
        # "not matched as of <date>" display (never an unqualified "safe").
        unmatched = [v for v in session.scalars(select(Vulnerability)).all() if v.cve and not v.threat_flag]
        assert unmatched and all(v.threat_as_of == date(2026, 12, 18) for v in unmatched)
        # KEV membership exists independently of watchlist flags.
        kev_only = [v for v in session.scalars(select(Vulnerability)).all() if v.kev and not v.threat_flag]
        assert kev_only

        # Syncing an overdue watchlist reports review_overdue.
        payload = json.loads((DATA_DIR / "threat_watchlist.json").read_text())
        payload["next_review_due"] = "2026-01-01"
        stats = apply_watchlist(session, validate_watchlist(payload), now=utcnow())
        assert stats.review_overdue is True
        assert stats.actor_count == 3 and stats.mapping_count == 7
        # Restore the reviewed watchlist.
        restore = sync_watchlist(session, DATA_DIR / "threat_watchlist.json", now=utcnow())
        assert restore.review_overdue is False


# --------------------------------------------------------------------------
# Inventory & seed idempotency / credentials
# --------------------------------------------------------------------------

def test_poc_inventory_composition():
    rows = poc_inventory_rows()
    assert len(rows) == 120
    assert len({r["hostname"] for r in rows}) == 120
    assert len({r["ip_address"] for r in rows}) == 120
    assert all(r["os_family"] == "Windows" for r in rows)
    assert {r["department"] for r in rows} == set(DEPARTMENTS)
    assert {r["environment"] for r in rows} == set(ENVIRONMENTS)
    for dept in DEPARTMENTS:
        subset = [r for r in rows if r["department"] == dept]
        assert len(subset) == 20
        names = {}
        for r in subset:
            names[r["os_name"]] = names.get(r["os_name"], 0) + 1
        assert names == {"Windows 11": 14, "Windows 10": 3, "Windows Server": 3}
        envs = {}
        for r in subset:
            envs[r["environment"]] = envs.get(r["environment"], 0) + 1
        assert envs == {"Production": 12, "Staging": 5, "Development": 3}
        versions = {r["os_version"] for r in subset}
        assert versions == {"23H2", "24H2", "25H2", "21H2", "22H2", "2019", "2022", "2025"}
        # Copy on disk must match generator output for the committed seed.
    disk = list(csv_rows(DATA_DIR / "poc_inventory.csv"))
    assert disk == rows


def csv_rows(path: Path):
    import csv

    with path.open(encoding="utf-8", newline="") as handle:
        yield from csv.DictReader(handle)


def test_inventory_import_handles_unclassified_and_rejects_unknown(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.database_url)
    db.create_all()
    try:
        csv_path = tmp_path / "inventory.csv"
        csv_path.write_text(
            "hostname,ip_address,os_family,os_name,os_version,department,environment,classification_source,inventory_source\n"
            "host-ok,10.0.0.1,Windows,Windows 11,24H2,IT,Production,manual,central_inventory_csv\n"
            "host-blank-dept,10.0.0.2,Windows,Windows 11,24H2,,Production,,central_inventory_csv\n"
            "host-blank-env,10.0.0.3,Windows,Windows 10,22H2,HR,,,central_inventory_csv\n",
            encoding="utf-8",
        )
        with db.session() as session:
            result = import_inventory_csv(session, csv_path)
            assert result.total_rows == 3 and result.created == 3 and result.updated == 0
            assert result.classified == 1 and result.unclassified == 2
            ok = session.scalar(select(Asset).where(Asset.hostname == "host-ok"))
            assert ok.classified_at is not None
            assert sorted(t.slug for t in ok.tags) == ["dept:IT", "env:Production"]
            blank = session.scalar(select(Asset).where(Asset.hostname == "host-blank-dept"))
            assert blank.classified_at is None
            assert blank.classification_source == "unclassified"
            assert [t.slug for t in blank.tags] == ["env:Production"]
            # Re-import updates in place (no duplicates), and changes tags.
            updated = tmp_path / "inventory2.csv"
            updated.write_text(
                "hostname,ip_address,os_family,os_name,os_version,department,environment\n"
                "host-ok,10.0.0.9,Windows,Windows 11,25H2,PowerBI,Staging\n",
                encoding="utf-8",
            )
            second = import_inventory_csv(session, updated)
            assert second.created == 0 and second.updated == 1 and second.tag_changes == 1
            session.refresh(ok)
            assert ok.ip_address == "10.0.0.9" and ok.os_version == "25H2"
            assert sorted(t.slug for t in ok.tags) == ["dept:PowerBI", "env:Staging"]
            # Unknown values and malformed files are rejected.
            bad = tmp_path / "bad.csv"
            bad.write_text(
                "hostname,ip_address,os_family,os_name,os_version,department,environment\n"
                "host-x,10.0.0.4,Windows,Windows 11,24H2,UnknownDept,Production\n",
                encoding="utf-8",
            )
            with pytest.raises(ValueError):
                import_inventory_csv(session, bad)
            bad.write_text("hostname,ip_address\nhost-y,10.0.0.5\n", encoding="utf-8")
            with pytest.raises(ValueError):
                import_inventory_csv(session, bad)
            bad.write_text("hostname,ip_address,os_family,os_name,os_version,department,environment\n,10.0.0.5,Windows,Windows 11,24H2,IT,Production\n", encoding="utf-8")
            with pytest.raises(ValueError):
                import_inventory_csv(session, bad)
    finally:
        db.dispose()


def test_seed_is_idempotent_and_writes_local_only_credentials(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.database_url)
    db.create_all()
    creds_file = tmp_path / "seed_credentials.txt"
    try:
        with db.session() as session:
            first = seed_demo(
                session, settings, credentials_path=creds_file,
                write_credentials=True, now=FIXED_NOW,
            )
            assert first.users.created == len(SEED_USERS) == 11
            assert first.users.existing == 0
            assert first.inventory_total == 120
            assert first.ingested_scans == 4 and first.failed_scans == 0
            assert first.total_findings == 398
            assert first.open_findings == 363
            assert first.accepted_findings == 3
            assert first.resolved_findings == 32
            assert first.threat_flagged_open == 49
            assert first.kev_open == 207
            assert first.patches_loaded == 14
            assert first.watchlist_version == "2026.12.18-poc1"
            assert first.kev_catalog_version is not None
            # Generated one-time passwords are present for all seeded users.
            assert creds_file.exists()
            mode = creds_file.stat().st_mode & 0o777
            assert mode == 0o600
            text = creds_file.read_text()
            for username, *_ in SEED_USERS:
                assert f"{username}: " in text
            for username, raw in first.users.credentials.items():
                assert len(raw) >= 16
                user = session.scalar(select(User).where(User.username == username))
                assert user.password_hash.startswith("$argon2id$")
                assert raw not in user.password_hash
        # Re-run: nothing duplicated.
        with db.session() as session:
            second = seed_demo(
                session, settings, credentials_path=creds_file,
                write_credentials=True, now=FIXED_NOW + timedelta(hours=1),
            )
            assert second.users.created == 0 and second.users.existing == 11
            assert second.users.credentials == {}
            assert second.total_findings == 398
            assert second.accepted_findings == 3
            assert second.ingested_scans == 0
            assert session.scalar(select(func.count(User.id))) == 11
            assert session.scalar(select(func.count(Asset.id))) == 120
            assert session.scalar(select(func.count(Scan.id))) == 4
            assert session.scalar(select(func.count(Finding.id))) == 398
            assert session.scalar(select(func.count(RiskAcceptance.id))) == 4  # 3 active + 1 historical
            assert session.scalar(select(func.count(ThreatActor.id))) == 3
    finally:
        db.dispose()


def test_seed_disabled_and_scoped_accounts(app_bundle, passwords):
    with app_bundle.db.session() as session:
        disabled = session.scalar(select(User).where(User.username == "disabled_user"))
        assert disabled is not None and disabled.is_active is False
        untagged = session.scalar(select(User).where(User.username == "untagged_user"))
        assert untagged is not None and untagged.is_active is True and untagged.tags == []
        hr_staging = session.scalar(select(User).where(User.username == "hr_staging"))
        assert sorted(t.slug for t in hr_staging.tags) == ["dept:HR", "env:Staging"]
        admin = session.scalar(select(User).where(User.username == "admin"))
        assert admin.role == "admin"


# --------------------------------------------------------------------------
# CLI smoke tests
# --------------------------------------------------------------------------

def _cli_env(settings, monkeypatch):
    for key, value in {
        "ANUBIS_DATABASE_URL": settings.database_url,
        "ANUBIS_DATA_DIR": str(settings.data_dir),
        "ANUBIS_EXISTING_DATA_DIR": str(settings.existing_data_dir),
        "ANUBIS_RAW_ARCHIVE_DIR": str(settings.raw_archive_dir),
        "ANUBIS_LOG_LEVEL": "WARNING",
        "ANUBIS_SEED_ADMIN_PASSWORD": "Cli-Admin-Test-Passw0rd!",
    }.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()


def test_cli_seed_overview_and_sync_commands(tmp_path, monkeypatch, capsys):
    settings = make_settings(tmp_path)
    _cli_env(settings, monkeypatch)
    from app import cli

    try:
        assert cli.main(["init-db"]) == 0
        capsys.readouterr()
        assert cli.main(["seed-demo", "--credentials-file", str(tmp_path / "creds.txt")]) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["users_created"] == 11
        assert summary["inventory_assets"] == 120
        assert summary["scans_imported"] == 4
        assert summary["findings_total"] == 398
        assert summary["open_kev"] == 207
        assert summary["patches_loaded"] == 14
        assert summary["credentials_file"] == str(tmp_path / "creds.txt")
        # The admin password supplied via env is never echoed or written to
        # the generated-credentials file; only generated passwords are saved.
        creds = (tmp_path / "creds.txt").read_text()
        assert "Cli-Admin-Test-Passw0rd!" not in creds
        assert "Cli-Admin-Test-Passw0rd!" not in json.dumps(summary)
        assert "admin:" not in creds
        assert "dept_it: " in creds

        assert cli.main(["overview"]) == 0
        overview = json.loads(capsys.readouterr().out)
        assert overview["users"] == 11 and overview["assets"] == 120 and overview["findings"] == 398

        assert cli.main(["sync-kev", "--file", str(DATA_DIR / "kev_snapshot.json")]) == 0
        kev_out = json.loads(capsys.readouterr().out)
        assert kev_out["entries"] == 1861

        assert cli.main(["sync-watchlist", "--file", str(DATA_DIR / "threat_watchlist.json")]) == 0
        wl_out = json.loads(capsys.readouterr().out)
        assert wl_out["version"] == "2026.12.18-poc1" and wl_out["actors"] == 3 and wl_out["mappings"] == 7

        assert cli.main(["sync-patches", "--snapshot", str(DATA_DIR / "msrc_patch_snapshot.json")]) == 0
        patch_out = json.loads(capsys.readouterr().out)
        assert patch_out["applied"] == 14

        # Inventory CLI import from a fresh CSV.
        csv_path = tmp_path / "cli_inventory.csv"
        write_inventory_csv(csv_path, poc_inventory_rows())
        assert cli.main(["import-inventory", str(csv_path)]) == 0
        inv_out = json.loads(capsys.readouterr().out)
        assert inv_out["rows"] == 120 and inv_out["updated"] == 120
    finally:
        get_settings.cache_clear()
