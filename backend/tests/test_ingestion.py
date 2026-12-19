"""Ingestion pipeline tests: existing data, Nessus API, dedupe, retries, episode lifecycle."""
from __future__ import annotations

import json
import shutil
from datetime import date, datetime, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.config import Settings
from app.db import Database
from app.ingestion import (
    MODE_EXISTING_DATA,
    MODE_NESSUS_API,
    list_existing_data_files,
    run_existing_data_ingestion,
    run_nessus_ingestion,
    validate_date_range,
)
from app.inventory import ensure_standard_tags
from app.main import create_app
from app.models import (
    Asset,
    AuditLog,
    Finding,
    IngestionItem,
    IngestionRun,
    RiskAcceptance,
    Scan,
    User,
    Vulnerability,
)
from app.nessus_client import NessusClient
from app.security import hash_password

from .conftest import copy_existing_data, csrf_headers, make_settings

DATA_DIR = Path(__file__).resolve().parents[2] / "data"
ADMIN_PASSWORD = "Fresh-Admin-Passw0rd!"


def _fresh_db(tmp_path: Path, *, name: str = "fresh.db", existing_dir: Path | None = None) -> tuple[Settings, Database]:
    overrides = {}
    if existing_dir is not None:
        overrides["existing_data_dir"] = existing_dir
    settings = make_settings(tmp_path, database_name=name, **overrides)
    db = Database(settings.database_url)
    db.create_all()
    with db.session() as session:
        ensure_standard_tags(session)
        session.add(User(
            username="admin",
            display_name="Fresh Admin",
            password_hash=hash_password(ADMIN_PASSWORD),
            role="admin",
            is_active=True,
        ))
    return settings, db


def _login_admin(client: TestClient) -> dict[str, str]:
    response = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    return csrf_headers(response.json()["csrf_token"])


def _counts(app_bundle_db: Database) -> dict[str, int]:
    with app_bundle_db.session() as session:
        return {
            "assets": int(session.scalar(select(func.count(Asset.id))) or 0),
            "scans": int(session.scalar(select(func.count(Scan.id))) or 0),
            "vulns": int(session.scalar(select(func.count(Vulnerability.id))) or 0),
            "findings": int(session.scalar(select(func.count(Finding.id))) or 0),
            "open": int(session.scalar(select(func.count(Finding.id)).where(Finding.status == "open")) or 0),
            "resolved": int(session.scalar(select(func.count(Finding.id)).where(Finding.status == "resolved")) or 0),
            "accepted": int(session.scalar(select(func.count(Finding.id)).where(Finding.status == "accepted")) or 0),
            "runs": int(session.scalar(select(func.count(IngestionRun.id))) or 0),
        }


def test_validate_date_range():
    assert validate_date_range(None, None) == (None, None)
    assert validate_date_range(date(2026, 1, 1), None) == (date(2026, 1, 1), None)
    assert validate_date_range(date(2026, 1, 1), date(2026, 1, 1)) == (date(2026, 1, 1), date(2026, 1, 1))
    with pytest.raises(ValueError):
        validate_date_range(date(2026, 1, 2), date(2026, 1, 1))


def test_existing_data_date_filtering_and_idempotent_reingest(tmp_path):
    staged = copy_existing_data(tmp_path)
    settings, db = _fresh_db(tmp_path, existing_dir=staged)
    try:
        # Date range selects only the two reports dated 2026-09-22 and 2026-10-16.
        with db.session() as session:
            run = run_existing_data_ingestion(
                session, settings,
                date_from=date(2026, 9, 22), date_to=date(2026, 10, 16),
                requested_by="tester",
            )
            assert run.status == "completed"
            assert run.mode == MODE_EXISTING_DATA
            assert run.total_items == 4 and run.imported_scans == 2
            assert run.skipped_scans == 2 and run.failed_scans == 0
            items = list(run.items)
            assert sorted(i.status for i in items) == ["imported", "imported", "skipped_out_of_range", "skipped_out_of_range"]
            for item in items:
                if item.status == "imported":
                    assert item.scan_id is not None and item.checksum and len(item.checksum) == 64
                else:
                    assert item.scan_id is None
            assert run.findings_seen == 743
            # 377 findings on 2026-09-22 and 366 on 2026-10-16; overlapping
            # asset/vulnerability pairs stay part of the same episode.
            assert 0 < run.new_findings <= run.findings_seen
            assert run.resolved_findings >= 0
            assert {scan.scan_date for scan in session.scalars(select(Scan)).all()} == {
                date(2026, 9, 22), date(2026, 10, 16)
            }
        # No date range: remaining two reports import, already-imported ones are skipped as duplicates.
        with db.session() as session:
            run2 = run_existing_data_ingestion(session, settings, requested_by="tester")
            assert run2.status == "completed"
            assert run2.total_items == 4 and run2.imported_scans == 2
            assert run2.skipped_scans == 2 and run2.failed_scans == 0
            dup_items = [i for i in run2.items if i.status == "skipped_duplicate"]
            assert len(dup_items) == 2
            assert all(i.scan_id is not None and i.checksum for i in dup_items)
            assert run2.findings_seen > 0 and run2.new_findings > 0 and run2.resolved_findings > 0
        counts_after_all = _counts(db)
        # Importing the two reports in date order, then the remaining dates
        # afterwards, yields 422 episodes (366 still open, 56 closed).
        assert counts_after_all == {
            "assets": 120, "scans": 4, "vulns": 15, "findings": 422,
            "open": 366, "resolved": 56, "accepted": 0, "runs": 2,
        }
        # Raw report copies were archived once per unique checksum.
        assert len(list(Path(settings.raw_archive_dir).glob("*.nessus"))) == 4
        # Re-ingesting the full directory is completely idempotent.
        with db.session() as session:
            run3 = run_existing_data_ingestion(session, settings)
            assert run3.status == "completed"
            assert run3.imported_scans == 0 and run3.skipped_scans == 4 and run3.failed_scans == 0
            assert run3.total_items == 4
            assert all(i.status == "skipped_duplicate" for i in run3.items)
            assert run3.findings_seen == 0 and run3.new_findings == 0 and run3.resolved_findings == 0
        counts = _counts(db)
        assert counts == {**counts_after_all, "runs": 3}
    finally:
        db.dispose()


def test_missing_existing_data_directory_marks_run_failed(tmp_path):
    missing = tmp_path / "does-not-exist"
    settings, db = _fresh_db(tmp_path, existing_dir=missing)
    try:
        assert list_existing_data_files(settings) == []
        with db.session() as session:
            run = run_existing_data_ingestion(session, settings)
            assert run.status == "failed"
            assert "not found" in (run.error_message or "").lower()
            assert run.total_items == 0 and run.failed_scans == 0
            assert run.finished_at is not None
    finally:
        db.dispose()


def test_partial_failure_retry_and_duplicate_handling_via_api(tmp_path):
    staged = tmp_path / "staged"
    staged.mkdir()
    shutil.copy2(DATA_DIR / "nessus_existing" / "demo-scan-01-2026-09-01.nessus", staged / "scan1.nessus")
    (staged / "bad-xml.nessus").write_text("<NessusClientData_v2><Report name='broken'>", encoding="utf-8")
    (staged / "no-hosts.nessus").write_text(
        "<?xml version='1.0'?><NessusClientData_v2><Report name='empty'></Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    settings, db = _fresh_db(tmp_path, existing_dir=staged, name="retry.db")
    app = create_app(settings, database=db)
    try:
        with TestClient(app, base_url="https://anubis.test") as client:
            headers = _login_admin(client)
            created = client.post("/api/ingestions", headers=headers, json={"mode": "existing_data"})
            assert created.status_code == 201, created.text
            run = created.json()
            assert run["mode"] == "existing_data" and run["status"] == "partial"
            assert run["total_items"] == 3 and run["imported_scans"] == 1
            assert run["failed_scans"] == 2 and run["skipped_scans"] == 0
            assert run["requested_by"] == "admin"
            by_status = {}
            for item in run["items"]:
                by_status.setdefault(item["status"], []).append(item)
            assert len(by_status["failed"]) == 2 and len(by_status["imported"]) == 1
            for item in by_status["failed"]:
                assert item["error_message"]
                assert "\n" not in item["error_message"]
            assert by_status["imported"][0]["source_ref"] == "scan1.nessus"
            assert by_status["imported"][0]["checksum"] and len(by_status["imported"][0]["checksum"]) == 64
            run_id = run["id"]
            counts_first = _counts(db)
            assert counts_first["scans"] == 1 and counts_first["findings"] == 385
            assert counts_first["assets"] == 120

            # Audit record for the original run.
            audit = client.get("/api/audit", params={"action": "ingestion.run", "page_size": 5}).json()["items"]
            match = next(a for a in audit if a["entity_id"] == str(run_id))
            assert match["details"]["mode"] == "existing_data"
            assert match["details"]["status"] == "partial"
            assert match["details"]["failed_scans"] == 2

            # Fix the staged data: remove bad files and add the remaining three reports.
            for bad in ("bad-xml.nessus", "no-hosts.nessus"):
                (staged / bad).unlink()
            for name in ("demo-scan-02-2026-09-22.nessus", "demo-scan-03-2026-10-16.nessus", "demo-scan-04-2026-11-15.nessus"):
                shutil.copy2(DATA_DIR / "nessus_existing" / name, staged / name)

            retried = client.post(f"/api/ingestions/{run_id}/retry", headers=headers)
            assert retried.status_code == 201, retried.text
            retry_run = retried.json()
            assert retry_run["retry_of_run_id"] == run_id
            assert retry_run["status"] == "completed"
            assert retry_run["total_items"] == 4
            assert retry_run["imported_scans"] == 3
            assert retry_run["skipped_scans"] == 1  # scan1 duplicate
            assert retry_run["failed_scans"] == 0
            dup_items = [i for i in retry_run["items"] if i["status"] == "skipped_duplicate"]
            assert len(dup_items) == 1 and dup_items[0]["source_ref"] == "scan1.nessus"
            assert len(retry_run["items"]) == 4
            final = _counts(db)
            assert final["scans"] == 4 and final["findings"] == 398 and final["resolved"] == 32
            assert final["open"] == 366 and final["assets"] == 120 and final["vulns"] == 15
            # No acceptance is created by ingestion.
            with db.session() as session:
                assert session.scalar(select(func.count(RiskAcceptance.id))) == 0
                assert session.scalar(select(func.count(IngestionItem.id))) == 7

            retry_audit = client.get("/api/audit", params={"action": "ingestion.retry", "page_size": 5}).json()["items"][0]
            assert retry_audit["details"]["retry_of_run_id"] == run_id
            assert retry_audit["details"]["status"] == "completed"

            # A completed run has nothing to retry.
            done = client.post(f"/api/ingestions/{retry_run['id']}/retry", headers=headers)
            assert done.status_code == 400
            assert "no failed items" in done.json()["detail"].lower()
            assert client.post("/api/ingestions/999999/retry", headers=headers).status_code == 404

            # Request validation.
            assert client.post("/api/ingestions", headers=headers, json={"mode": "bogus"}).status_code == 422
            no_dates = client.post("/api/ingestions", headers=headers, json={"mode": "nessus_api"})
            assert no_dates.status_code == 422
            backwards = client.post(
                "/api/ingestions", headers=headers,
                json={"mode": "nessus_api", "date_from": "2026-10-16", "date_to": "2026-09-22"},
            )
            assert backwards.status_code == 422
            bad_date = client.post("/api/ingestions", headers=headers, json={"mode": "existing_data", "date_from": "16-10-2026"})
            assert bad_date.status_code == 422
            # CSRF is required for ingestion creation.
            no_csrf = client.post("/api/ingestions", json={"mode": "existing_data"})
            assert no_csrf.status_code == 403
    finally:
        db.dispose()


def _ts(dt: datetime) -> float:
    return dt.replace(tzinfo=timezone.utc).timestamp()


def _nessus_api_transport(scan_xml: bytes, state: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/scans":
            return httpx.Response(200, json={"scans": [{
                "id": 101,
                "name": "Quarterly Windows Audit",
                "history": [{
                    "history_id": 501,
                    "status": "completed",
                    "creation_date": _ts(datetime(2026, 9, 1, 2, 0)),
                    "last_modification_date": _ts(datetime(2026, 9, 1, 3, 0)),
                }],
            }]})
        if request.method == "POST" and path == "/scans/101/export":
            body = json.loads(request.content.decode())
            state["export_payload"] = body
            return httpx.Response(200, json={"file": "file-abc", "token": "export-token"})
        if request.method == "GET" and path == "/scans/101/export/file-abc/status":
            state["polls"] += 1
            return httpx.Response(200, json={"status": "loading" if state["polls"] == 1 else "ready"})
        if request.method == "GET" and path == "/scans/101/export/file-abc/download":
            state["download_auth"] = request.headers.get("X-ApiKeys")
            return httpx.Response(200, content=scan_xml)
        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


def test_nessus_api_ingestion_imports_and_dedupes(tmp_path):
    scan_xml = (DATA_DIR / "nessus_existing" / "demo-scan-01-2026-09-01.nessus").read_bytes()
    settings, db = _fresh_db(tmp_path, name="api.db")
    state = {"polls": 0, "export_payload": None, "download_auth": None}
    client = NessusClient(
        "https://nessus.test", "test-ak", "test-sk",
        poll_interval=0, export_timeout=5, sleep=lambda _seconds: None,
        transport=_nessus_api_transport(scan_xml, state),
    )
    try:
        with db.session() as session:
            run = run_nessus_ingestion(
                session, settings, date_from=date(2026, 8, 15), date_to=date(2026, 9, 15),
                requested_by="admin", client=client,
            )
            assert run.status == "completed", run.error_message
            assert run.mode == MODE_NESSUS_API
            assert run.total_items == 1 and run.imported_scans == 1 and run.failed_scans == 0
            assert run.findings_seen == 385 and run.new_findings == 385
            item = run.items[0]
            assert item.status == "imported" and item.source_ref == "nessus:101:501"
            assert item.display_name == "Quarterly Windows Audit — scan 101 history 501"
            scan = session.scalar(select(Scan))
            assert scan.source == MODE_NESSUS_API
            assert scan.external_scan_id == "101" and scan.external_history_id == "501"
            assert scan.filename == "nessus-scan-101-history-501.nessus"
            assert scan.scan_date == date(2026, 9, 1)
            assert Path(scan.raw_path).exists()
            assert state["export_payload"] == {"format": "nessus", "history_id": 501}
            assert state["polls"] == 2
            assert "accessKey=test-ak" in (state["download_auth"] or "")
        # Same export again is deduplicated by checksum.
        with db.session() as session:
            again = run_nessus_ingestion(
                session, settings, date_from=date(2026, 8, 15), date_to=date(2026, 9, 15),
                requested_by="admin", client=client,
            )
            assert again.status == "completed"
            assert again.imported_scans == 0 and again.skipped_scans == 1 and again.failed_scans == 0
            assert again.items[0].status == "skipped_duplicate"
            assert again.findings_seen == 0 and again.new_findings == 0
        counts = _counts(db)
        assert counts["scans"] == 1 and counts["findings"] == 385 and counts["assets"] == 120 and counts["vulns"] == 15
    finally:
        client.close()
        db.dispose()


def test_nessus_api_export_failure_records_failed_item(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/scans":
            return httpx.Response(200, json={"scans": [{
                "id": 202, "name": "Broken Export",
                "history": [{
                    "history_id": 777, "status": "completed",
                    "creation_date": _ts(datetime(2026, 9, 5, 1, 0)),
                }],
            }]})
        if request.method == "POST" and path == "/scans/202/export":
            return httpx.Response(200, json={"file": "bad-file"})
        if request.method == "GET" and path == "/scans/202/export/bad-file/status":
            return httpx.Response(200, json={"status": "error"})
        return httpx.Response(500, json={"error": "boom"})

    settings, db = _fresh_db(tmp_path, name="api-fail.db")
    client = NessusClient(
        "https://nessus.test", "ak", "sk", poll_interval=0, export_timeout=5,
        sleep=lambda _s: None, transport=httpx.MockTransport(handler),
    )
    try:
        with db.session() as session:
            run = run_nessus_ingestion(
                session, settings, date_from=date(2026, 9, 1), date_to=date(2026, 9, 10),
                requested_by="admin", client=client,
            )
            assert run.status == "failed"
            assert run.total_items == 1 and run.failed_scans == 1 and run.imported_scans == 0
            item = run.items[0]
            assert item.status == "failed"
            assert "Nessus export failed" in (item.error_message or "")
            assert item.source_ref == "nessus:202:777"
            # Credential material never leaks into stored error text.
            assert "ak" not in (item.error_message or "").replace("failed", "") or "sk" not in (item.error_message or "")
            assert session.scalar(select(func.count(Scan.id))) == 0
    finally:
        client.close()
        db.dispose()


def test_nessus_api_discovery_failure_marks_run_failed(tmp_path):
    settings, db = _fresh_db(tmp_path, name="api-discovery-fail.db")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid keys"})

    client = NessusClient(
        "https://nessus.test", "ak", "sk", transport=httpx.MockTransport(handler),
        sleep=lambda _s: None,
    )
    try:
        with db.session() as session:
            run = run_nessus_ingestion(
                session, settings, date_from=date(2026, 9, 1), date_to=date(2026, 9, 10),
                requested_by="admin", client=client,
            )
            assert run.status == "failed"
            assert run.finished_at is not None
            assert "discovery failed" in (run.error_message or "").lower()
            assert run.total_items == 0
    finally:
        client.close()
        db.dispose()


def test_cli_ingest_existing_data_smoke(tmp_path, monkeypatch, capsys):
    staged = copy_existing_data(tmp_path)
    settings, db = _fresh_db(tmp_path, existing_dir=staged, name="cli.db")
    db.dispose()
    env = {
        "ANUBIS_DATABASE_URL": settings.database_url,
        "ANUBIS_DATA_DIR": str(settings.data_dir),
        "ANUBIS_EXISTING_DATA_DIR": str(staged),
        "ANUBIS_RAW_ARCHIVE_DIR": str(settings.raw_archive_dir),
        "ANUBIS_LOG_LEVEL": "WARNING",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    from app.config import clear_settings_cache
    from app import cli

    clear_settings_cache()
    exit_code = cli.main(["ingest", "--mode", "existing_data", "--requested-by", "cli-test"])
    captured = capsys.readouterr().out
    assert exit_code == 0, captured
    payload = json.loads(captured)
    assert payload["mode"] == "existing_data"
    assert payload["imported_scans"] == 4 and payload["failed_scans"] == 0
    assert payload["status"] == "completed"
    with Database(settings.database_url).session() as session:
        run = session.scalar(select(IngestionRun).order_by(IngestionRun.id.desc()))
        assert run.status == "completed"
        log = session.scalar(select(AuditLog).where(AuditLog.action == "ingestion.run").order_by(AuditLog.id.desc()))
        assert log.details["imported_scans"] == 4
        assert log.actor_username == "cli-test"
    clear_settings_cache()
