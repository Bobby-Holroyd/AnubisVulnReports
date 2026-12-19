"""API-level authentication, RBAC scoping, object-level authorization and audit tests."""
from __future__ import annotations

import csv
import io
import math

import pytest
from sqlalchemy import func, select

from app.models import Asset, AuditLog, Finding, Tag, User, Vulnerability
from app.utils import utcnow

from .conftest import admin_headers, csrf_headers, login


def _login_ok(client, username, passwords):
    code, payload = login(client, username, passwords)
    assert code == 200, (username, payload)
    return payload


def _csrf(client, username, passwords) -> dict[str, str]:
    payload = _login_ok(client, username, passwords)
    return csrf_headers(payload["csrf_token"])


def _all_findings(client, params: dict | None = None) -> list[dict]:
    """Fetch every finding for the current user/filter through the paginated API."""
    params = dict(params or {})
    items: list[dict] = []
    page = 1
    while True:
        response = client.get("/api/findings", params={**params, "page": page, "page_size": 200})
        assert response.status_code == 200, response.text
        body = response.json()
        items.extend(body["items"])
        if page >= body["pages"]:
            break
        page += 1
    assert len(items) == body["total"]
    return items


def _expected_scope_counts(app_bundle, username: str) -> tuple[int, int]:
    with app_bundle.db.session() as session:
        user = session.scalar(select(User).where(User.username == username))
        assert user is not None
        if user.role == "admin":
            assets = int(session.scalar(select(func.count(Asset.id))) or 0)
            findings = int(session.scalar(select(func.count(Finding.id))) or 0)
            return assets, findings
        tag_ids = [tag.id for tag in user.tags]
        if not tag_ids:
            return 0, 0
        assets = int(session.scalar(
            select(func.count(Asset.id)).where(Asset.tags.any(Tag.id.in_(tag_ids)))
        ) or 0)
        findings = int(session.scalar(
            select(func.count(Finding.id))
            .select_from(Finding)
            .join(Asset, Finding.asset_id == Asset.id)
            .where(Asset.tags.any(Tag.id.in_(tag_ids)))
        ) or 0)
        return assets, findings


def test_health_and_security_headers(client):
    response = client.get("/api/health", headers={"X-Request-ID": "req-12345678-abcd"})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "Anubis"
    assert body["database"] == "ok"
    assert body["version"] == "1.0.0"
    headers = response.headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert "Permissions-Policy" in headers
    # A safe incoming correlation ID is echoed; an unsafe one is replaced.
    assert headers["X-Correlation-ID"] == "req-12345678-abcd"
    other = client.get("/api/health", headers={"X-Request-ID": "bad id\r\n"})
    assert other.headers["X-Correlation-ID"] != "bad id\r\n"
    assert len(other.headers["X-Correlation-ID"]) >= 16


def test_cors_only_allows_configured_origin(client):
    allowed = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"
    denied = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in denied.headers


def test_admin_login_response_has_no_password_material(client, passwords):
    code, payload = login(client, "admin", passwords)
    assert code == 200
    assert payload["user"]["username"] == "admin"
    assert payload["user"]["role"] == "admin"
    assert payload["user"]["is_active"] is True
    assert payload["csrf_token"]
    assert "password" not in str(payload).lower()
    cookie = client.cookies.get("anubis_session")
    assert cookie and len(cookie) >= 32
    # The response includes the session cookie attributes in the raw header.
    response = client.post("/api/auth/login", json={"username": "admin", "password": passwords["admin"]})
    set_cookie = response.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie and "samesite=lax" in set_cookie and "path=/" in set_cookie
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["username"] == "admin"
    assert "password_hash" not in me.text and "argon2" not in me.text


def test_unauthenticated_requests_are_rejected(client):
    for path in ("/api/auth/me", "/api/assets", "/api/findings", "/api/metrics/summary", "/api/meta",
                 "/api/threat-watchlist", "/api/audit", "/api/ingestions", "/api/findings/export.csv"):
        response = client.get(path)
        assert response.status_code == 401, path
    mutate = client.post("/api/auth/logout")
    assert mutate.status_code == 401
    accept = client.post("/api/findings/1/accept", json={"reason": "why not", "owner": "Owner", "expires_on": "2099-01-01"})
    assert accept.status_code == 401


def test_seeded_rbac_asset_and_finding_counts(client, app_bundle, passwords):
    expected_assets = {
        "admin": 120,
        "dept_it": 20,
        "dept_powerbi": 20,
        "dept_hr": 20,
        "dept_salesusedevices": 20,
        "dept_entradevices": 20,
        "dept_compliancedevices": 20,
        "env_production": 72,
        "hr_staging": 45,
        "untagged_user": 0,
    }
    for username, asset_count in expected_assets.items():
        _login_ok(client, username, passwords)
        assets = client.get("/api/assets")
        assert assets.status_code == 200, username
        assert assets.json()["total"] == asset_count, username
        assert len(assets.json()["items"]) == asset_count, username
        db_assets, db_findings = _expected_scope_counts(app_bundle, username)
        assert db_assets == asset_count, username
        findings = client.get("/api/findings", params={"page_size": 1})
        assert findings.status_code == 200, username
        assert findings.json()["total"] == db_findings, username
        summary = client.get("/api/metrics/summary")
        assert summary.status_code == 200, username
        body = summary.json()
        assert body["total_findings"] == db_findings, username
        assert sum(body["status_counts"].values()) == db_findings, username
        assert sum(body["open_by_band"].values()) == body["open_total"], username
        assert sum(body["open_by_department"].values()) == body["open_total"], username
        assert sum(body["open_by_environment"].values()) == body["open_total"], username
        assert sum(body["patch_status_open"].values()) == body["open_total"], username
        assert sum(body["status_counts"].values()) == body["total_findings"]
        assert body["mttr"]["resolved_count"] == body["resolved_total"]
        if username == "admin":
            assert body["total_findings"] == 398
            assert body["status_counts"] == {"open": 363, "accepted": 3, "resolved": 32}
            assert body["open_total"] == 363
            assert body["threat_open"] == 49
            assert body["kev_open"] == 207
            assert len(body["top_assets"]) <= 5
            assert body["top_assets"][0]["open_count"] >= body["top_assets"][-1]["open_count"]
            assert len(body["top_vulnerabilities"]) <= 6
        else:
            assert body["total_findings"] != 398
    client.post("/api/auth/logout", headers=_csrf(client, "admin", passwords))


@pytest.mark.parametrize("username", ["dept_it", "dept_powerbi", "dept_hr", "dept_salesusedevices",
                                      "dept_entradevices", "dept_compliancedevices", "env_production",
                                      "hr_staging", "untagged_user"])
def test_non_admin_cannot_use_admin_endpoints(client, passwords, username):
    headers = _csrf(client, username, passwords)
    for path in ("/api/audit", "/api/ingestions", "/api/ingestions/1"):
        response = client.get(path)
        assert response.status_code == 403, (username, path)
        assert response.json()["detail"] == "Administrator role required"
    # Mutation endpoints are also admin-only.
    ingest = client.post("/api/ingestions", headers=headers, json={"mode": "existing_data"})
    assert ingest.status_code == 403
    finding_id = client.get("/api/findings", params={"page_size": 1, "status": "open"}).json()
    if finding_id["items"]:
        accept = client.post(
            f"/api/findings/{finding_id['items'][0]['id']}/accept",
            headers=headers,
            json={"reason": "Not allowed for this role", "owner": "Someone", "expires_on": "2099-01-01"},
        )
        assert accept.status_code == 403


def test_admin_endpoints_work_for_admin(client, passwords):
    headers = _csrf(client, "admin", passwords)
    audit = client.get("/api/audit", params={"page_size": 5})
    assert audit.status_code == 200
    assert audit.json()["total"] >= 1
    assert len(audit.json()["items"]) == 5
    runs = client.get("/api/ingestions")
    assert runs.status_code == 200
    assert len(runs.json()["items"]) >= 1
    first = runs.json()["items"][0]
    detail = client.get(f"/api/ingestions/{first['id']}")
    assert detail.status_code == 200
    assert len(detail.json()["items"]) >= 1
    assert client.get("/api/ingestions/999999").status_code == 404
    assert client.get("/api/audit", params={"action": "auth.login"}).status_code == 200
    assert headers["X-CSRF-Token"]


def test_non_admin_cannot_read_or_accept_out_of_scope_findings_and_assets(client, app_bundle, passwords):
    # Pick an IT finding/asset as admin, then attempt access as HR.
    _csrf(client, "admin", passwords)
    it_items = client.get("/api/findings", params={"department": "IT", "page_size": 5}).json()["items"]
    assert it_items
    it_finding = it_items[0]
    it_asset_id = it_finding["asset"]["id"]
    assert it_finding["asset"]["department"] == "IT"

    hr_headers = _csrf(client, "dept_hr", passwords)
    assert client.get(f"/api/findings/{it_finding['id']}").status_code == 404
    assert client.get(f"/api/assets/{it_asset_id}").status_code == 404
    # Admin-only workflow also blocks direct mutation attempts.
    response = client.post(
        f"/api/findings/{it_finding['id']}/accept",
        headers=hr_headers,
        json={"reason": "Cross-scope acceptance attempt", "owner": "Bad Actor", "expires_on": "2099-01-01"},
    )
    assert response.status_code == 403


def test_asset_detail_and_counts_are_scoped(client, passwords):
    _csrf(client, "admin", passwords)
    listing = client.get("/api/assets").json()
    assert listing["summary"] == {"total": 120, "classified": 120, "unclassified": 0}
    assert listing["vocabulary"]["departments"] == sorted(
        ["IT", "PowerBI", "HR", "SalesUseDevices", "EntraDevices", "ComplianceDevices"]
    )
    assert listing["vocabulary"]["environments"] == ["Development", "Production", "Staging"]
    item = listing["items"][0]
    detail = client.get(f"/api/assets/{item['id']}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["hostname"] == item["hostname"]
    assert body["classified"] is True
    assert set(body["counts"]) == {"open", "accepted", "resolved"}
    assert sum(body["counts"].values()) >= 1

    _csrf(client, "dept_hr", passwords)
    hr_assets = client.get("/api/assets", params={"q": item["hostname"]})
    assert hr_assets.status_code == 200
    # The admin-picked asset may or may not be HR; HR must never see a non-HR asset.
    if item["department"] != "HR":
        assert hr_assets.json()["total"] == 0
        assert client.get(f"/api/assets/{item['id']}").status_code == 404
    hr_list = client.get("/api/assets").json()
    assert hr_list["total"] == 20
    assert all(a["department"] == "HR" for a in hr_list["items"])


def test_asset_filters(client, passwords):
    _csrf(client, "admin", passwords)
    hr = client.get("/api/assets", params={"department": "HR"}).json()
    assert hr["total"] == 20
    staging = client.get("/api/assets", params={"environment": "Staging"}).json()
    assert staging["total"] == 30
    both = client.get("/api/assets", params={"department": "HR", "environment": "Staging"}).json()
    assert both["total"] == 5
    assert all(a["department"] == "HR" and a["environment"] == "Staging" for a in both["items"])
    win11 = client.get("/api/assets", params={"q": "WIN11"}).json()
    assert win11["total"] == 84
    assert all("win11" in a["hostname"] for a in win11["items"])
    q_ip = client.get("/api/assets", params={"q": "10.20."}).json()
    assert q_ip["total"] == 20
    none = client.get("/api/assets", params={"department": "IT", "environment": "Development", "q": "win11"}).json()
    assert none["total"] == 2


def test_disabled_user_is_rejected_and_audited(client, app_bundle, passwords):
    code, payload = login(client, "disabled_user", passwords)
    assert code == 401
    assert payload["detail"] == "Invalid username or password."
    assert client.cookies.get("anubis_session") is None
    with app_bundle.db.session() as session:
        log = session.scalar(
            select(AuditLog).where(AuditLog.action == "auth.login_failed").order_by(AuditLog.id.desc())
        )
        assert log is not None
        assert log.actor_username == "disabled_user"
        assert log.details["reason"] == "disabled"


def test_unknown_and_bad_password_get_same_generic_error(client, passwords):
    code_unknown, body_unknown = login(client, "no_such_user", password="whatever-password")
    assert code_unknown == 401 and body_unknown["detail"] == "Invalid username or password."
    code_bad, body_bad = login(client, "dept_it", password="wrong-password")
    assert code_bad == 401 and body_bad["detail"] == "Invalid username or password."
    assert body_unknown == body_bad
    # Still not authenticated.
    assert client.get("/api/auth/me").status_code == 401


def test_logout_requires_csrf_and_invalidates_session(client, passwords):
    headers = _csrf(client, "dept_hr", passwords)
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.get("/api/auth/me").status_code == 200  # failed CSRF did not log out
    ok = client.post("/api/auth/logout", headers=headers)
    assert ok.status_code == 200 and ok.json() == {"ok": True}
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/assets").status_code == 401


def test_untagged_user_sees_nothing(client, passwords):
    headers = _csrf(client, "untagged_user", passwords)
    assert client.get("/api/assets").json()["items"] == []
    assert client.get("/api/findings").json()["total"] == 0
    assert client.get("/api/metrics/summary").json()["total_findings"] == 0
    export = client.get("/api/findings/export.csv")
    assert export.status_code == 200
    rows = list(csv.DictReader(io.StringIO(export.content.decode("utf-8-sig"))))
    assert rows == []
    assert export.text.count("\r\n") >= 1
    assert client.post("/api/auth/logout", headers=headers).status_code == 200


def test_summary_pagination_and_top_lists(client, passwords):
    _csrf(client, "admin", passwords)
    page1 = client.get("/api/findings", params={"page": 1, "page_size": 10}).json()
    page2 = client.get("/api/findings", params={"page": 2, "page_size": 10}).json()
    assert page1["total"] == 398
    assert page1["pages"] == math.ceil(398 / 10)
    assert len(page1["items"]) == 10 and len(page2["items"]) == 10
    ids1 = {item["id"] for item in page1["items"]}
    ids2 = {item["id"] for item in page2["items"]}
    assert ids1.isdisjoint(ids2)

    # Default sort: VPR score descending (nulls last), then CVSS descending.
    def sort_key(item):
        vuln = item["vulnerability"]
        vpr = vuln["vpr_score"]
        cvss = vuln["cvss_score"]
        return (0 if vpr is not None else 1, -(vpr or 0), 0 if cvss is not None else 1, -(cvss or 0))

    items = client.get("/api/findings", params={"page_size": 50}).json()["items"]
    keys = [sort_key(item) for item in items]
    assert keys == sorted(keys)

    summary = client.get("/api/metrics/summary").json()
    assert summary["open_by_band"]["Critical"] + summary["open_by_band"]["High"] + \
        summary["open_by_band"]["Medium"] + summary["open_by_band"]["Low"] + \
        summary["open_by_band"]["Unknown"] == summary["open_total"]
    top_asset = summary["top_assets"][0]
    assert top_asset["open_count"] >= 1
    assert top_asset["highest_band"] in ("Critical", "High", "Medium", "Low", "Unknown")
    top_vuln = summary["top_vulnerabilities"][0]
    assert top_vuln["open_count"] >= 1
    open_counts = [v["open_count"] for v in summary["top_vulnerabilities"]]
    assert open_counts == sorted(open_counts, reverse=True)


def test_filters_and_csv_export_are_consistent(client, passwords):
    headers = _csrf(client, "admin", passwords)
    cases = [
        ("vpr_bands_high", {"vpr_band": "Critical,High", "status": "open"}),
        ("dept_env", {"department": "HR", "environment": "Staging"}),
        ("threat", {"threat_flag": "true", "status": "open"}),
        ("kev", {"kev": "true"}),
        ("patch_unknown", {"patch_status": "unknown"}),
        ("cvss", {"cvss_min": 9.0, "cvss_max": 10.0}),
        ("search_log4j", {"q": "log4j"}),
        ("dates", {"date_from": "2026-10-01", "date_to": "2026-11-30"}),
        ("status_open", {"status": "open"}),
        ("status_resolved", {"status": "resolved"}),
        ("status_accepted", {"status": "accepted"}),
        ("combined", {"department": "IT,HR", "kev": "true", "status": "open", "vpr_band": "Critical,High"}),
    ]
    for label, params in cases:
        listing = client.get("/api/findings", params={**params, "page_size": 1}).json()
        all_rows = _all_findings(client, params)
        export = client.get("/api/findings/export.csv", params=params)
        assert export.status_code == 200, (label, export.text[:200])
        assert export.headers["content-type"].startswith("text/csv")
        assert "attachment" in export.headers["content-disposition"]
        assert export.headers["cache-control"] == "no-store"
        reader = csv.DictReader(io.StringIO(export.content.decode("utf-8-sig")))
        rows = list(reader)
        assert reader.fieldnames is not None and len(reader.fieldnames) == 28, label
        assert len(rows) == listing["total"], label
        assert [int(r["Finding ID"]) for r in rows] == [item["id"] for item in all_rows], label
        for row in rows:
            assert None not in row and None not in row.values(), label
        # Audit row is written for each export with the applied filter set.
        audit = client.get("/api/audit", params={"action": "findings.csv_exported", "page_size": 1}).json()["items"][0]
        assert audit["actor_username"] == "admin"
        assert audit["details"]["row_count"] == listing["total"]
        assert audit["details"]["filters"]["statuses"] == ([params["status"]] if "status" in params else [])
        if "vpr_band" in params:
            assert audit["details"]["filters"]["vpr_bands"] == params["vpr_band"].split(",")

    # A few concrete invariants on exported rows.
    open_high = list(csv.DictReader(io.StringIO(
        client.get("/api/findings/export.csv", params={"vpr_band": "Critical,High", "status": "open"}).content.decode("utf-8-sig")
    )))
    assert open_high and all(r["VPR Band"] in ("Critical", "High") for r in open_high)
    assert all(r["Status"] == "open" for r in open_high)
    assert all(r["VPR Score"] and float(r["VPR Score"]) >= 7.0 for r in open_high)
    accepted = list(csv.DictReader(io.StringIO(
        client.get("/api/findings/export.csv", params={"status": "accepted"}).content.decode("utf-8-sig")
    )))
    assert len(accepted) == 3
    assert all(r["Accepted Reason"] and r["Accepted Owner"] and r["Acceptance Expires"] for r in accepted)
    resolved = list(csv.DictReader(io.StringIO(
        client.get("/api/findings/export.csv", params={"status": "resolved"}).content.decode("utf-8-sig")
    )))
    assert len(resolved) == 32
    assert all(r["Resolved At"] and not r["Accepted Reason"] for r in resolved)
    unknown_patch = list(csv.DictReader(io.StringIO(
        client.get("/api/findings/export.csv", params={"patch_status": "unknown"}).content.decode("utf-8-sig")
    )))
    assert unknown_patch and all(r["Patch Availability"] == "unknown" for r in unknown_patch)
    assert {r["CVE"] for r in unknown_patch} >= {"CVE-2021-44228"}
    # Every exported row carries the threat/KEV/version evidence columns.
    every = list(csv.DictReader(io.StringIO(
        client.get("/api/findings/export.csv").content.decode("utf-8-sig")
    )))
    assert len(every) == 398
    flagged = [r for r in every if r["Mortgage Broker Threat Flag"] == "Yes"]
    assert flagged and all(r["Threat Actors"] and r["Threat Source URLs"].startswith("http") for r in flagged)
    assert all(r["CVSS Version"] in ("2.0", "3.0", "3.1", "4.0", "") for r in every)
    for row in every:
        assert row["Patch Availability"] in ("available", "not_yet_available", "unknown")


def test_csv_export_is_scoped_for_non_admin_and_formula_injection_is_neutralised(client, app_bundle, passwords):
    # Scope: HR user export only contains HR assets, and matches the scoped total.
    hr_headers = _csrf(client, "dept_hr", passwords)
    export = client.get("/api/findings/export.csv")
    assert export.status_code == 200
    rows = list(csv.DictReader(io.StringIO(export.content.decode("utf-8-sig"))))
    _, expected_findings = _expected_scope_counts(app_bundle, "dept_hr")
    assert len(rows) == expected_findings
    assert rows and all(r["Department"] == "HR" for r in rows)

    # Cross-scope: HR + Staging user sees rows where Department is HR or Environment is Staging.
    _csrf(client, "hr_staging", passwords)
    mixed = list(csv.DictReader(io.StringIO(
        client.get("/api/findings/export.csv").content.decode("utf-8-sig")
    )))
    _, expected_mixed = _expected_scope_counts(app_bundle, "hr_staging")
    assert len(mixed) == expected_mixed
    assert all(r["Department"] == "HR" or r["Environment"] == "Staging" for r in mixed)
    assert {r["Department"] for r in mixed} >= {"HR"}
    assert {r["Environment"] for r in mixed} >= {"Staging"}

    # Formula injection neutralisation through a real acceptance stored in the DB.
    admin = _csrf(client, "admin", passwords)
    open_item = client.get("/api/findings", params={"status": "open", "page_size": 1}).json()["items"][0]
    accept = client.post(
        f"/api/findings/{open_item['id']}/accept",
        headers=admin,
        json={
            "reason": "=HYPERLINK(\"http://evil.example\",\"click\")",
            "owner": "+cmd|' /C calc'!A0",
            "expires_on": "2099-12-31",
        },
    )
    assert accept.status_code == 200, accept.text
    csv_text = client.get("/api/findings/export.csv", params={"status": "accepted"}).content.decode("utf-8-sig")
    exported = list(csv.DictReader(io.StringIO(csv_text)))
    target = next(r for r in exported if int(r["Finding ID"]) == open_item["id"])
    assert target["Accepted Reason"].startswith("'=")
    assert target["Accepted Owner"].startswith("'+")
    assert target["Mortgage Broker Threat Flag"] in ("Yes", "No")


def test_export_bad_filter_parameters_are_rejected(client, passwords):
    _csrf(client, "admin", passwords)
    assert client.get("/api/findings/export.csv", params={"cvss_min": 11}).status_code == 422
    assert client.get("/api/findings", params={"page_size": 0}).status_code == 422
    assert client.get("/api/findings", params={"page_size": 500}).status_code == 422
    assert client.get("/api/findings", params={"page": 0}).status_code == 422
    assert client.get("/api/findings/999999").status_code == 404
    assert client.get("/api/findings/abc").status_code == 422
    assert client.get("/api/findings/export.csv", params={"date_from": "not-a-date"}).status_code == 422


def test_audit_log_is_append_only(client, app_bundle, passwords):
    _csrf(client, "admin", passwords)
    with app_bundle.db.session() as session:
        row = session.scalar(select(AuditLog).order_by(AuditLog.id))
        before = row.action
        row.action = "tampered"
        with pytest.raises(RuntimeError, match="append-only"):
            session.commit()
        session.rollback()
        row = session.scalar(select(AuditLog).order_by(AuditLog.id))
        assert row.action == before
        session.delete(row)
        with pytest.raises(RuntimeError, match="append-only"):
            session.commit()
        session.rollback()
        assert session.get(AuditLog, row.id) is not None
    # No API surface exists for modifying or deleting audit records.
    assert client.put("/api/audit/1", json={}).status_code in (404, 405)
    assert client.delete("/api/audit/1").status_code in (404, 405)
    assert client.patch("/api/audit/1", json={}).status_code in (404, 405)


def test_sensitive_audit_details_are_redacted(client, app_bundle, passwords):
    from app.audit import write_audit

    with app_bundle.db.session() as session:
        row = write_audit(
            session,
            "test.redaction",
            actor_username="system:test",
            details={
                "password": "hunter2-secret",
                "api_secret_key": "super-secret",
                "nested": {"csrf_token": "abc", "safe": "visible-value"},
                "items": [{"authorization": "Bearer xyz"}],
            },
        )
        session.flush()
        row_id = row.id
    _csrf(client, "admin", passwords)
    items = client.get("/api/audit", params={"action": "test.redaction", "page_size": 5}).json()["items"]
    target = next(i for i in items if i["id"] == row_id)
    assert target["details"]["password"] == "[redacted]"
    assert target["details"]["api_secret_key"] == "[redacted]"
    assert target["details"]["nested"] == {"csrf_token": "[redacted]", "safe": "visible-value"}
    assert target["details"]["items"] == [{"authorization": "[redacted]"}]
    assert "hunter2" not in str(target) and "super-secret" not in str(target)


def test_meta_and_threat_watchlist_endpoints(client, passwords):
    _csrf(client, "dept_it", passwords)
    meta = client.get("/api/meta")
    assert meta.status_code == 200
    body = meta.json()
    assert body["app_name"] == "Anubis"
    assert body["departments"] == ["IT", "PowerBI", "HR", "SalesUseDevices", "EntraDevices", "ComplianceDevices"]
    assert body["environments"] == ["Production", "Staging", "Development"]
    assert body["vpr_bands"] == ["Low", "Medium", "High", "Critical", "Unknown"]
    assert body["patch_statuses"] == ["available", "not_yet_available", "unknown"]
    assert body["capabilities"] == {"acceptance_workflow": False, "reports": False, "audit_log": False}
    assert body["intel"]["actors_loaded"] == 3
    assert body["intel"]["mappings_loaded"] == 7
    assert body["intel"]["evidence_loaded"] == 6
    assert body["intel"]["kev_entries"] == 1861
    assert body["intel"]["watchlist"]["version"] == "2026.12.18-poc1"
    assert body["intel"]["watchlist"]["actors_in_file"] == 3
    assert body["intel"]["watchlist"]["mappings_in_file"] == 7

    watch = client.get("/api/threat-watchlist")
    assert watch.status_code == 200
    data = watch.json()
    assert data["name"] == "Anubis Mortgage Threat Watchlist"
    assert data["actor_count"] == 3
    assert data["mapping_count"] == 7
    assert set(a["name"] for a in data["actors"]) == {"Interlock", "BrainCipher", "LockBit"}
    assert "CVE-2019-0708" in data["flagged_cves"] and "CVE-2021-44228" in data["flagged_cves"]
    assert "CVE-2026-20131" in data["flagged_cves"]
    for actor in data["actors"]:
        assert actor["targeting_evidence"], actor["name"]
        for ev in actor["targeting_evidence"]:
            assert ev["source_url"].startswith("https://")
            assert ev["retrieved_at"] == "2026-12-18"
            assert ev["published_date"]
        for mapping in actor["cve_mappings"]:
            assert mapping["source_url"].startswith("https://")
            assert mapping["retrieved_at"] == "2026-12-18"
            assert mapping["title"]
    interlock = next(a for a in data["actors"] if a["key"] == "interlock")
    assert [m["cve"] for m in interlock["cve_mappings"]] == ["CVE-2026-20131"]
    lockbit = next(a for a in data["actors"] if a["key"] == "lockbit")
    assert {m["cve"] for m in lockbit["cve_mappings"]} == {
        "CVE-2018-13379", "CVE-2019-0708", "CVE-2020-1472",
        "CVE-2021-44228", "CVE-2023-27350", "CVE-2023-4966",
    }
    braincipher = next(a for a in data["actors"] if a["key"] == "braincipher")
    assert braincipher["cve_mappings"] == []
    assert any("never" in note.lower() for note in data["notes"])


def test_api_meta_capabilities_for_admin(client, passwords):
    _csrf(client, "admin", passwords)
    meta = client.get("/api/meta").json()
    assert meta["capabilities"] == {"acceptance_workflow": True, "reports": True, "audit_log": True}
