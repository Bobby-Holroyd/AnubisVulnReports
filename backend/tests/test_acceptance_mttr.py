"""Risk-acceptance workflow and MTTR (mean time to remediate) tests."""
from __future__ import annotations

from datetime import date, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.acceptance import AcceptanceError, accept_finding, revoke_finding_acceptance
from app.metrics import (
    FindingFilters,
    acceptance_seconds,
    active_acceptance,
    compute_summary,
    episode_open_seconds,
    mttr_stats,
    query_findings,
    sync_acceptance_states,
)
from app.models import Finding, RiskAcceptance, User, Vulnerability
from app.utils import utcnow

from .conftest import admin_headers, csrf_headers, login


def _find_by_host_cve(session, hostname: str, cve: str):
    return session.scalars(
        select(Finding)
        .options(selectinload(Finding.acceptances))
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .join(Finding.asset)
        .where(Finding.asset.has(hostname=hostname), Vulnerability.cve == cve)
        .order_by(Finding.id)
    ).all()


def _admin(client, passwords) -> dict[str, str]:
    return admin_headers(client, passwords)


def test_seeded_active_acceptances_are_visible_but_out_of_open_backlog(client, passwords):
    _admin(client, passwords)
    summary = client.get("/api/metrics/summary").json()
    assert summary["status_counts"] == {"open": 363, "accepted": 3, "resolved": 32}
    assert summary["total_findings"] == 398
    assert summary["open_total"] == 363 and summary["accepted_total"] == 3 and summary["resolved_total"] == 32
    assert summary["open_by_band"]["Critical"] + summary["open_by_band"]["High"] <= summary["open_total"]

    accepted = client.get("/api/findings", params={"status": "accepted", "page_size": 50}).json()
    assert accepted["total"] == 3
    expected_floor = {
        ("it-win11-23h2-02", "CVE-2025-21298"): "2027-06-30",
        ("hr-win11-24h2-02", "CVE-2024-49138"): "2027-03-31",
        ("salesusedevices-win11-25h2-01", "CVE-2025-24054"): "2027-01-31",
    }
    seen = set()
    min_expiry = (utcnow().date() + timedelta(days=90)).isoformat()
    for item in accepted["items"]:
        assert item["status"] == "accepted"
        acceptance = item["acceptance"]
        assert acceptance is not None and acceptance["active"] is True
        assert acceptance["reason"] and acceptance["owner"]
        assert acceptance["accepted_by"] == "admin"
        assert acceptance["revoked_at"] is None
        assert len(item["acceptance_history"]) == 1
        assert item["resolved_at"] is None
        host = item["asset"]["hostname"]
        cve = item["vulnerability"]["cve"]
        key = (host, cve)
        seen.add(key)
        # Seed never shortens an acceptance below 90 days from seeding.
        assert acceptance["expires_at"][:10] >= min_expiry
        assert acceptance["expires_at"][:10] >= expected_floor[key]
        # Accepted findings remain visible by direct id and via unfiltered listing.
        assert client.get(f"/api/findings/{item['id']}").status_code == 200
        detail = client.get(f"/api/findings/{item['id']}").json()
        assert detail["acceptance"]["reason"] == acceptance["reason"]
        # Not in the open backlog.
        open_ids = {row["id"] for row in client.get("/api/findings", params={"status": "open", "page_size": 200}).json()["items"]}
        assert item["id"] not in open_ids
    assert seen == set(expected_floor)
    # The three accepted findings are absent from open_by_department counts but the assets remain in scope.
    hr_assets = client.get("/api/assets", params={"q": "hr-win11-24h2-02"}).json()["items"]
    assert hr_assets and hr_assets[0]["counts"]["accepted"] == 1


def test_accept_and_revoke_workflow_changes_backlog_and_audit(client, passwords):
    headers = _admin(client, passwords)
    before = client.get("/api/metrics/summary").json()
    open_items = client.get("/api/findings", params={"status": "open", "page_size": 20}).json()["items"]
    target = open_items[0]
    finding_id = target["id"]
    band = target["vulnerability"]["vpr_band"]
    expires_on = (date.today() + timedelta(days=30)).isoformat()

    # CSRF is mandatory on the mutation.
    no_csrf = client.post(
        f"/api/findings/{finding_id}/accept",
        json={"reason": "Missing CSRF header", "owner": "No One", "expires_on": expires_on},
    )
    assert no_csrf.status_code == 403
    bad_csrf = client.post(
        f"/api/findings/{finding_id}/accept",
        headers={"X-CSRF-Token": "not-the-token"},
        json={"reason": "Wrong CSRF header", "owner": "No One", "expires_on": expires_on},
    )
    assert bad_csrf.status_code == 403

    response = client.post(
        f"/api/findings/{finding_id}/accept",
        headers=headers,
        json={
            "reason": "Compensating controls documented for this host",
            "owner": "Security Operations Lead",
            "expires_on": expires_on,
        },
    )
    assert response.status_code == 200, response.text
    accepted = response.json()
    assert accepted["status"] == "accepted"
    assert accepted["acceptance"]["active"] is True
    assert accepted["acceptance"]["reason"] == "Compensating controls documented for this host"
    assert accepted["acceptance"]["owner"] == "Security Operations Lead"
    assert accepted["acceptance"]["accepted_by"] == "admin"
    assert accepted["acceptance"]["expires_at"].startswith(expires_on)
    assert len(accepted["acceptance_history"]) == 1
    assert accepted["resolved_at"] is None

    after = client.get("/api/metrics/summary").json()
    assert after["open_total"] == before["open_total"] - 1
    assert after["accepted_total"] == before["accepted_total"] + 1
    assert after["total_findings"] == before["total_findings"]
    assert after["open_by_band"][band] == before["open_by_band"][band] - 1
    assert after["mttr"] == before["mttr"]  # acceptance never counts as remediation
    assert client.get("/api/findings", params={"status": "accepted", "page_size": 1}).json()["total"] == 4
    # Still visible in the default listing (all statuses) and by direct lookup.
    detail = client.get(f"/api/findings/{finding_id}").json()
    assert detail["status"] == "accepted"
    assert finding_id in {item["id"] for item in client.get("/api/findings", params={"page_size": 200, "q": target["asset"]["hostname"]}).json()["items"]}

    # A second active acceptance on the same finding is refused.
    duplicate = client.post(
        f"/api/findings/{finding_id}/accept",
        headers=headers,
        json={"reason": "Second acceptance attempt", "owner": "Someone Else", "expires_on": expires_on},
    )
    assert duplicate.status_code == 400
    assert "already has an active risk acceptance" in duplicate.json()["detail"]

    # Revoke requires CSRF and returns the finding to the open backlog.
    assert client.post(f"/api/findings/{finding_id}/acceptance/revoke").status_code == 403
    revoked = client.post(f"/api/findings/{finding_id}/acceptance/revoke", headers=headers)
    assert revoked.status_code == 200, revoked.text
    revoked_body = revoked.json()
    assert revoked_body["status"] == "open"
    assert revoked_body["acceptance"] is None
    assert len(revoked_body["acceptance_history"]) == 1
    history = revoked_body["acceptance_history"][0]
    assert history["active"] is False and history["revoked_at"] is not None and history["revoked_by"] == "admin"
    assert client.get("/api/findings", params={"status": "accepted", "page_size": 1}).json()["total"] == 3
    restored = client.get("/api/metrics/summary").json()
    assert restored["open_total"] == before["open_total"]
    assert restored["accepted_total"] == before["accepted_total"]
    assert restored["open_by_band"][band] == before["open_by_band"][band]
    # Revoking again is refused.
    again = client.post(f"/api/findings/{finding_id}/acceptance/revoke", headers=headers)
    assert again.status_code == 400

    # Audit trail exists for the acceptance and revocation.
    accepted_log = client.get("/api/audit", params={"action": "finding.risk_accepted", "page_size": 1}).json()["items"][0]
    assert accepted_log["entity_id"] == str(finding_id)
    assert accepted_log["actor_username"] == "admin"
    assert accepted_log["details"]["owner"] == "Security Operations Lead"
    revoked_log = client.get("/api/audit", params={"action": "finding.risk_acceptance_revoked", "page_size": 1}).json()["items"][0]
    assert revoked_log["entity_id"] == str(finding_id)
    assert revoked_log["actor_username"] == "admin"


def test_acceptance_validation_errors(client, passwords):
    headers = _admin(client, passwords)
    open_item = client.get("/api/findings", params={"status": "open", "page_size": 1}).json()["items"][0]
    resolved_item = client.get("/api/findings", params={"status": "resolved", "page_size": 1}).json()["items"][0]
    future = (date.today() + timedelta(days=30)).isoformat()
    past = (date.today() - timedelta(days=1)).isoformat()
    url = f"/api/findings/{open_item['id']}/accept"

    # Whitespace-only reason/owner pass schema min length but are rejected by the workflow.
    assert client.post(url, headers=headers, json={"reason": "   ", "owner": "Someone", "expires_on": future}).status_code == 400
    assert client.post(url, headers=headers, json={"reason": "Valid reason", "owner": "  ", "expires_on": future}).status_code == 400
    # Too-short values are rejected by request validation.
    assert client.post(url, headers=headers, json={"reason": "x", "owner": "Someone", "expires_on": future}).status_code == 422
    assert client.post(url, headers=headers, json={"reason": "Valid reason", "owner": "x", "expires_on": future}).status_code == 422
    # Missing fields / bad date are rejected by validation.
    assert client.post(url, headers=headers, json={"reason": "Valid reason", "owner": "Someone"}).status_code == 422
    assert client.post(url, headers=headers, json={"reason": "Valid reason", "owner": "Someone", "expires_on": "not-a-date"}).status_code == 422
    # Expiry must be in the future.
    expired = client.post(url, headers=headers, json={"reason": "Already expired", "owner": "Someone", "expires_on": past})
    assert expired.status_code == 400 and "future" in expired.json()["detail"].lower()
    # An expiry date of today is allowed: it is interpreted as end-of-day (still in the future).
    today = client.post(url, headers=headers, json={"reason": "Expires at end of today", "owner": "Someone", "expires_on": date.today().isoformat()})
    assert today.status_code == 200
    assert today.json()["acceptance"]["expires_at"].startswith(date.today().isoformat())
    # Clean up so later assertions in this test see the original open finding.
    assert client.post(f"/api/findings/{open_item['id']}/acceptance/revoke", headers=headers).status_code == 200
    # Resolved findings cannot be accepted.
    resolved = client.post(
        f"/api/findings/{resolved_item['id']}/accept",
        headers=headers,
        json={"reason": "Attempt on resolved finding", "owner": "Someone", "expires_on": future},
    )
    assert resolved.status_code == 400 and "resolved" in resolved.json()["detail"].lower()
    # None of the rejected attempts left the finding accepted.
    assert client.get(f"/api/findings/{open_item['id']}").json()["status"] == "open"
    assert client.get(f"/api/findings/{resolved_item['id']}").json()["status"] == "resolved"
    # Revoke on a finding without acceptance is refused.
    assert client.post(f"/api/findings/{open_item['id']}/acceptance/revoke", headers=headers).status_code == 400


def test_acceptance_expiry_returns_finding_to_open_and_is_audited(client, app_bundle, passwords):
    headers = _admin(client, passwords)
    target = client.get("/api/findings", params={"status": "open", "page_size": 1}).json()["items"][0]
    finding_id = target["id"]
    now = utcnow()
    with app_bundle.db.session() as session:
        finding = session.get(Finding, finding_id)
        finding.status = "accepted"
        finding.updated_at = now - timedelta(days=1)
        session.add(RiskAcceptance(
            finding_id=finding_id,
            reason="Stale acceptance past its expiry",
            owner="Previous Owner",
            accepted_by="admin",
            accepted_at=now - timedelta(days=30),
            expires_at=now - timedelta(hours=2),
        ))
    # Reading the finding triggers state synchronisation and returns it to open.
    detail = client.get(f"/api/findings/{finding_id}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["status"] == "open"
    assert body["acceptance"] is None
    assert len(body["acceptance_history"]) == 1
    history = body["acceptance_history"][0]
    assert history["active"] is False
    assert history["revoked_at"] is None  # expiry is distinct from revocation
    assert history["expires_at"] < history["accepted_at"] or history["expires_at"].endswith("Z")
    summary = client.get("/api/metrics/summary").json()
    assert summary["accepted_total"] == 3 and summary["open_total"] == 363
    logs = client.get("/api/audit", params={"action": "finding.risk_acceptance_expired", "page_size": 5}).json()["items"]
    matching = [log for log in logs if log["entity_id"] == str(finding_id)]
    assert matching and matching[0]["actor_username"] == "system:acceptance-expiry"
    assert matching[0]["details"]["returned_to"] == "open"


def _episodes(session, hostname: str, cve: str):
    return _find_by_host_cve(session, hostname, cve)


def test_mttr_for_seeded_timeline_cases(app_bundle):
    with app_bundle.db.session() as session:
        now = utcnow()
        findings = session.scalars(select(Finding).options(selectinload(Finding.acceptances))).all()
        stats = mttr_stats(findings, now=now)
        assert stats["resolved_count"] == 32
        assert stats["mean_days"] == 31.19
        assert stats["median_days"] == 21.0

        # Historical acceptance case: first seen 2026-09-01, accepted after 5 days for
        # 10 days, resolved 2026-09-22 -> 21 calendar days - 10 accepted days = 11 days.
        historical = _episodes(session, "compliancedevices-win11-24h2-02", "CVE-2024-43451")
        assert len(historical) == 1
        finding = historical[0]
        assert finding.status == "resolved"
        assert finding.first_seen_at == datetime(2026, 9, 1, 2, 0)
        assert finding.resolved_at == datetime(2026, 9, 22, 2, 0)
        assert episode_open_seconds(finding, now=now) == pytest.approx(11 * 86400)
        assert len(finding.acceptances) == 1
        acceptance = finding.acceptances[0]
        assert acceptance.accepted_at == datetime(2026, 9, 6, 2, 0)
        assert acceptance.revoked_at == datetime(2026, 9, 16, 2, 0)
        assert acceptance.revoked_by == "admin"
        assert acceptance_seconds(finding, finding.first_seen_at, finding.resolved_at) == pytest.approx(10 * 86400)
        historical_mttr = mttr_stats(historical, now=now)
        assert historical_mttr == {"resolved_count": 1, "mean_days": 11.0, "median_days": 11.0}

        # Skipped host: present 2026-09-01, host absent from 2026-09-22 report (must not resolve),
        # resolved by the next scan that covers the host on 2026-10-16 -> 45 days.
        skipped = _episodes(session, "salesusedevices-win10-22h2-02", "CVE-2024-38063")
        assert len(skipped) == 1
        assert skipped[0].status == "resolved"
        assert skipped[0].resolved_at == datetime(2026, 10, 16, 2, 0)
        assert mttr_stats(skipped, now=now)["mean_days"] == 45.0

        # Resolved then reappeared: first episode 21 days; second episode open.
        reappeared = _episodes(session, "compliancedevices-win10-22h2-02", "CVE-2024-49138")
        assert len(reappeared) == 2
        first, second = reappeared
        assert first.status == "resolved" and first.resolved_at == datetime(2026, 9, 22, 2, 0)
        assert mttr_stats([first], now=now)["mean_days"] == 21.0
        assert second.status == "open" and second.resolved_at is None
        assert second.first_seen_at == datetime(2026, 10, 16, 2, 0)
        assert second.last_seen_at == datetime(2026, 11, 15, 2, 0)

        # Active demo acceptances are excluded from the open backlog; their clocks are paused
        # while the acceptance is active (open duration excludes accepted time).
        active = _episodes(session, "it-win11-23h2-02", "CVE-2025-21298")[0]
        assert active.status == "accepted"
        assert active_acceptance(active.acceptances, now) is not None
        accepted_for = acceptance_seconds(active, active.first_seen_at, now)
        assert accepted_for == pytest.approx((now - active.acceptances[0].accepted_at).total_seconds(), abs=2)
        assert episode_open_seconds(active, now=now) == pytest.approx(
            (active.acceptances[0].accepted_at - active.first_seen_at).total_seconds(), abs=2
        )
        # And it contributes nothing to MTTR while unresolved.
        assert mttr_stats([active], now=now) == {"resolved_count": 0, "mean_days": None, "median_days": None}


def test_mttr_excludes_partial_and_expired_acceptance_periods_only():
    from types import SimpleNamespace

    start = datetime(2026, 1, 1, 0, 0)
    resolved_at = datetime(2026, 2, 1, 0, 0)  # 31 days open in total
    # Acceptance covers 5 days and is revoked; a second, expired acceptance covers 2 more days.
    finding = SimpleNamespace(
        status="resolved",
        first_seen_at=start,
        resolved_at=resolved_at,
        acceptances=[
            SimpleNamespace(accepted_at=start + timedelta(days=3), expires_at=start + timedelta(days=20), revoked_at=start + timedelta(days=8)),
            SimpleNamespace(accepted_at=start + timedelta(days=10), expires_at=start + timedelta(days=12), revoked_at=None),
        ],
    )
    assert acceptance_seconds(finding, start, resolved_at) == pytest.approx(7 * 86400)
    assert episode_open_seconds(finding, now=resolved_at) == pytest.approx(24 * 86400)
    # Window clamp: asking for acceptance overlap over a sub-window [day6, day20]
    # counts day6-8 (revoked) and day10-12 (expired): 4 days total.
    assert acceptance_seconds(finding, start + timedelta(days=6), start + timedelta(days=20)) == pytest.approx(4 * 86400)
    # Acceptance entirely before first_seen or after resolution contributes nothing.
    no_overlap = SimpleNamespace(
        status="resolved", first_seen_at=start, resolved_at=resolved_at,
        acceptances=[SimpleNamespace(accepted_at=start - timedelta(days=5), expires_at=start - timedelta(days=1), revoked_at=None)],
    )
    assert episode_open_seconds(no_overlap, now=resolved_at) == pytest.approx(31 * 86400)


def test_summary_mttr_respects_rbac_scope(client, app_bundle, passwords):
    # Admin summary MTTR equals the global resolved set.
    _admin(client, passwords)
    summary = client.get("/api/metrics/summary").json()
    assert summary["mttr"] == {"resolved_count": 32, "mean_days": 31.19, "median_days": 21.0}

    # Non-admin summary MTTR only uses resolved findings in their tag scope.
    for username in ("dept_hr", "hr_staging", "dept_it"):
        code, payload = login(client, username, passwords)
        assert code == 200
        body = client.get("/api/metrics/summary").json()
        with app_bundle.db.session() as session:
            user = session.scalar(select(User).where(User.username == username))
            scoped = query_findings(session, user, FindingFilters(statuses=["resolved"]))
            expected = mttr_stats(scoped, now=utcnow())
            assert body["mttr"] == expected, username
            assert body["mttr"]["resolved_count"] == len(scoped) == body["resolved_total"]
        assert body["mttr"]["resolved_count"] <= 32
        if username == "dept_hr":
            assert body["mttr"]["resolved_count"] < 32


def test_sync_acceptance_states_and_direct_workflow(app_bundle):
    """Exercise acceptance service functions directly, including expiry semantics."""
    now = datetime(2026, 3, 1, 12, 0)
    with app_bundle.db.session() as session:
        admin = session.scalar(select(User).where(User.username == "admin"))
        finding = session.scalars(select(Finding).where(Finding.status == "open")).first()
        # Ensure the target finding has no existing acceptance history for this synthetic flow.
        finding.acceptances.clear()
        session.flush()
        with pytest.raises(AcceptanceError):
            accept_finding(session, finding, admin, reason=" ", owner="Owner", expires_on=date(2026, 4, 1), now=now)
        with pytest.raises(AcceptanceError):
            accept_finding(session, finding, admin, reason="Reason", owner=" ", expires_on=date(2026, 4, 1), now=now)
        with pytest.raises(AcceptanceError):
            accept_finding(session, finding, admin, reason="Reason", owner="Owner", expires_on=date(2026, 2, 28), now=now)
        acceptance = accept_finding(
            session, finding, admin,
            reason="Temporary compensating control", owner="Owner One",
            expires_on=date(2026, 3, 10), now=now,
        )
        assert finding.status == "accepted"
        assert acceptance.expires_at == datetime(2026, 3, 10, 23, 59, 59, 999999)
        # Before expiry the acceptance is active; sync is a no-op.
        assert sync_acceptance_states(session, now=datetime(2026, 3, 10, 23, 0)) == 0
        assert finding.status == "accepted"
        # At expiry the finding returns to open, while the acceptance row remains as history.
        changed = sync_acceptance_states(session, now=datetime(2026, 3, 11, 0, 0, 0))
        assert changed == 1
        assert finding.status == "open"
        assert acceptance.revoked_at is None
        assert active_acceptance(finding.acceptances, datetime(2026, 3, 11, 0, 0, 0)) is None
        # Revoking an expired acceptance is refused.
        with pytest.raises(AcceptanceError):
            revoke_finding_acceptance(session, finding, admin, now=datetime(2026, 3, 11, 0, 0, 0))
        # A new acceptance on the same finding is allowed after expiry, and revoking it works.
        second = accept_finding(
            session, finding, admin, reason="Second window", owner="Owner Two",
            expires_on=date(2026, 3, 20), now=datetime(2026, 3, 12, 0, 0),
        )
        assert finding.status == "accepted"
        revoke_finding_acceptance(session, finding, admin, now=datetime(2026, 3, 13, 0, 0))
        assert finding.status == "open"
        assert second.revoked_at == datetime(2026, 3, 13, 0, 0)
        assert second.revoked_by == "admin"
        session.flush()
        assert session.scalar(select(func.count(RiskAcceptance.id)).where(RiskAcceptance.finding_id == finding.id)) == 2
