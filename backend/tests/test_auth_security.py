"""Authentication primitive and session lifecycle tests (Argon2id, lockout, timeouts, CSRF)."""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select

from app.auth import login as auth_login
from app.models import AppSession, AuditLog, User
from app.security import (
    constant_time_equals,
    generate_password,
    hash_password,
    hash_token,
    needs_rehash,
    session_absolute_expiry,
    session_is_valid,
    verify_password,
)
from app.utils import utcnow

from .conftest import login


def test_passwords_use_argon2id():
    raw = "Correct-Horse-Battery-Staple-42!"
    hashed = hash_password(raw)
    assert hashed.startswith("$argon2id$")
    assert raw not in hashed
    assert verify_password(hashed, raw) is True
    assert verify_password(hashed, raw + "x") is False
    assert verify_password("not-a-valid-hash", raw) is False
    assert needs_rehash(hashed) is False
    # Salting: same password hashed twice gives different hashes that both verify.
    second = hash_password(raw)
    assert second != hashed
    assert verify_password(second, raw) is True
    assert raw not in generate_password(18)


def test_session_time_limits():
    created = datetime(2026, 12, 18, 8, 0, 0)
    # Idle window: valid up to (but not at) 30 minutes since last seen.
    assert session_is_valid(created, created, created + timedelta(minutes=29, seconds=59), 30, 8) is True
    assert session_is_valid(created, created, created + timedelta(minutes=30), 30, 8) is False
    # Activity refreshes idle time while still inside the absolute 8h window.
    last_seen = created + timedelta(hours=7, minutes=50)
    assert session_is_valid(created, last_seen, created + timedelta(hours=7, minutes=55), 30, 8) is True
    # Absolute expiry: invalid at exactly 8h even with recent activity.
    assert session_is_valid(created, created + timedelta(hours=7, minutes=59), created + timedelta(hours=8), 30, 8) is False
    assert session_is_valid(created, created + timedelta(hours=7, minutes=59, seconds=59), created + timedelta(hours=7, minutes=59, seconds=59), 30, 8) is True
    assert session_absolute_expiry(created, 8) == created + timedelta(hours=8)


def test_constant_time_equals_and_token_hashing():
    assert constant_time_equals("abc", "abc") is True
    assert constant_time_equals("abc", "abd") is False
    assert constant_time_equals("abc", "") is False
    digest = hash_token("raw-session-token")
    assert len(digest) == 64 and digest != "raw-session-token"


def test_login_lockout_after_five_failures_for_fifteen_minutes(app_bundle):
    settings = app_bundle.settings
    t0 = datetime(2026, 6, 1, 9, 0, 0)
    password = "Lockout-Unit-Test-Passw0rd!"
    with app_bundle.db.session() as session:
        row = session.scalar(select(User).where(User.username == "dept_it"))
        row.password_hash = hash_password(password)
        session.flush()
        for attempt in range(1, 5):
            user, token, csrf, error, code = auth_login(session, settings, "dept_it", "wrong", now=t0 + timedelta(seconds=attempt))
            assert user is None and token is None and csrf is None
            assert error == "Invalid username or password." and code == "invalid_credentials"
            assert row.failed_login_count == attempt and row.locked_until is None
        # Fifth failure locks the account for 15 minutes and returns the locked code.
        user, token, csrf, error, code = auth_login(session, settings, "dept_it", "wrong", now=t0 + timedelta(seconds=6))
        assert user is None and token is None and csrf is None and code == "locked"
        assert error == "Account temporarily locked. Try again later."
        assert row.failed_login_count == 5
        assert row.locked_until == t0 + timedelta(seconds=6) + timedelta(minutes=15)

        # During lockout even the correct password is blocked and the counter is untouched.
        user, token, _csrf, error, code = auth_login(session, settings, "dept_it", password, now=t0 + timedelta(minutes=10))
        assert user is None and code == "locked"
        assert row.failed_login_count == 5

        # After the 15 minute window a correct password succeeds and clears the counter.
        user, token, csrf, error, code = auth_login(session, settings, "dept_it", password, now=t0 + timedelta(seconds=6, minutes=15))
        assert user is not None and token and csrf and error is None and code is None
        assert row.failed_login_count == 0 and row.locked_until is None

        session.flush()
        actions = [log.action for log in session.scalars(
            select(AuditLog).where(AuditLog.actor_username == "dept_it").order_by(AuditLog.id)
        ).all()]
        assert actions.count("auth.login_failed") == 5
        assert actions.count("auth.login_blocked") == 1
        assert actions.count("auth.login_success") == 1


def test_login_lockout_api_flow(client, app_bundle, passwords):
    for attempt in range(1, 5):
        response = client.post("/api/auth/login", json={"username": "dept_it", "password": "wrong-password"})
        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid username or password."
    fifth = client.post("/api/auth/login", json={"username": "dept_it", "password": "wrong-password"})
    assert fifth.status_code == 401
    assert fifth.json()["detail"] == "Account temporarily locked. Try again later."
    assert client.cookies.get("anubis_session") is None
    # Correct password is refused while locked.
    locked = client.post("/api/auth/login", json={"username": "dept_it", "password": passwords["dept_it"]})
    assert locked.status_code == 401
    assert locked.json()["detail"] == "Account temporarily locked. Try again later."

    with app_bundle.db.session() as session:
        row = session.scalar(select(User).where(User.username == "dept_it"))
        assert row.failed_login_count == 5
        locked_until = row.locked_until
        assert locked_until is not None
        delta = locked_until - utcnow()
        assert timedelta(minutes=14) < delta <= timedelta(minutes=15)
        # Audit trail records each failed attempt and the blocked attempt.
        failures = session.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login_failed", AuditLog.actor_username == "dept_it")
        ).all()
        assert len(failures) == 5
        assert failures[-1].details["locked"] is True
        assert failures[-1].details["failed_attempts"] == 5
        blocked = session.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login_blocked", AuditLog.actor_username == "dept_it")
        ).all()
        assert len(blocked) == 1
        # Simulate the 15-minute window elapsing.
        row.locked_until = utcnow() - timedelta(seconds=1)
    code, payload = login(client, "dept_it", passwords)
    assert code == 200, payload
    with app_bundle.db.session() as session:
        row = session.scalar(select(User).where(User.username == "dept_it"))
        assert row.failed_login_count == 0
        assert row.locked_until is None
        # Failure counter resets on successful login.
    assert client.get("/api/auth/me").status_code == 200


def test_login_at_exact_lockout_expiry_boundary(app_bundle):
    settings = app_bundle.settings
    t0 = datetime(2026, 6, 1, 12, 0, 0)
    password = "Boundary-Passw0rd!-X"
    with app_bundle.db.session() as session:
        user = session.scalar(select(User).where(User.username == "dept_powerbi"))
        user.password_hash = hash_password(password)
        session.flush()
        for index in range(5):
            result = auth_login(session, settings, "dept_powerbi", "bad", now=t0)
            assert result[0] is None
        assert result[3] == "Account temporarily locked. Try again later."
        # One second before expiry: still locked.
        user, _token, _csrf, error, code = auth_login(session, settings, "dept_powerbi", password, now=t0 + timedelta(minutes=15) - timedelta(seconds=1))
        assert user is None and code == "locked"
        # Exactly at expiry: lock clears and correct password succeeds.
        user, token, csrf, error, code = auth_login(session, settings, "dept_powerbi", password, now=t0 + timedelta(minutes=15))
        assert user is not None and token and csrf and error is None and code is None
        session.flush()
        row = session.scalar(select(User).where(User.username == "dept_powerbi"))
        assert row.failed_login_count == 0 and row.locked_until is None
        # Session is persisted with hashed token (never raw token).
        stored = session.scalar(select(AppSession).where(AppSession.token_hash == hash_token(token)))
        assert stored is not None
        assert stored.csrf_token == csrf
        assert stored.expires_at == stored.created_at + timedelta(hours=8)


def test_api_session_idle_timeout(client, app_bundle, passwords):
    code, payload = login(client, "dept_hr", passwords)
    assert code == 200
    assert client.get("/api/auth/me").status_code == 200
    with app_bundle.db.session() as session:
        app_session = session.scalar(
            select(AppSession).join(User).where(User.username == "dept_hr").order_by(AppSession.id.desc())
        )
        assert app_session is not None
        session_id = app_session.id
        # 29 minutes idle is still valid, and activity refreshes last_seen_at.
        app_session.last_seen_at = utcnow() - timedelta(minutes=29)
        session.expire_all()
    assert client.get("/api/auth/me").status_code == 200
    with app_bundle.db.session() as session:
        refreshed = session.get(AppSession, session_id)
        assert refreshed.last_seen_at > utcnow() - timedelta(minutes=1)
        # 30 minutes idle expires the session.
        refreshed.last_seen_at = utcnow() - timedelta(minutes=30, seconds=1)
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/assets").status_code == 401
    # Re-authenticating works and creates a new session.
    assert login(client, "dept_hr", passwords)[0] == 200
    assert client.get("/api/auth/me").status_code == 200


def test_api_session_absolute_timeout(client, app_bundle, passwords):
    code, _payload = login(client, "dept_it", passwords)
    assert code == 200
    assert client.get("/api/auth/me").status_code == 200
    with app_bundle.db.session() as session:
        app_session = session.scalar(
            select(AppSession).join(User).where(User.username == "dept_it").order_by(AppSession.id.desc())
        )
        # Recent activity inside an 8h-old session must not extend it.
        app_session.created_at = utcnow() - timedelta(hours=8, seconds=5)
        app_session.last_seen_at = utcnow()
        app_session.expires_at = session_absolute_expiry(app_session.created_at, 8)
    assert client.get("/api/auth/me").status_code == 401
    # Within the window with recent activity it remains valid.
    assert login(client, "dept_it", passwords)[0] == 200
    with app_bundle.db.session() as session:
        app_session = session.scalar(
            select(AppSession).join(User).where(User.username == "dept_it").order_by(AppSession.id.desc())
        )
        app_session.created_at = utcnow() - timedelta(hours=7, minutes=59)
        app_session.last_seen_at = utcnow()
    assert client.get("/api/auth/me").status_code == 200


def test_session_token_is_hashed_at_rest(client, app_bundle, passwords):
    code, _payload = login(client, "env_production", passwords)
    assert code == 200
    raw_cookie = client.cookies.get("anubis_session")
    assert raw_cookie
    with app_bundle.db.session() as session:
        rows = session.scalars(select(AppSession)).all()
        assert all(row.token_hash != raw_cookie for row in rows)
        match = next((row for row in rows if row.token_hash == hash_token(raw_cookie)), None)
        assert match is not None
        # CSRF token is distinct from the session cookie.
        assert match.csrf_token != raw_cookie


def test_deactivating_user_invalidates_existing_sessions(client, app_bundle, passwords):
    code, _payload = login(client, "dept_powerbi", passwords)
    assert code == 200
    assert client.get("/api/auth/me").status_code == 200
    with app_bundle.db.session() as session:
        user = session.scalar(select(User).where(User.username == "dept_powerbi"))
        user.is_active = False
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/assets").status_code == 401
    blocked = client.post("/api/auth/login", json={"username": "dept_powerbi", "password": passwords["dept_powerbi"]})
    assert blocked.status_code == 401


def test_logout_deletes_session_and_cookie(client, app_bundle, passwords):
    code, payload = login(client, "dept_powerbi", passwords)
    assert code == 200
    assert client.get("/api/auth/me").status_code == 200
    old_hash = hash_token(client.cookies.get("anubis_session"))
    logout = client.post("/api/auth/logout", headers={"X-CSRF-Token": payload["csrf_token"]})
    assert logout.status_code == 200
    with app_bundle.db.session() as session:
        assert session.scalar(select(AppSession).where(AppSession.token_hash == old_hash)) is None
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/assets").status_code == 401
