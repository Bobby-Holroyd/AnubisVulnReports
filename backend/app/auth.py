"""Local-account authentication and session lifecycle."""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit import write_audit
from .config import Settings
from .models import AppSession, User
from .security import (
    constant_time_equals,
    generate_password,  # re-export convenience for CLI/tests
    hash_password,
    hash_token,
    new_token,
    session_absolute_expiry,
    session_is_valid,
    verify_password,
)
from .utils import utcnow

_DUMMY_HASH = hash_password("anubis-not-a-real-password")


def find_user_by_username(session: Session, username: str) -> User | None:
    normalized = username.strip().lower()
    return session.scalar(select(User).where(User.username == normalized))


def login(
    session: Session,
    settings: Settings,
    username: str,
    password: str,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> tuple[User | None, str | None, str | None, str | None, str | None]:
    """Attempt a local login.

    Returns ``(user, raw_session_token, csrf_token, error_message, error_code)``.
    Audit records are added to the current transaction; the caller commits.
    """
    now = now or utcnow()
    normalized = username.strip().lower()
    user = session.scalar(select(User).where(User.username == normalized))
    if user is None:
        verify_password(_DUMMY_HASH, password)
        write_audit(
            session, "auth.login_failed", actor_username=normalized,
            details={"reason": "invalid_credentials"}, ip_address=ip_address, user_agent=user_agent,
        )
        return None, None, None, "Invalid username or password.", "invalid_credentials"

    if not user.is_active:
        verify_password(_DUMMY_HASH, password)
        write_audit(
            session, "auth.login_failed", actor_username=normalized,
            details={"reason": "disabled"}, ip_address=ip_address, user_agent=user_agent,
        )
        return None, None, None, "Invalid username or password.", "invalid_credentials"

    if user.locked_until is not None and now < user.locked_until:
        write_audit(
            session, "auth.login_blocked", actor_username=normalized,
            details={"reason": "locked", "locked_until": user.locked_until},
            ip_address=ip_address, user_agent=user_agent,
        )
        return None, None, None, "Account temporarily locked. Try again later.", "locked"

    if user.locked_until is not None and now >= user.locked_until:
        user.locked_until = None
        user.failed_login_count = 0

    if not verify_password(user.password_hash, password):
        user.failed_login_count += 1
        locked = user.failed_login_count >= settings.login_max_failures
        if locked:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
        write_audit(
            session, "auth.login_failed", actor=user,
            details={
                "reason": "invalid_credentials",
                "failed_attempts": user.failed_login_count,
                "locked": locked,
            },
            ip_address=ip_address, user_agent=user_agent,
        )
        if locked:
            return None, None, None, "Account temporarily locked. Try again later.", "locked"
        return None, None, None, "Invalid username or password.", "invalid_credentials"

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    raw_token = new_token()
    raw_csrf = new_token(24)
    app_session = AppSession(
        token_hash=hash_token(raw_token),
        user_id=user.id,
        csrf_token=raw_csrf,
        created_at=now,
        last_seen_at=now,
        expires_at=session_absolute_expiry(now, settings.session_absolute_hours),
    )
    session.add(app_session)
    write_audit(
        session, "auth.login_success", actor=user,
        details={"role": user.role}, ip_address=ip_address, user_agent=user_agent,
    )
    return user, raw_token, raw_csrf, None, None


def resolve_session(
    session: Session,
    settings: Settings,
    raw_token: str | None,
    *,
    now: datetime | None = None,
) -> tuple[AppSession, User] | None:
    if not raw_token:
        return None
    now = now or utcnow()
    app_session = session.scalar(select(AppSession).where(AppSession.token_hash == hash_token(raw_token)))
    if app_session is None:
        return None
    user = session.get(User, app_session.user_id)
    if user is None or not user.is_active:
        return None
    if not session_is_valid(
        app_session.created_at,
        app_session.last_seen_at,
        now,
        settings.session_idle_minutes,
        settings.session_absolute_hours,
    ):
        return None
    app_session.last_seen_at = now
    return app_session, user


def verify_csrf(app_session: AppSession, provided: str | None) -> bool:
    if not provided:
        return False
    return constant_time_equals(app_session.csrf_token, provided)


def logout(session: Session, app_session: AppSession, user: User, *, ip_address=None, user_agent=None) -> None:
    write_audit(
        session, "auth.logout", actor=user, details={}, ip_address=ip_address, user_agent=user_agent,
    )
    session.delete(app_session)
