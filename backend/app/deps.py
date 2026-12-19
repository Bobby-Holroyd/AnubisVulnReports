"""FastAPI dependencies for database sessions, auth and CSRF."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from .auth import resolve_session, verify_csrf
from .config import Settings
from .models import AppSession, User


@dataclass
class AuthContext:
    user: User
    app_session: AppSession


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    db = request.app.state.db
    session = db.SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _optional_auth(request: Request, session: Session = Depends(get_db)) -> AuthContext | None:
    settings = request.app.state.settings
    raw_token = request.cookies.get(settings.cookie_name)
    resolved = resolve_session(session, settings, raw_token)
    if resolved is None:
        return None
    app_session, user = resolved
    request.state.user = user
    request.state.username = user.username
    request.state.app_session = app_session
    # Persist session activity so the idle timeout reflects the last request.
    session.commit()
    return AuthContext(user=user, app_session=app_session)


def require_auth(context: AuthContext | None = Depends(_optional_auth)) -> AuthContext:
    if context is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    return context


def require_admin(context: AuthContext = Depends(require_auth)) -> AuthContext:
    if context.user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required")
    return context


def require_csrf(
    request: Request,
    context: AuthContext = Depends(require_auth),
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> AuthContext:
    if not verify_csrf(context.app_session, x_csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")
    return context


def require_admin_csrf(context: AuthContext = Depends(require_csrf)) -> AuthContext:
    if context.user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required")
    return context
