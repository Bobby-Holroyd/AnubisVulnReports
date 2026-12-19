"""Login, logout and current-user endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from ..audit import write_audit
from ..auth import login, logout
from ..config import Settings
from ..deps import AuthContext, get_db, get_settings, require_auth, require_csrf
from ..schemas import LoginRequest
from ..security import session_absolute_expiry
from ..serializers import serialize_user
from ..utils import iso_utc, utcnow

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
def auth_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    user, raw_token, raw_csrf, error, _code = login(
        session, settings, payload.username, payload.password,
        ip_address=ip, user_agent=user_agent,
    )
    if user is None or raw_token is None or raw_csrf is None:
        session.commit()  # persist failed-attempt counters and audit records
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=error or "Login failed")
    session.commit()
    now = utcnow()
    response.set_cookie(
        key=settings.cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=int(settings.session_absolute_hours * 3600),
        path="/",
    )
    return {"user": serialize_user(user, csrf_token=raw_csrf), "csrf_token": raw_csrf}


@router.post("/logout")
def auth_logout(
    request: Request,
    response: Response,
    context: AuthContext = Depends(require_csrf),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    logout(
        session,
        context.app_session,
        context.user,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    session.commit()
    response.delete_cookie(settings.cookie_name, path="/")
    return {"ok": True}


@router.get("/me")
def auth_me(
    context: AuthContext = Depends(require_auth),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    session.commit()  # persist last_seen_at activity
    return {
        "user": serialize_user(context.user, csrf_token=context.app_session.csrf_token),
        "csrf_token": context.app_session.csrf_token,
        "session": {
            "created_at": iso_utc(context.app_session.created_at),
            "expires_at": iso_utc(session_absolute_expiry(
                context.app_session.created_at, settings.session_absolute_hours
            )),
            "last_seen_at": iso_utc(context.app_session.last_seen_at),
        },
    }
