"""Append-only audit logging helper."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Session

from .models import AuditLog
from .utils import iso_utc, utcnow

_SENSITIVE_KEY_PARTS = ("password", "secret", "token", "cookie", "csrf", "authorization")


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            key_text = str(key)
            if any(part in key_text.lower() for part in _SENSITIVE_KEY_PARTS):
                cleaned[key_text] = "[redacted]"
            else:
                cleaned[key_text] = _sanitize(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    if isinstance(value, (datetime, date)):
        return iso_utc(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, str) and len(value) > 2000:
            return value[:1999] + "…"
        return value
    return str(value)


def write_audit(
    session: Session,
    action: str,
    *,
    actor: Any | None = None,
    actor_username: str | None = None,
    entity_type: str | None = None,
    entity_id: Any | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    request: Any | None = None,
) -> AuditLog:
    """Add an audit row to the current transaction.

    The caller controls commit/rollback so security events remain part of the
    same transaction as the action they describe (or are committed explicitly
    for failed logins).
    """
    if request is not None:
        if ip_address is None and getattr(request, "client", None) is not None:
            ip_address = request.client.host
        if user_agent is None:
            user_agent = request.headers.get("user-agent")
        if actor is None:
            state_user = getattr(request.state, "user", None)
            if state_user is not None:
                actor = state_user
    if actor is not None:
        actor_username = getattr(actor, "username", actor_username)
        actor_user_id = getattr(actor, "id", None)
    else:
        actor_user_id = None
    row = AuditLog(
        created_at=utcnow(),
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        action=action,
        entity_type=entity_type,
        entity_id=None if entity_id is None else str(entity_id),
        details=_sanitize(details) if details is not None else None,
        ip_address=ip_address,
        user_agent=(user_agent[:300] if user_agent else None),
    )
    session.add(row)
    return row


# Application-level append-only guard. Any attempt to modify or delete an
# AuditLog through the ORM raises before the flush reaches the database.
@event.listens_for(Session, "before_flush")
def _audit_log_is_append_only(session: Session, flush_context, instances) -> None:  # noqa: ARG001
    for obj in session.dirty:
        if isinstance(obj, AuditLog):
            raise RuntimeError("Audit log is append-only; updates are not permitted")
    for obj in session.deleted:
        if isinstance(obj, AuditLog):
            raise RuntimeError("Audit log is append-only; deletes are not permitted")
