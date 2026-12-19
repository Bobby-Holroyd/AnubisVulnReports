"""Authentication primitives: Argon2id hashes and opaque session tokens."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from .utils import utcnow

_hasher = PasswordHasher()  # Argon2id with library defaults (time=3, memory=64 MiB)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def generate_password(length: int = 18) -> str:
    return secrets.token_urlsafe(length)


def session_is_valid(
    created_at: datetime,
    last_seen_at: datetime,
    now: datetime,
    idle_minutes: int,
    absolute_hours: int,
) -> bool:
    """A session is valid only while within both idle and absolute limits."""
    if now >= created_at + timedelta(hours=absolute_hours):
        return False
    if now >= last_seen_at + timedelta(minutes=idle_minutes):
        return False
    return True


def session_absolute_expiry(created_at: datetime, absolute_hours: int) -> datetime:
    return created_at + timedelta(hours=absolute_hours)
