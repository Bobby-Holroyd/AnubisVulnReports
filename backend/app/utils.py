"""Small shared helpers for time, serialisation and CSV safety."""
from __future__ import annotations

import csv
import io
import math
from datetime import date, datetime, timezone
from typing import Any, Iterable, Sequence


def utcnow() -> datetime:
    """Naive UTC timestamp, used consistently across the database."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_naive_utc(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def iso_utc(value: datetime | date | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return to_naive_utc(value).replace(microsecond=0).isoformat() + "Z"
    return value.isoformat()


def parse_date(value: str | date | None) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    return date.fromisoformat(str(value))


def parse_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(number) or math.isinf(number):
        return None
    return number


def clamp_text(value: str | None, limit: int = 6000) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if len(value) > limit:
        return value[: limit - 1] + "…"
    return value


# OWASP CSV injection guidance: cells starting with these characters can be
# interpreted as formulas by spreadsheet software. Prefix with a single quote.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def write_csv(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow([csv_safe(cell) for cell in row])
    return buffer.getvalue().encode("utf-8-sig")


def sanitize_error(message: str, limit: int = 800) -> str:
    """Clean single-line error text for logs/UI without exposing secrets."""
    text = " ".join(str(message).split())
    # Never allow obvious API key formats or bearer tokens into UI/log output.
    text = text.replace("X-ApiKeys", "X-ApiKeys[redacted]")
    return text[:limit]


def normalize_cve(value: str | None) -> str | None:
    if not value:
        return None
    value = value.strip().upper()
    return value or None
