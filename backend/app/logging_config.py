"""Structured JSON logging with correlation IDs and secret scrubbing.

Log records never include request bodies, cookies, authorization headers,
passwords or API keys. A correlation ID is attached to each request and
propagated through a context variable, so logs from the same request can be
joined without exposing sensitive values.
"""
from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from datetime import datetime, timezone

correlation_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("correlation_id", default=None)

_SECRET_PATTERNS = (
    re.compile(r"(X-ApiKeys\s*[:=]\s*)([^\"',;]+)", re.IGNORECASE),
    re.compile(r"(accessKey|secretKey|password|token|cookie|authorization)(\s*[:=]\s*)([^\s,;&\"']+)", re.IGNORECASE),
    re.compile(r"(Bearer\s+)([A-Za-z0-9._\-]+)", re.IGNORECASE),
)


def scrub_log_text(text: str) -> str:
    for pattern in _SECRET_PATTERNS:
        if pattern.groups == 3:
            text = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
        else:
            text = pattern.sub(lambda m: f"{m.group(1)}[redacted]", text)
    return text


class CorrelationIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = correlation_id_var.get() or "-"
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": getattr(record, "correlation_id", "-"),
            "message": scrub_log_text(record.getMessage()),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            for key, value in extra_fields.items():
                payload[key] = scrub_log_text(value) if isinstance(value, str) else value
        if record.exc_info:
            payload["exception"] = scrub_log_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    numeric = getattr(logging, str(level).upper(), logging.INFO)
    root.setLevel(numeric)
    if not any(getattr(handler, "_anubis_handler", False) for handler in root.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        handler.addFilter(CorrelationIdFilter())
        handler._anubis_handler = True  # type: ignore[attr-defined]
        root.addHandler(handler)
    # Uvicorn access logs are disabled in favour of our structured request log.
    for name in ("uvicorn.access",):
        logging.getLogger(name).handlers = []
        logging.getLogger(name).propagate = False
    logging.getLogger("httpx").setLevel(logging.WARNING)
