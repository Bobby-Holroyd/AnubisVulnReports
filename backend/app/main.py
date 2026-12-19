"""FastAPI application factory for Anubis."""
from __future__ import annotations

import logging
import re
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .api import routes_assets, routes_audit, routes_auth, routes_findings, routes_ingestions, routes_meta, routes_metrics
from .config import REPO_ROOT, Settings, get_settings
from .db import Database
from .logging_config import configure_logging, correlation_id_var

logger = logging.getLogger("anubis.http")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,80}$")


def _resolve_static_dir(settings: Settings) -> Path | None:
    candidates: list[Path] = []
    if settings.static_dir:
        candidates.append(Path(settings.static_dir))
    candidates.append(REPO_ROOT / "frontend" / "dist")
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate.resolve()
    return None


def _security_headers(response) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
    )


def create_app(settings: Settings | None = None, *, database: Database | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    db = database or Database(settings.database_url)
    if settings.auto_create_schema:
        db.create_all()

    app = FastAPI(
        title="Anubis",
        description="Nessus report consolidation, risk enrichment and tag-scoped vulnerability reporting.",
        version="1.0.0",
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.db = db

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token", "X-Request-ID"],
        expose_headers=["Content-Disposition", "X-Correlation-ID"],
    )

    @app.middleware("http")
    async def request_logging_middleware(request: Request, call_next):
        incoming = request.headers.get("X-Request-ID", "")
        correlation_id = incoming if _REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex
        token = correlation_id_var.set(correlation_id)
        started = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception:  # noqa: BLE001 - log correlation id and return generic error
            logger.exception(
                "Unhandled request error",
                extra={"extra_fields": {"method": request.method, "path": request.url.path, "status": 500}},
            )
            response = JSONResponse(
                status_code=500,
                content={"detail": "Internal server error", "correlation_id": correlation_id},
            )
        finally:
            correlation_id_var.reset(token)
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        # Never touch the ORM User here: the request session is already closed
        # and may have been expired/rolled back by a failed route. Use the
        # primitive captured at authentication time instead.
        username = getattr(request.state, "username", None)
        level = logging.INFO if status_code < 500 else logging.ERROR
        # Restore correlation id for the completion log record.
        cid_token = correlation_id_var.set(correlation_id)
        try:
            logger.log(
                level,
                "request completed",
                extra={"extra_fields": {
                    "method": request.method,
                    "path": request.url.path,
                    "status": status_code,
                    "duration_ms": duration_ms,
                    "user": username,
                }},
            )
        finally:
            correlation_id_var.reset(cid_token)
        response.headers["X-Correlation-ID"] = correlation_id
        _security_headers(response)
        return response

    for router in (
        routes_meta.router,
        routes_auth.router,
        routes_assets.router,
        routes_findings.router,
        routes_metrics.router,
        routes_ingestions.router,
        routes_audit.router,
    ):
        app.include_router(router)

    static_dir = _resolve_static_dir(settings)
    if static_dir is not None:
        assets_dir = static_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def frontend(full_path: str):
        if full_path == "api" or full_path.startswith("api/"):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        if static_dir is not None:
            if full_path:
                candidate = (static_dir / full_path).resolve()
                if (candidate == static_dir or static_dir in candidate.parents) and candidate.is_file():
                    return FileResponse(candidate)
            return FileResponse(static_dir / "index.html", headers={"Cache-Control": "no-cache"})
        if full_path in ("", "index.html"):
            return {
                "app": "Anubis",
                "message": "Anubis API is running. Build the frontend (npm run build) or use the Vite dev server on port 5173.",
                "docs": "/api/docs",
                "health": "/api/health",
            }
        return JSONResponse(status_code=404, content={"detail": "Not found"})

    return app


def __getattr__(name: str):
    """Lazily build ``app.main:app`` without creating the DB on module import."""
    if name == "app":
        return create_app()
    raise AttributeError(name)
