"""Anubis command-line administration and data pipeline entry points.

Run from the repository root with ``PYTHONPATH=backend .venv/bin/python -m app.cli ...``
or, inside the container, ``python -m app.cli ...``.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from sqlalchemy import func, select

from .audit import write_audit
from .config import Settings, get_settings
from .db import Database
from .ingestion import (
    MODE_EXISTING_DATA,
    MODE_NESSUS_API,
    run_existing_data_ingestion,
    run_nessus_ingestion,
)
from .inventory import import_inventory_csv
from .kev import KevError, load_kev_snapshot, sync_kev_from_url
from .models import User
from .patch import MsrcPatchProvider, PatchProviderError, load_patch_snapshot, sync_patches
from .security import generate_password, hash_password
from .seed import seed_demo
from .serializers import serialize_ingestion_run
from .threat_intel import WatchlistError, sync_watchlist
from .utils import utcnow


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _iso_date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected YYYY-MM-DD") from exc


def _db(settings: Settings) -> Database:
    db = Database(settings.database_url)
    db.create_all()
    return db


def cmd_init_db(args, settings: Settings) -> int:
    db = _db(settings)
    with db.session() as session:
        write_audit(session, "system.db_initialised", actor_username="system:cli")
    db.dispose()
    print(f"Anubis schema ready at {settings.database_url}")
    return 0


def cmd_seed_demo(args, settings: Settings) -> int:
    db = _db(settings)
    credentials_path = Path(args.credentials_file) if args.credentials_file else (settings.data_dir / "seed_credentials.txt")
    with db.session() as session:
        result = seed_demo(
            session,
            settings,
            credentials_path=credentials_path,
            write_credentials=not args.no_credentials_file,
            now=utcnow(),
        )
    db.dispose()
    summary = {
        "users_created": result.users.created,
        "users_existing": result.users.existing,
        "credentials_file": result.users.credentials_path,
        "inventory_assets": result.inventory_total,
        "scans_imported": result.ingested_scans,
        "scans_skipped": result.skipped_scans,
        "scans_failed": result.failed_scans,
        "findings_total": result.total_findings,
        "findings_open": result.open_findings,
        "findings_accepted": result.accepted_findings,
        "findings_resolved": result.resolved_findings,
        "open_threat_flagged": result.threat_flagged_open,
        "open_kev": result.kev_open,
        "patches_loaded": result.patches_loaded,
        "watchlist_version": result.watchlist_version,
        "kev_catalog_version": result.kev_catalog_version,
    }
    print(json.dumps(summary, indent=2))
    if result.users.credentials_path:
        print(
            f"One-time local account passwords were written to {result.users.credentials_path} (mode 600). "
            "Never commit that file. Change or rotate these credentials outside local demo use.",
            file=sys.stderr,
        )
    return 0


def cmd_import_inventory(args, settings: Settings) -> int:
    db = _db(settings)
    try:
        with db.session() as session:
            result = import_inventory_csv(session, Path(args.path))
            write_audit(
                session, "inventory.imported", actor_username="system:cli",
                entity_type="inventory",
                details={
                    "source": str(args.path), "rows": result.total_rows,
                    "created": result.created, "updated": result.updated,
                    "classified": result.classified, "unclassified": result.unclassified,
                    "tag_changes": result.tag_changes,
                },
            )
    except (OSError, ValueError) as exc:
        print(f"Inventory import failed: {exc}", file=sys.stderr)
        return 2
    finally:
        db.dispose()
    print(json.dumps({
        "rows": result.total_rows, "created": result.created, "updated": result.updated,
        "classified": result.classified, "unclassified": result.unclassified,
        "tag_changes": result.tag_changes,
    }, indent=2))
    return 0


def cmd_sync_kev(args, settings: Settings) -> int:
    db = _db(settings)
    try:
        with db.session() as session:
            if args.source == "url":
                stats = sync_kev_from_url(session, args.url or settings.kev_catalog_url, timeout=settings.http_timeout_seconds)
            else:
                stats = load_kev_snapshot(session, Path(args.file) if args.file else settings.kev_snapshot_path)
            write_audit(
                session, "intel.kev_synced", actor_username="system:cli", entity_type="kev_catalog",
                details={
                    "catalog_version": stats.catalog_version, "entries": stats.entries,
                    "matched_vulnerabilities": stats.matched_vulnerabilities, "source": args.source,
                },
            )
    except (KevError, OSError) as exc:
        print(f"KEV sync failed: {exc}", file=sys.stderr)
        return 2
    finally:
        db.dispose()
    print(json.dumps({
        "catalog_version": stats.catalog_version, "entries": stats.entries,
        "matched_vulnerabilities": stats.matched_vulnerabilities,
    }, indent=2))
    return 0


def cmd_sync_watchlist(args, settings: Settings) -> int:
    db = _db(settings)
    try:
        with db.session() as session:
            stats = sync_watchlist(session, Path(args.file) if args.file else settings.watchlist_path)
            write_audit(
                session, "intel.watchlist_synced", actor_username="system:cli", entity_type="threat_watchlist",
                details={
                    "version": stats.version, "actors": stats.actor_count,
                    "mappings": stats.mapping_count, "flagged_vulnerabilities": stats.flagged_vulnerabilities,
                    "next_review_due": stats.next_review_due.isoformat() if stats.next_review_due else None,
                },
            )
    except (WatchlistError, OSError) as exc:
        print(f"Watchlist sync failed: {exc}", file=sys.stderr)
        return 2
    finally:
        db.dispose()
    print(json.dumps({
        "version": stats.version, "actors": stats.actor_count,
        "mappings": stats.mapping_count,
        "flagged_vulnerabilities": stats.flagged_vulnerabilities,
        "next_review_due": stats.next_review_due.isoformat() if stats.next_review_due else None,
    }, indent=2))
    return 0


def cmd_sync_patches(args, settings: Settings) -> int:
    db = _db(settings)
    try:
        with db.session() as session:
            if args.live:
                only = {cve.strip().upper() for cve in args.cves.split(",") if cve.strip()} if args.cves else None
                with MsrcPatchProvider(settings.msrc_api_base, timeout=settings.http_timeout_seconds) as provider:
                    stats = sync_patches(session, provider, force=args.force, only_cves=only)
                print(json.dumps({
                    "source": "live", "checked": stats.checked, "skipped": stats.skipped,
                    "available": stats.available, "not_yet_available": stats.not_yet_available,
                    "unknown": stats.unknown, "errors": stats.errors,
                }, indent=2))
            else:
                applied = load_patch_snapshot(session, Path(args.snapshot) if args.snapshot else settings.msrc_snapshot_path)
                print(json.dumps({"source": "snapshot", "applied": applied}, indent=2))
    except (PatchProviderError, OSError, ValueError) as exc:
        print(f"Patch sync failed: {exc}", file=sys.stderr)
        return 2
    finally:
        db.dispose()
    return 0


def cmd_ingest(args, settings: Settings) -> int:
    if args.date_from and args.date_to and args.date_from > args.date_to:
        print("--date-from must be on or before --date-to", file=sys.stderr)
        return 2
    if args.mode == MODE_NESSUS_API and (args.date_from is None or args.date_to is None):
        print("--date-from and --date-to are required for Nessus API ingestion", file=sys.stderr)
        return 2
    db = _db(settings)
    try:
        with db.session() as session:
            if args.mode == MODE_NESSUS_API:
                run = run_nessus_ingestion(
                    session, settings, date_from=args.date_from, date_to=args.date_to,
                    requested_by=args.requested_by,
                )
            else:
                run = run_existing_data_ingestion(
                    session, settings, date_from=args.date_from, date_to=args.date_to,
                    requested_by=args.requested_by,
                )
            write_audit(
                session, "ingestion.run", actor_username=args.requested_by,
                entity_type="ingestion_run", entity_id=run.id,
                details={
                    "mode": run.mode, "status": run.status, "date_from": run.date_from,
                    "date_to": run.date_to, "imported_scans": run.imported_scans,
                    "skipped_scans": run.skipped_scans, "failed_scans": run.failed_scans,
                    "new_findings": run.new_findings, "resolved_findings": run.resolved_findings,
                },
            )
            # Enrichment after new observations so flags/patch data cover new CVEs.
            if not args.skip_enrichment:
                if settings.kev_snapshot_path.exists():
                    try:
                        load_kev_snapshot(session, settings.kev_snapshot_path)
                    except KevError as exc:
                        print(f"KEV enrichment skipped: {exc}", file=sys.stderr)
                if settings.watchlist_path.exists():
                    try:
                        sync_watchlist(session, settings.watchlist_path)
                    except WatchlistError as exc:
                        print(f"Watchlist enrichment skipped: {exc}", file=sys.stderr)
                if settings.msrc_snapshot_path.exists():
                    try:
                        load_patch_snapshot(session, settings.msrc_snapshot_path)
                    except PatchProviderError as exc:
                        print(f"Patch enrichment skipped: {exc}", file=sys.stderr)
            output = serialize_ingestion_run(run)
    except Exception as exc:  # noqa: BLE001 - CLI error boundary
        print(f"Ingestion failed: {exc}", file=sys.stderr)
        return 2
    finally:
        db.dispose()
    print(json.dumps(output, indent=2))
    return 0 if output.get("status") == "completed" else 1


def cmd_create_user(args, settings: Settings) -> int:
    from .inventory import ensure_standard_tags
    from .models import Tag, User

    tags = [slug.strip() for slug in (args.tags or "").split(",") if slug.strip()]
    db = _db(settings)
    try:
        with db.session() as session:
            username = args.username.strip().lower()
            if not username or any(ch.isspace() for ch in username):
                print("Username must be non-empty without whitespace", file=sys.stderr)
                return 2
            if session.scalar(select(User).where(User.username == username)):
                print(f"User already exists: {username}", file=sys.stderr)
                return 2
            if args.role not in ("admin", "user"):
                print("Role must be 'admin' or 'user'", file=sys.stderr)
                return 2
            ensure_standard_tags(session)
            tag_objs = []
            for slug in tags:
                tag = session.scalar(select(Tag).where(Tag.slug == slug))
                if tag is None:
                    print(f"Unknown tag: {slug}", file=sys.stderr)
                    return 2
                tag_objs.append(tag)
            raw_password = args.password or generate_password(18)
            user = User(
                username=username,
                display_name=args.display_name or username,
                password_hash=hash_password(raw_password),
                role=args.role,
                is_active=not args.disabled,
                created_at=utcnow(),
                updated_at=utcnow(),
            )
            user.tags = tag_objs
            session.add(user)
            session.flush()
            write_audit(
                session, "user.created", actor_username="system:cli", entity_type="user", entity_id=user.id,
                details={"username": username, "role": user.role, "tags": tags, "is_active": user.is_active},
            )
            if not args.password:
                print(f"One-time password for {username}: {raw_password}")
            print(f"Created user {username} (role={user.role}, tags={','.join(tags) or 'none'})")
    finally:
        db.dispose()
    return 0


def cmd_set_tags(args, settings: Settings) -> int:
    from .models import Tag, User

    tags = [slug.strip() for slug in (args.tags or "").split(",") if slug.strip()]
    db = _db(settings)
    try:
        with db.session() as session:
            user = session.scalar(select(User).where(User.username == args.username.strip().lower()))
            if user is None:
                print(f"User not found: {args.username}", file=sys.stderr)
                return 2
            tag_objs = []
            for slug in tags:
                tag = session.scalar(select(Tag).where(Tag.slug == slug))
                if tag is None:
                    print(f"Unknown tag: {slug}", file=sys.stderr)
                    return 2
                tag_objs.append(tag)
            before = sorted(tag.slug for tag in user.tags)
            user.tags = tag_objs
            user.updated_at = utcnow()
            session.flush()
            write_audit(
                session, "user.tags_changed", actor_username="system:cli", entity_type="user", entity_id=user.id,
                details={"username": user.username, "before": before, "after": sorted(tags)},
            )
            print(json.dumps({"username": user.username, "before": before, "after": sorted(tags)}, indent=2))
    finally:
        db.dispose()
    return 0


def cmd_set_password(args, settings: Settings) -> int:
    from .models import User

    db = _db(settings)
    try:
        with db.session() as session:
            user = session.scalar(select(User).where(User.username == args.username.strip().lower()))
            if user is None:
                print(f"User not found: {args.username}", file=sys.stderr)
                return 2
            raw_password = generate_password(18)
            user.password_hash = hash_password(raw_password)
            user.failed_login_count = 0
            user.locked_until = None
            user.updated_at = utcnow()
            session.flush()
            write_audit(
                session, "user.password_reset", actor_username="system:cli", entity_type="user", entity_id=user.id,
                details={"username": user.username},
            )
            print(f"One-time password for {user.username}: {raw_password}")
    finally:
        db.dispose()
    return 0


def cmd_overview(args, settings: Settings) -> int:
    from .models import Asset, Finding, IngestionRun, Scan, User, Vulnerability

    db = _db(settings)
    try:
        with db.session() as session:
            payload = {
                "database": settings.database_url,
                "users": int(session.scalar(select(func.count(User.id))) or 0),
                "assets": int(session.scalar(select(func.count(Asset.id))) or 0),
                "scans": int(session.scalar(select(func.count(Scan.id))) or 0),
                "vulnerabilities": int(session.scalar(select(func.count(Vulnerability.id))) or 0),
                "findings": int(session.scalar(select(func.count(Finding.id))) or 0),
                "ingestion_runs": int(session.scalar(select(func.count(IngestionRun.id))) or 0),
            }
    finally:
        db.dispose()
    print(json.dumps(payload, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="anubis", description="Anubis administration CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-db", help="Create database tables (for Alembic-managed DBs use `alembic upgrade head`)")
    p.set_defaults(func=cmd_init_db)

    p = sub.add_parser("seed-demo", help="Seed PoC users, inventory, demo scans and enrichment (idempotent)")
    p.add_argument("--credentials-file", help="Where to write local-only one-time passwords")
    p.add_argument("--no-credentials-file", action="store_true", help="Do not write generated passwords to disk")
    p.set_defaults(func=cmd_seed_demo)

    p = sub.add_parser("overview", help="Show row counts in the Anubis database")
    p.set_defaults(func=cmd_overview)

    p = sub.add_parser("import-inventory", help="Import/update assets from a central inventory CSV")
    p.add_argument("path")
    p.set_defaults(func=cmd_import_inventory)

    p = sub.add_parser("sync-kev", help="Load the CISA KEV catalog from a snapshot or URL")
    p.add_argument("--source", choices=("snapshot", "url"), default="snapshot")
    p.add_argument("--file", help="Snapshot JSON path")
    p.add_argument("--url", help="Override KEV catalog URL for --source url")
    p.set_defaults(func=cmd_sync_kev)

    p = sub.add_parser("sync-watchlist", help="Load/validate the Anubis Mortgage Threat Watchlist and flag vulnerabilities")
    p.add_argument("--file", help="Watchlist JSON path")
    p.set_defaults(func=cmd_sync_watchlist)

    p = sub.add_parser("sync-patches", help="Load vendor patch availability from the MSRC snapshot or live MSRC SUG API")
    p.add_argument("--snapshot", help="Patch snapshot JSON path")
    p.add_argument("--live", action="store_true", help="Query the live MSRC SUG v2.0 API instead of the snapshot")
    p.add_argument("--force", action="store_true", help="With --live, re-check vulnerabilities already checked")
    p.add_argument("--cves", help="With --live, comma-separated CVE subset")
    p.set_defaults(func=cmd_sync_patches)

    p = sub.add_parser("ingest", help="Ingest Nessus reports from existing data or the Nessus API")
    p.add_argument("--mode", choices=(MODE_EXISTING_DATA, MODE_NESSUS_API), default=MODE_EXISTING_DATA)
    p.add_argument("--date-from", type=_iso_date)
    p.add_argument("--date-to", type=_iso_date)
    p.add_argument("--requested-by", default="cli")
    p.add_argument("--skip-enrichment", action="store_true")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("create-user", help="Create a local user and optionally assign tags")
    p.add_argument("username")
    p.add_argument("--display-name")
    p.add_argument("--role", default="user")
    p.add_argument("--tags", help="Comma-separated tag slugs, e.g. dept:HR,env:Staging")
    p.add_argument("--password", help="Explicit local-only password (otherwise generated and printed once)")
    p.add_argument("--disabled", action="store_true")
    p.set_defaults(func=cmd_create_user)

    p = sub.add_parser("set-tags", help="Replace the tag scope on a local user")
    p.add_argument("username")
    p.add_argument("--tags", required=True, help="Comma-separated tag slugs; pass an empty string to clear")
    p.set_defaults(func=cmd_set_tags)

    p = sub.add_parser("reset-password", help="Reset a local password and print a new one-time password")
    p.add_argument("username")
    p.set_defaults(func=cmd_set_password)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = get_settings()
    return int(args.func(args, settings))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
