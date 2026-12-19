# Backup and Restore

Anubis state lives in two places:

1. **PostgreSQL database** — users, tags, assets, scans metadata, vulnerabilities, findings, acceptances, ingestion history, threat intel, KEV and audit log.
2. **Data volume** (`/data`, bind mount `./data` locally) — committed input fixtures/snapshots plus runtime artifacts:
   - `raw/<sha256>.nessus` — archived raw report copies (can be large; needed for reprocessing/evidence)
   - `seed_credentials.txt` — local-only generated demo passwords (sensitive; mode 600; back up only if needed, or rotate on restore)
   - optional local enrichment snapshots (`msrc_patch_snapshot.json`, `kev_snapshot.json`, `threat_watchlist.json`, `poc_inventory.csv`) if refreshed

For SQLite usage (tests/dev), the single database file is the database; still back up the raw archive if reports matter.

## Docker Compose backup

```bash
# 1. Database dump (consistent, custom format)
docker compose exec -T db pg_dump -U "${POSTGRES_USER:-anubis}" -d "${POSTGRES_DB:-anubis}" -Fc \
  > "anubis-db-$(date +%Y%m%d-%H%M%S).dump"

# 2. Data volume (raw reports, snapshots, optional seed credentials)
docker run --rm -v anubissreport_anubis_data:/data:ro -v "$PWD":/backup alpine \
  tar czf "/backup/anubis-data-$(date +%Y%m%d-%H%M%S).tar.gz" -C /data .

# 3. Protect backups
chmod 600 anubis-db-*.dump anubis-data-*.tar.gz
```

(Compose project/volume prefix depends on the directory name; list volumes with `docker volume ls`.)

## Docker Compose restore

```bash
# Stop the application so migrations/seeding do not race the restore
docker compose stop app

# Recreate database contents (assumes db container is running; drop/recreate schema if restoring over existing data)
docker compose exec -T db dropdb -U "${POSTGRES_USER:-anubis}" --if-exists "${POSTGRES_DB:-anubis}"
docker compose exec -T db createdb -U "${POSTGRES_USER:-anubis}" "${POSTGRES_DB:-anubis}"
docker compose exec -T db pg_restore -U "${POSTGRES_USER:-anubis}" -d "${POSTGRES_DB:-anubis}" --no-owner < anubis-db-YYYYMMDD-HHMMSS.dump

# Restore data volume
docker run --rm -v anubissreport_anubis_data:/data -v "$PWD":/backup alpine \
  sh -c "rm -rf /data/* && tar xzf /backup/anubis-data-YYYYMMDD-HHMMSS.tar.gz -C /data && chown -R 10001:10001 /data"

# Start (entrypoint runs alembic upgrade head; set ANUBIS_AUTO_SEED=false on restore to avoid reseeding)
ANUBIS_AUTO_SEED=false docker compose up -d app
docker compose logs -f app
curl -fsS http://localhost:8000/api/health
```

After restore, verify: admin login, asset count (120 for demo), findings count (398), latest ingestion run/audit tail, watchlist version and KEV count. If the backup pre-dates migrations, take a backup before upgrading and let `alembic upgrade head` run after restore.

## Bare-metal / local backup

PostgreSQL URL form (`ANUBIS_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/anubis`):

```bash
pg_dump -Fc "$PG_URL" > anubis-$(date +%F).dump
pg_restore --clean --if-exists -d "$PG_URL" anubis-YYYY-MM-DD.dump
```

SQLite (`ANUBIS_DATABASE_URL=sqlite:///./anubis.db`):

```bash
sqlite3 anubis.db ".backup 'anubis-backup-$(date +%F).db'"
# restore:
cp anubis-backup-YYYY-MM-DD.db anubis.db
```

Also archive the configured `ANUBIS_DATA_DIR` (includes `raw/`) and any custom `ANUBIS_RAW_ARCHIVE_DIR`.

## Restore drill / verification

Run periodically against a scratch environment:

1. Restore dump + volume into fresh compose project.
2. Confirm migrations: `docker compose exec app python -m alembic current`.
3. Check `/api/health`, login as admin, and compare `python -m app.cli overview` counts against pre-backup.
4. Re-import a raw report by checksum — it should be reported as duplicate, proving archive/database alignment.
5. Retain backups according to data-retention policy; audit logs may contain usernames/IPs and must be protected accordingly.

## Disaster recovery notes

- Raw `.nessus` archives can be re-ingested to rebuild scan/finding data, but **users, tags, acceptances, audit history and threat intel** exist only in the database — database backups are mandatory.
- `seed_credentials.txt` is only needed to recover demo passwords; in production omit it from backups or rotate local passwords after restore.
- Losing `data/threat_watchlist.json`, `kev_snapshot.json` or `msrc_patch_snapshot.json` does not lose already-loaded enrichment (stored in tables), but re-seeding an empty database requires the committed fixtures.
