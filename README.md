# Anubis — AnubisVulnReports

**Anubis** consolidates Nessus vulnerability reports into one SQL dataset, enriches every finding with risk and vendor context, and presents a tag-scoped, auditable reporting dashboard for a mortgage-broker estate.

Built with PostgreSQL, Python/FastAPI, SQLAlchemy + Alembic and a React/Vite/TypeScript frontend. A committed synthetic PoC dataset provides 120 Windows assets across six departments, four dated Nessus scans, patch data, CISA KEV and the curated **Anubis Mortgage Threat Watchlist**.

## Highlights

- **Report ingestion** — run Nessus reports for a date range or ingest existing `.nessus` data. Reports are archived by SHA-256 and deduplicated, so re-importing the same report is idempotent.
- **One consolidated dataset** — assets, scans, vulnerabilities, findings, ingestion runs/items, acceptances, enrichment and audit in one relational schema. Raw reports are archived under `data/raw/`.
- **Vulnerability intelligence** — VPR scores/bands (Low 0.0–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0), CVSS base score **with version**, vendor patch availability, CISA KEV (tracked separately) and the cited mortgage-broker watchlist.
- **Risk acceptance** — administrators record owner, reason and expiry. Active accepted findings remain visible with a badge but are removed from the open backlog, remediation metrics and MTTR; acceptance periods are excluded from MTTR when a finding later resolves.
- **Correct MTTR** — measured only when a **subsequent completed report** covers the asset and the finding is absent. Hosts skipped by a report are never treated as fixed.
- **Tag-scoped RBAC** — non-admin users see assets (and therefore findings, metrics and CSVs) sharing **at least one exact tag** with their account. Untagged users see zero assets; administrators see everything. Object-level detail routes enforce the same scope.
- **Auditability** — append-only audit log with correlation IDs, session/auth events, ingestions, exports (row count + filters), acceptance changes and redaction of sensitive keys.
- **Local accounts & sessions** — Argon2id password hashes, 30-minute idle / 8-hour absolute sessions, five failed logins in 15 minutes lock the account for 15 minutes, CSRF token required on mutations.
- **UI** — responsive light/dark dashboard with filters, charts, findings drawer with patch/threat citations, assets, watchlist, ingestion/admin pages, audit log and filtered CSV export.

## Quick start (Docker Compose)

```bash
cp .env.example .env          # set strong POSTGRES_PASSWORD and ANUBIS_SECRET_KEY
docker compose up -d --build
docker compose logs -f app
```

Open <http://localhost:8000>. On first start the entrypoint runs `alembic upgrade head` and, while `ANUBIS_AUTO_SEED=true`, seeds the idempotent PoC dataset. Generated one-time local passwords are written inside the data volume:

```bash
docker compose exec app cat /data/seed_credentials.txt   # mode 600, local/demo use only
```

Set `ANUBIS_SEED_ADMIN_PASSWORD` to override the admin password instead, or `ANUBIS_AUTO_SEED=false` to start empty. The admin can then create users and run ingestion from **Reports & ingestion**.

> The demo dataset is synthetic. Never reuse demo passwords or commit `seed_credentials.txt` / `.env`.

## Local development

Prerequisites: Python 3.12+ (tested on 3.14) and Node 22+.

```bash
python3 -m venv .venv && make setup
make frontend-install

# Backend (SQLite by default when ANUBIS_DATABASE_URL is unset)
make migrate
make seed
make dev-backend        # http://127.0.0.1:8000

# In a second terminal
make dev-frontend       # http://localhost:5173, proxies /api to :8000
```

Or build the frontend and let FastAPI serve it on one port:

```bash
make frontend-build
make run                # http://127.0.0.1:8000
```

`make seed` writes generated one-time passwords to `data/seed_credentials.txt` (git-ignored, mode 600). Use `ANUBIS_SEED_ADMIN_PASSWORD` or `--no-credentials-file` as preferred.

### Tests

```bash
make test
# or
PYTHONPATH=backend .venv/bin/python -m pytest backend/tests -q
```

96 tests cover VPR parsing, RBAC/object-level access, CSV exports, authentication security (Argon2id, lockout boundary, idle/absolute sessions, CSRF), acceptance/MTTR semantics, ingestion lifecycle (date filtering, dedupe, partial failure, retry, Nessus API client with mocked transport), patch adapter rules, KEV non-flagging, watchlist validation/citations, inventory import, seeding idempotency and CLI smoke paths.

## Seeded PoC accounts & scope

| Username | Role | Tags | Visible assets |
|---|---|---|---|
| `admin` | admin | — | 120 |
| `dept_it` | user | `dept:IT` | 20 |
| `dept_powerbi` | user | `dept:PowerBI` | 20 |
| `dept_hr` | user | `dept:HR` | 20 |
| `dept_salesusedevices` | user | `dept:SalesUseDevices` | 20 |
| `dept_entradevices` | user | `dept:EntraDevices` | 20 |
| `dept_compliancedevices` | user | `dept:ComplianceDevices` | 20 |
| `env_production` | user | `env:Production` | 72 |
| `hr_staging` | user | `dept:HR`, `env:Staging` | 45 |
| `untagged_user` | user | — | 0 |
| `disabled_user` | user (disabled) | — | login rejected |

Tags use exact slugs: `dept:<Name>` and `env:Production|Staging|Development`. Passwords are generated at seed time unless explicitly supplied; disabled accounts cannot log in.

## Demo dataset

Committed synthetic fixtures live in `data/`:

- `poc_inventory.csv` — 120 Windows assets: 6 departments × 20 assets. Per department: 14 Windows 11 (23H2/24H2/25H2), 3 Windows 10 (21H2/22H2), 3 Windows Server (2019/2022/2025); environments 12 Production / 5 Staging / 3 Development.
- `nessus_existing/demo-scan-{01..04}-{date}.nessus` — fixed synthetic scan dates **2026-09-01, 2026-09-22, 2026-10-16, 2026-11-15** (120/119/120/120 hosts).
- `msrc_patch_snapshot.json` — offline snapshot of MSRC Security Update Guide v2.0 lookups for 18 CVEs (14 seeded findings enriched).
- `kev_snapshot.json` — CISA KEV catalog snapshot (1,861 entries, catalog 2026.12.18).
- `threat_watchlist.json` — Anubis Mortgage Threat Watchlist `2026.12.18-poc1` (3 actors, 7 cited CVE mappings, retrieval date 2026-12-18, next review 2027-01-17).

Default seeded totals: **398 findings** = 363 open + 3 accepted + 32 resolved; **MTTR mean 31.19 days / median 21.0 days**; **49 open findings** match the mortgage watchlist; **207 open findings** are in KEV; 14 patch records applied. Timeline scenarios include historical accepted-then-resolved (acceptance time excluded from MTTR, 11-day result), skipped-host resolution only on a later report, and resolved-then-reappeared episodes.

## Enrichment semantics

- **VPR bands** — Low `0.0–3.9`, Medium `4.0–6.9`, High `7.0–8.9`, Critical `9.0–10.0`. CVSS is stored/displayed as base score plus version and vector.
- **Patch availability** — `available` (concrete numeric vendor KB, KB/advisory URL, source and checked timestamp), `not_yet_available` (Microsoft-issued CVE with affected products but no concrete update KB) or `unknown` (not listed, third-party/no vendor KB, or no CVE). Absence is **never** displayed as “no patch”. Generic “Release Notes” links do not count as a patch.
- **Mortgage-broker threat watchlist** — deliberately curated and publicly cited. Each actor/campaign has targeting evidence; each CVE mapping has a public source URL and retrieval date. A finding is flagged only when its CVE maps to a listed actor/campaign.
- **CISA KEV** — separately tracked exploitation signal. KEV membership alone never sets the mortgage-broker flag.

See [`docs/DATA_PROVENANCE.md`](docs/DATA_PROVENANCE.md) for citations and snapshot details.

## Acceptance & MTTR rules

- Only administrators can accept or revoke risk acceptance. Required fields: reason, owner and expiry date (end-of-day UTC).
- An active accepted finding has status `accepted`, is still visible in listings/detail/export with a badge, and is excluded from open backlog, remediation counts and MTTR until revoked or expired.
- Expired/revoked acceptances are retained as history and automatically return the finding to `open`.
- MTTR uses resolved episodes only. Duration is first-seen → resolved-at, minus active acceptance overlap clipped to the episode window.
- New episodes start after a resolution if the finding reappears, including in the same dataset. Reports only resolve findings for hosts present in that report.

## CLI

```bash
PYTHONPATH=backend .venv/bin/python -m app.cli --help
```

Commands include `init-db`, `seed-demo`, `overview`, `import-inventory`, `sync-kev`, `sync-watchlist`, `sync-patches` (snapshot or `--live` MSRC API), `ingest --mode existing_data|nessus_api`, `create-user`, `set-tags` and `reset-password`.

Refresh the offline vendor snapshot with:

```bash
make snapshot-patches
```

## Configuration

All backend settings use the `ANUBIS_` prefix; see [`.env.example`](.env.example). Key values: `ANUBIS_DATABASE_URL`, `ANUBIS_SECRET_KEY`, data/archive directories, Nessus URL + API keys, session/lockout policy, CORS origins, and optional local-only `ANUBIS_SEED_ADMIN_PASSWORD`. Docker Compose reads the `POSTGRES_*` / `ANUBIS_*` variables from `.env`.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data model, API and request flows
- [`docs/DATA_PROVENANCE.md`](docs/DATA_PROVENANCE.md) — synthetic dataset, MSRC/KEV snapshots and watchlist sources
- [`docs/SECURITY.md`](docs/SECURITY.md) — auth/session/CSRF/audit controls and credential rotation runbook
- [`docs/BACKUP_RESTORE.md`](docs/BACKUP_RESTORE.md) — PostgreSQL and archive backup/restore
- [`docs/DECISIONS.md`](docs/DECISIONS.md) — design decisions and trade-offs
- [`plan.txt`](plan.txt) — locked planning and acceptance criteria

## Security note — exposed credentials

`./idea` contains plaintext Nessus credentials from the original workspace and is **git-ignored; it has never been committed**. Anyone who has seen those credentials must treat them as compromised: revoke/rotate the Nessus API keys and any matching credentials immediately, then create new API keys scoped to read-only report export in Nessus. See [`docs/SECURITY.md`](docs/SECURITY.md) for the full rotation checklist.
