# Anubis Architecture

## Overview

```
Nessus API / staged .nessus files
        │  (nessus_client / ingestion)
        ▼
Raw SHA-256 archive  ──►  Parser (defusedxml)  ──►  Consolidated SQL schema
(data/raw)                                        (PostgreSQL in Compose,
                                                   SQLite for tests/dev)
                                                        │
        MSRC SUG v2.0 snapshot / live API ──────────────┤ patch availability
        CISA KEV snapshot / catalog URL  ───────────────┤ KEV exploitation signal
        Curated watchlist JSON           ───────────────┤ mortgage threat flags
                                                        ▼
                              FastAPI JSON API + static React SPA
                                                        │
                              React/Vite/TS UI (light/dark, CSV export)
```

## Backend modules (`backend/app/`)

| Module | Responsibility |
|---|---|
| `main.py` | FastAPI factory, CORS, security headers/CSP, correlation-ID request logging, static SPA serving |
| `config.py` | Pydantic settings (`ANUBIS_` env prefix) and derived data paths |
| `models.py` | SQLAlchemy 2.0 models: users/tags/sessions, assets, scans, vulnerabilities, findings, risk acceptances, ingestion runs/items, threat intel, KEV, audit |
| `db.py` / `alembic/` | Engine/session management and Alembic migration history |
| `auth.py` / `security.py` / `deps.py` | Local authentication, Argon2id hashing, session idle/absolute expiry, lockout, CSRF verification, RBAC dependencies |
| `inventory.py` | Central inventory CSV validation/import, standard tag vocabulary, deterministic PoC inventory generator |
| `nessus_parser.py` | Defused-XML `.nessus` parser; extracts report metadata, hosts, plugins, CVSS/VPR and CVE fields |
| `nessus_client.py` | Nessus API client: discovery of completed scans, export request, async file status polling, download |
| `ingestion.py` | Existing-data and API ingestion orchestration, checksum dedupe, raw archive, finding episode lifecycle, per-item isolation, retries |
| `vpr.py` | VPR band mapping |
| `patch.py` | MSRC SUG v2.0 adapter, concrete-KB rule, snapshot loader and enrichment sync |
| `kev.py` | CISA KEV catalog loader/sync; sets KEV fields only |
| `threat_intel.py` | Watchlist schema validation/citations, load, flag application and recomputation |
| `acceptance.py` | Accept/revoke risk acceptance with audit logging |
| `metrics.py` | Finding filter/query layer, scope enforcement, acceptance state sync, MTTR and dashboard summary |
| `exporting.py` | 28-column CSV export of the filtered finding set |
| `audit.py` | Append-only audit insert with sensitive-key redaction |
| `seed.py` | Idempotent PoC seeding: users, inventory, demo scans, enrichment, acceptance timeline |
| `cli.py` | Administration and data-pipeline CLI |
| `serializers.py` / `schemas.py` | API response serialization (UTC ISO-8601) and request validation |

## Data model essentials

- **Asset** belongs to many `Tag`s. Standard tags are `dept:<Department>` and `env:<Environment>`. Blank inventory mappings create an unclassified asset (no/partial tags) visible in the exception list.
- **Scan** stores SHA-256 checksum (unique), source, external scan/history IDs, report name, scan date, raw archive path, host/finding counts and ingestion run.
- **Vulnerability** is keyed by plugin/CVE content (`vuln_key`), storing severity, CVSS score/version/vector, VPR score/band, patch status/KB/URL/source/checked timestamp, KEV fields and watchlist flag/details.
- **Finding** is an *episode* of one vulnerability on one asset: `open` → `accepted` (optional) → `resolved`; a later observation after resolution creates a new episode. `resolved_scan_id`/`resolved_at` are set only when a report covers the asset and omits the vulnerability.
- **RiskAcceptance** is an append-only history row per acceptance period: reason, owner, accepted_by/at, expires_at, revoked_by/at. Active = not revoked and within `[accepted_at, expires_at)`.
- **IngestionRun** aggregates counts/status (`running`, `completed`, `partial`, `failed`) and `retry_of_run_id`; **IngestionItem** records source ref, display name, checksum, resulting scan, status and sanitized error message per report.
- **ThreatActor / ThreatCveMapping / ThreatTargetingEvidence** hold the curated watchlist with public source URLs, publication dates and retrieval dates.
- **AuditLog** is append-only from the application perspective and contains actor, action, entity, JSON details, IP and user agent.

## Request flows

### Ingestion

1. POST `/api/ingestions` (administrator + CSRF) validates mode and dates.
2. `existing_data` lists `.nessus`/`.xml` files under `ANUBIS_EXISTING_DATA_DIR`; `nessus_api` discovers completed scans via `/scans`, filters creation time to the requested UTC date range, and exports each with its scan history ID.
3. Each report is checksummed and parsed. Invalid XML fails that item only (nested transaction isolates it); out-of-range reports skip; duplicate checksums skip and link to the existing scan.
4. For hosts present in the report, seen vulnerabilities create/update episodes; previously open/accepted findings absent from that host's observation set are marked resolved (active acceptances close at resolution time).
5. Run and audit records capture counts and status.

### Authentication & sessions

- Passwords: Argon2id (`argon2-cffi` `PasswordHasher` defaults).
- Login failures increment a counter; five failures lock the account for 15 minutes. Successful login resets the counter.
- Sessions store only a SHA-256 token hash; the raw token lives in an HttpOnly, SameSite=Lax cookie. Idle timeout defaults to 30 minutes and absolute lifetime to 8 hours; expired/revoked sessions are rejected and failed sessions audited.
- A per-session CSRF token is returned from login/`/api/auth/me` and required in `X-CSRF-Token` on state-changing requests.

### RBAC and filtering

- All finding queries build on `visible_finding_query`: admins unfiltered; other users require at least one exact shared tag (OR across their tags); users with no tags see nothing.
- Filters (date range, department/environment, VPR band, CVSS min/max, patch status, threat flag, KEV, status, text, asset) are shared by findings list, metrics, and CSV export. Filtering never broadens scope.
- Asset detail and finding detail lookups apply the same scope and return 404 for out-of-scope IDs.

### MTTR

For resolved episodes: duration = `resolved_at − first_seen_at`, minus overlap with each risk-acceptance period clipped to the episode window. Active accepted findings are excluded from the resolved cohort. Mean and median are computed over the resolved findings in the current filtered, scoped view.

## API summary

| Method & path | Access | Purpose |
|---|---|---|
| `GET /api/health` | public | Liveness + DB check |
| `POST /api/auth/login` | public | Login, sets session cookie, returns user + CSRF |
| `POST /api/auth/logout` | auth + CSRF | Revoke session/cookie |
| `GET /api/auth/me` | auth | Current user, tags, CSRF, session metadata |
| `GET /api/meta` | auth | Vocabulary, capabilities, intel load status |
| `GET /api/metrics/summary` | auth, scoped | KPIs, band/dept/env/patch distributions, MTTR, top assets/vulns |
| `GET /api/findings` | auth, scoped | Paginated findings with filters |
| `GET /api/findings/export.csv` | auth, scoped | Filtered CSV export (audited) |
| `GET /api/findings/{id}` | auth, scoped | Finding detail |
| `POST /api/findings/{id}/accept` | admin + CSRF | Create/replace active risk acceptance |
| `POST /api/findings/{id}/acceptance/revoke` | admin + CSRF | Revoke active acceptance |
| `GET /api/assets`, `/api/assets/{id}` | auth, scoped | Tag-scoped inventory with finding counts |
| `GET /api/threat-watchlist` | auth | Cited watchlist and flagged CVEs |
| `GET /api/ingestions`, `/{id}` | admin | Ingestion history and run items |
| `POST /api/ingestions`, `/{id}/retry` | admin + CSRF | Run ingestion / retry failed run |
| `GET /api/audit` | admin | Paginated, action-prefix filtered audit log |

## Frontend

`frontend/` is a React 18 + Vite + TypeScript SPA. It uses cookie sessions, attaches `X-CSRF-Token` to mutations, keeps filter state in URL query parameters for shareable views, and renders CSS-variable light/dark themes. Charts are accessible labelled CSS bars; tables use semantic headers, buttons have visible/accessible labels and focus rings, and the detail drawer closes on Escape. Production builds are served by FastAPI with CSP and security headers; `/assets` is mounted from `frontend/dist/assets`.

## Deployment topology

- **Docker Compose**: `postgres:17-alpine` + application image. The multi-stage image builds the frontend with Node 22, then installs backend Python dependencies on `python:3.13-slim`, runs as non-root uid 10001, applies Alembic migrations on start, optionally seeds idempotently, and serves via Uvicorn on port 8000. PostgreSQL and data volumes persist across restarts.
- **SQLite** is supported for tests and lightweight local runs (`ANUBIS_DATABASE_URL=sqlite:///...`); PostgreSQL remains the target for Compose/production.
