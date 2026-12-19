# Design Decisions

| Area | Decision | Rationale / trade-off |
|---|---|---|
| Stack | PostgreSQL + Python/FastAPI + SQLAlchemy/Alembic + React/Vite/TypeScript; Docker Compose | Mature relational integrity for findings/metrics, typed API contracts, fast SPA builds; Postgres is the production target. |
| Local/test database | SQLite fallback with `create_all`/Alembic batch mode | Enables deterministic tests and local runs where Docker/Postgres is unavailable. All tests run against SQLite; compose targets Postgres. |
| Report sources | Two modes: `existing_data` (staged `.nessus`) and `nessus_api` (discover completed scan histories in date range, export/download) | Covers both PoC fixture-driven workflow and real Nessus usage. API polling/backoff is injectable for deterministic tests. |
| Deduplication | SHA-256 content checksum unique on scans; raw archive keyed by checksum | Re-imports are idempotent and preserve evidence without duplicate findings. |
| Finding lifecycle | Findings are episodes keyed by asset + vulnerability; resolution requires the asset be *present* in a later completed report and the vulnerability absent | Prevents skipped hosts from being falsely “resolved”. Reappearance starts a new episode and preserves history. |
| MTTR | Only scan-confirmed resolved episodes; first-seen → resolved minus active acceptance overlap; acceptance periods retained in history | Matches audit-grade remediation measurement and makes risk acceptance neutral to remediation metrics while active. |
| Acceptance | Admin-only accept/revoke with required reason, owner and expiry; status `accepted` remains visible with badge but excluded from open backlog/metrics/MTTR; auto-expires to `open` | Preserves transparency and enforces ownership/expiry rather than hiding risk. |
| RBAC | Non-admin visibility is OR across exact shared tags; no tags → zero assets; admin → all; enforced in shared query layer + object lookups | Simple, auditable least-privilege model aligned with department/environment tags; avoids leaking existence via 403/404 differences. |
| Auth | Local accounts only; Argon2id; hashed session tokens in HttpOnly cookie; 30 min idle/8 h absolute; 5 failures in 15 min → 15 min lock; CSRF header on mutations | Meets stated security requirements without external dependencies. |
| Patch availability | MSRC SUG v2.0 adapter; only numeric article names (≥6 digits) count as concrete KB; Microsoft-issued CVE with products but no KB → `not_yet_available`; third-party/unknown/no CVE → `unknown` | Prevents falsely claiming “no patch” from absence of a vendor KB; generic release-notes links are not updates. Snapshot enables offline/CI determinism with a live refresh script. |
| KEV | Snapshot/URL catalog stored independently; never sets mortgage flag | KEV is an exploitation signal, not mortgage-sector targeting evidence. |
| Mortgage threat intel | Curated JSON watchlist with mandatory public URLs and retrieval dates, validated on load, 30-day review cadence; unverifiable claims rejected; BrainCipher has no asserted CVE | Auditability and defensibility of “mortgage-broker targeted” claims; avoids inventing CVE links. |
| VPR/CVSS | VPR bands Low 0–3.9, Medium 4–6.9, High 7–8.9, Critical 9–10; CVSS stored/displayed with version and vector | Required reporting vocabulary; avoids mixing CVSS versions without context. |
| PoC inventory | 120 Windows assets, 6 departments × 20; per dept 14 Windows 11 / 3 Windows 10 / 3 Server; 12/5/3 Production/Staging/Development; tags `dept:<Name>`, `env:<Env>` | Matches PoC requirements and supports meaningful RBAC/tag tests. |
| Demo scans | Four synthetic `.nessus` reports on fixed dates ≥60 days apart with scripted skip, re-appearance and acceptance cases | Reproducible MTTR/timeline tests without external Nessus access. |
| Seeding & credentials | Idempotent `seed-demo`; generated one-time passwords written only to git-ignored `seed_credentials.txt` (0600); no default password in source; optional local admin override not echoed/written | Prevents credential leakage in Git while enabling demo login. `./idea` secrets are ignored and documented for rotation. |
| Frontend | React SPA with CSS variables for light/dark, accessible CSS bar charts (no chart dependency), URL-synced filters, detail drawer, server-enforced scope | Smaller dependency surface, WCAG-oriented semantics/focus/contrast, easy static serving under FastAPI CSP. |
| Container | Multi-stage Node build + Python slim runtime, non-root uid 10001, Alembic upgrade on entrypoint, optional idempotent seed, healthcheck, named data/DB volumes | Single deployable container with migrations and persistent data. |
| Secrets/CI | `.gitignore` + `.dockerignore` + `scripts/secret_scan.sh` + GitHub Actions | Guard against committing local-only `idea`, `.env`, credentials, databases or high-signal keys. |

## Known limitations / future work

- The committed patch/KEV/watchlist snapshots are point-in-time; schedule `sync-patches`, `sync-kev` and watchlist reviews for production freshness.
- Nessus API integration is tested with mocked HTTP transports; validate against a real Nessus instance and TLS/corporate proxy settings before production. Live export timing can be long for large scans and currently runs synchronously in the request; move to a background worker/queue if needed.
- Lockout is per-account; add edge rate limiting per IP for internet-facing deployments.
- Audit log is append-only at the application layer; use DB role restrictions and external log shipping for tamper-evident retention.
- Docker image build/run was not executed in the original development sandbox because the Docker daemon socket was unavailable; Compose configuration and multi-stage Dockerfile are provided and CI/local Docker environments should validate them (`docker compose up --build`).
