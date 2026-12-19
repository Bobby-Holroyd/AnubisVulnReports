# Security Guide

## Credential exposure and rotation (action required)

The original workspace contained an untracked `./idea` file holding plaintext Nessus credentials. The repository `.gitignore` excludes `idea`, `.env`, `.env.*` (except `.env.example`), `seed_credentials*`, database files and raw runtime archives, and `scripts/secret_scan.sh` (run in CI) fails if any of these become tracked or if high-signal credential patterns appear in tracked content.

**Treat any credentials that appeared in `idea`, terminal history, logs or a local `.env` as compromised.**

1. **Revoke the exposed Nessus API keys** in the Nessus UI (Settings → My Account → API Keys → regenerate/revoke) or ask the Nessus administrator to do so.
2. **Create new API keys** with the minimum access needed for report discovery/export (dedicated service account preferred). Do not reuse the old access/secret key pair.
3. **Rotate any password that was stored alongside them**, including any Nessus local account password if present.
4. **Place the new values only in a local `.env` or secret manager** (`ANUBIS_NESSUS_ACCESS_KEY`, `ANUBIS_NESSUS_SECRET_KEY`), never in tracked files. Restrict `.env` permissions (`chmod 600 .env`).
5. **Check exposure**: `git log --all --full-history -- idea` should be empty; `git grep -nIE 'X-ApiKeys|secretKey=' $(git rev-list --all)` should return nothing. If a secret was ever committed, rotate first, then purge history with `git filter-repo` and force-push with maintainer approval.
6. **Review audit/access logs** for unexpected Nessus API usage under the old keys.

If `idea` is no longer needed, remove it locally; it is intentionally ignored and must never be staged (`git add -f` must not be used).

### Seeded local accounts

- `seed_demo` generates unique one-time passwords (18 characters) per user; no default password is hard-coded for seeded accounts.
- Generated passwords are written to `data/seed_credentials.txt` (or `/data/seed_credentials.txt` in Compose) with mode `0600` and are git-ignored. They are printed in logs only in the CLI `create-user`/`reset-password` one-time paths, never written to audit details.
- Supplying `ANUBIS_SEED_ADMIN_PASSWORD` / `--password` avoids writing that password to the generated-credentials file, but it still exists in the environment/shell — prefer rotating after provisioning.
- Rotate local accounts with `python -m app.cli reset-password <username>` or `set-tags`; disable leavers via inventory/admin controls (`disabled_user` demonstrates rejection at login).

## Authentication controls

| Control | Implementation |
|---|---|
| Password storage | Argon2id (`argon2-cffi` `PasswordHasher`) with per-password random salt |
| Local accounts only | No external IdP/OIDC; users/roles stored locally |
| Session token | 256-bit random token in `HttpOnly`, `SameSite=Lax` cookie; only SHA-256 hash stored server-side |
| Idle timeout | 30 minutes default (`ANUBIS_SESSION_IDLE_MINUTES`) |
| Absolute timeout | 8 hours default (`ANUBIS_SESSION_ABSOLUTE_HOURS`) |
| Lockout | 5 failed logins within 15 minutes → 15-minute lock (`ANUBIS_LOGIN_MAX_FAILURES`, `ANUBIS_LOGIN_LOCKOUT_MINUTES`); boundary tested |
| Disabled accounts | Rejected at login regardless of password |
| CSRF | Per-session token returned by login/`me`; required in `X-CSRF-Token` on all state-changing endpoints (logout, acceptance, ingestion, retry) |
| Enumeration | Login failures use a generic message except explicit lockout notice |
| Session revocation | Logout revokes the server session and deletes the cookie; expired/lockout events are audited |

Production hardening:

- Set `ANUBIS_COOKIE_SECURE=true` behind HTTPS.
- Set a long random `ANUBIS_SECRET_KEY` and strong `POSTGRES_PASSWORD`; never ship Compose defaults to a shared environment.
- Terminate TLS at a reverse proxy and limit `/api/auth/login` by source IP at the edge (application lockout is per account).
- Keep `ANUBIS_NESSUS_VERIFY_TLS=true` unless using a controlled internal CA.
- Use a read-only Nessus service account and restrict egress from the Anubis container.
- Restrict the audit log and ingestion pages to administrators (already enforced server-side; UI hides them for non-admins).

## Authorization and data scoping

- Non-admin visibility requires at least one tag in common with the asset, using exact slugs. Tags are OR-combined; a user with `dept:HR` and `env:Staging` sees HR assets, Staging assets, or both. A user with no tags sees nothing.
- Enforcement is server-side in the query layer shared by listing, metrics, CSV export, asset detail and finding detail. Out-of-scope object IDs return `404` to avoid confirming existence.
- Filter parameters cannot widen scope. CSV exports use the same scoped query and write an audit record with row count and filters.
- Only administrators can view audit/ingestion endpoints, run ingestion or change risk acceptance; the API returns `403` for others and UI routes are hidden/guarded.
- Inventory values outside the department/environment vocabulary are rejected; blank values yield unclassified assets with no artificial tag access.

## Audit logging

- Actions include login success/failure, lockout, logout, session checks, user creation/tag changes/password resets, inventory import, ingestion runs/retries, CSV exports, risk acceptance creation/revocation and KEV/watchlist/patch syncs.
- Sensitive keys (`password`, `token`, `secret`, `api_key`, `csrf_token`, `authorization`, `cookie`, etc.) are recursively masked in audit `details` before persistence.
- Records are append-only through application APIs (no update/delete endpoints). For stronger tamper evidence in production, ship logs to a write-only central store and restrict database permissions; database superusers can still alter tables, so protect backups and DB roles.
- Request logs use correlation IDs (`X-Correlation-ID`) and never include credential values or response bodies.

## Application security headers and input handling

- CSP: `default-src 'self'; script-src 'self'; object-src` not allowed; frame ancestors denied; inline styles permitted for React style props.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`.
- Nessus XML is parsed with `defusedxml` to prevent XXE/entity expansion. Uploaded/imported XML errors are isolated per report and returned as sanitized messages.
- Nessus API credentials are sent only to the configured Nessus URL; error messages redact key values via `sanitize_error`.
- Request schemas enforce field lengths and date formats; acceptance requires reason, owner and expiry.

## Secret hygiene checklist

- [ ] `.env`, `idea`, `seed_credentials*`, `*.db`, `*.key`, `*.pem`, `.venv/`, `node_modules/` ignored and untracked.
- [ ] `make secret-scan` passes locally and in CI.
- [ ] No credentials in commit messages, README, docs, tests or snapshots.
- [ ] Demo account passwords retrieved from the local-only file and rotated/disabled outside PoC demos.
- [ ] Exposed Nessus keys revoked and replaced; rotation recorded in the team's credential register.
- [ ] Backups containing the database or data volume encrypted and access-restricted.
