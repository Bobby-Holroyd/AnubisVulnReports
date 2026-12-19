"""Risk acceptance workflow.

Accepted findings remain visible in the inventory but leave the open backlog
and remediation metrics while the acceptance is active. The acceptance period
is excluded from MTTR durations; expiry or revocation returns the finding to
the open population.
"""
from __future__ import annotations

from datetime import date, datetime, time

from sqlalchemy.orm import Session

from .audit import write_audit
from .metrics import active_acceptance, sync_acceptance_states
from .models import STATUS_ACCEPTED, STATUS_OPEN, STATUS_RESOLVED, Finding, RiskAcceptance, User
from .utils import iso_utc, utcnow


class AcceptanceError(ValueError):
    pass


def accept_finding(
    session: Session,
    finding: Finding,
    acting_user: User,
    *,
    reason: str,
    owner: str,
    expires_on: date,
    ip_address: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> RiskAcceptance:
    now = now or utcnow()
    sync_acceptance_states(session, now=now)
    reason = (reason or "").strip()
    owner = (owner or "").strip()
    if not reason:
        raise AcceptanceError("A reason is required")
    if not owner:
        raise AcceptanceError("An accountable owner is required")
    if finding.status == STATUS_RESOLVED:
        raise AcceptanceError("Resolved findings cannot be accepted")
    if active_acceptance(finding.acceptances, now) is not None:
        raise AcceptanceError("Finding already has an active risk acceptance")
    expiry = datetime.combine(expires_on, time.max)
    if expiry <= now:
        raise AcceptanceError("Expiry date must be in the future")
    acceptance = RiskAcceptance(
        finding=finding,
        reason=reason,
        owner=owner,
        accepted_by=acting_user.username,
        accepted_at=now,
        expires_at=expiry,
    )
    session.add(acceptance)
    finding.status = STATUS_ACCEPTED
    finding.updated_at = now
    session.flush()
    write_audit(
        session,
        "finding.risk_accepted",
        actor=acting_user,
        entity_type="finding",
        entity_id=finding.id,
        details={
            "asset": finding.asset.hostname if finding.asset else None,
            "cve": finding.vulnerability.cve if finding.vulnerability else None,
            "reason": reason,
            "owner": owner,
            "expires_at": iso_utc(expiry),
        },
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return acceptance


def revoke_finding_acceptance(
    session: Session,
    finding: Finding,
    acting_user: User,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> None:
    now = now or utcnow()
    sync_acceptance_states(session, now=now)
    if finding.status != STATUS_ACCEPTED or active_acceptance(finding.acceptances, now) is None:
        raise AcceptanceError("Finding has no active risk acceptance")
    for acceptance in finding.acceptances:
        if acceptance.revoked_at is None and acceptance.expires_at > now:
            acceptance.revoked_at = now
            acceptance.revoked_by = acting_user.username
    finding.status = STATUS_OPEN
    finding.updated_at = now
    session.flush()
    write_audit(
        session,
        "finding.risk_acceptance_revoked",
        actor=acting_user,
        entity_type="finding",
        entity_id=finding.id,
        details={
            "asset": finding.asset.hostname if finding.asset else None,
            "cve": finding.vulnerability.cve if finding.vulnerability else None,
        },
        ip_address=ip_address,
        user_agent=user_agent,
    )
