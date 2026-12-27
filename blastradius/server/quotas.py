import time
from collections.abc import Collection, Iterable
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from blastradius.server.failures import FailureCode
from blastradius.server.models import (
    Analysis,
    AuditEvent,
    GitHubRun,
    Invitation,
    Membership,
    Organization,
    Project,
    Usage,
)
from blastradius.server.plans import CHECKS_PER_CHANGE, entitlements

QUOTA_EXCEEDED = "analysis_quota_exceeded"


def period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def resets_at(current_period: str) -> float:
    """Start of the month after `current_period` in UTC, when its counters stop applying."""
    year, month = (int(part) for part in current_period.split("-"))
    following = (year + 1, 1) if month == 12 else (year, month + 1)
    return datetime(*following, 1, tzinfo=timezone.utc).timestamp()


def lock_org_if_exists(db: Session, organization_id: str) -> bool:
    return (
        db.scalar(
            select(Organization.id)
            .where(Organization.id == organization_id)
            .with_for_update()
        )
        is not None
    )


def lock_org(db: Session, organization_id: str) -> Organization:
    org = db.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if not org:
        raise HTTPException(404, "not_found")
    return org


def counts(db: Session, org: Organization) -> dict[str, int]:
    return grouped_counts(db, [org.id])[org.id]


def grouped_counts(db: Session, organization_ids: Collection[str]) -> dict[str, dict[str, int]]:
    ids = list(organization_ids)
    result = {
        organization_id: {"projects": 0, "members": 0, "pending_invitations": 0}
        for organization_id in ids
    }
    if not ids:
        return result
    queries = {
        "projects": select(Project.organization_id, func.count())
        .where(Project.organization_id.in_(ids), Project.archived_at.is_(None))
        .group_by(Project.organization_id),
        "members": select(Membership.organization_id, func.count())
        .where(Membership.organization_id.in_(ids))
        .group_by(Membership.organization_id),
        "pending_invitations": select(Invitation.organization_id, func.count())
        .where(
            Invitation.organization_id.in_(ids),
            Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None),
            Invitation.expires_at > time.time(),
        )
        .group_by(Invitation.organization_id),
    }
    for kind, query in queries.items():
        for organization_id, count in db.execute(query):
            result[organization_id][kind] = count
    return result


def quota(db: Session, org: Organization, kind: str) -> None:
    limits = entitlements(org).limits
    if kind == "analyses_per_month":
        usage = usage_row(db, org)
        if usage.analyses >= limits[kind]:
            raise HTTPException(402, QUOTA_EXCEEDED)
        usage.analyses += 1
    else:
        current = counts(db, org)
        count = current[kind]
        if kind == "members":
            count += current["pending_invitations"]
        if count >= limits[kind]:
            raise HTTPException(402, f"{kind}_quota_exceeded")


def already_counted(db: Session, run: GitHubRun) -> bool:
    """Was this pull request counted this month, so that its next check costs nothing?

    Call with the workspace locked. A run that was refused for the quota did not count. It
    is told apart by its error, because deleting a result also takes `analysis_id` away.
    """
    year, month = (int(part) for part in period().split("-"))
    checks = db.scalar(
        select(func.count())
        .select_from(GitHubRun)
        .outerjoin(Analysis, Analysis.id == GitHubRun.analysis_id)
        .where(
            GitHubRun.connection_id == run.connection_id,
            GitHubRun.pull_number == run.pull_number,
            GitHubRun.id != run.id,
            # A check from the end of last month that ran again this month was counted again.
            func.coalesce(Analysis.created_at, GitHubRun.created_at)
            >= datetime(year, month, 1, tzinfo=timezone.utc).timestamp(),
            or_(GitHubRun.error.is_(None), GitHubRun.error != QUOTA_EXCEEDED),
        )
    )
    return bool(checks and checks % CHECKS_PER_CHANGE)


# The service failed, not the submitted input. Timeouts and worker crashes stay
# counted because an input can cause them on purpose.
REFUNDED = (
    FailureCode.SERVER_RESTARTED,
    FailureCode.SERVICE_LEASE_LOST,
    FailureCode.DISPATCH_FAILED,
)


def refund_interrupted(db: Session, job: Analysis) -> None:
    """Return the monthly check of an upload that the service itself interrupted.

    Call once, in the transaction that makes the job terminal (after locking the
    workspace Organization first, then Analysis). GitHub checks are excluded:
    they rerun by themselves without being charged again.
    """
    if job.error not in REFUNDED or job.input_type == "github":
        return
    charged = datetime.fromtimestamp(job.created_at, timezone.utc).strftime("%Y-%m")
    db.execute(
        update(Usage)
        .where(
            Usage.organization_id == job.organization_id,
            Usage.period == charged,
            Usage.analyses > 0,
        )
        .values(analyses=Usage.analyses - 1)
        .execution_options(synchronize_session=False)
    )


def usage_row(db: Session, org: Organization) -> Usage:
    current_period = period()
    used = db.get(Usage, (org.id, current_period))
    if used is None:
        used = Usage(organization_id=org.id, period=current_period, analyses=0, exports=0)
        db.add(used)
    return used


def usage_payload(db: Session, org: Organization) -> dict:
    current_period = period()
    used = db.get(Usage, (org.id, current_period))
    return _payload(org, current_period, used, counts(db, org))


def usage_payloads(db: Session, orgs: Iterable[Organization]) -> dict[str, dict]:
    by_id = {org.id: org for org in orgs}
    if not by_id:
        return {}
    current_period = period()
    used = {
        row.organization_id: row
        for row in db.scalars(
            select(Usage).where(
                Usage.organization_id.in_(list(by_id)), Usage.period == current_period
            )
        )
    }
    current = grouped_counts(db, by_id)
    return {
        organization_id: _payload(
            org, current_period, used.get(organization_id), current[organization_id]
        )
        for organization_id, org in by_id.items()
    }


def _payload(
    org: Organization, current_period: str, used: Usage | None, current: dict[str, int]
) -> dict:
    plan = entitlements(org)
    limits = plan.limits
    analyses = used.analyses if used else 0
    seats = current["members"] + current["pending_invitations"]
    return {
        "period": current_period,
        "analyses": analyses,
        "exports": used.exports if used else 0,
        **current,
        "limits": limits,
        # Never negative: after a downgrade a workspace can hold more than its limit.
        "remaining": {
            "analyses_per_month": max(0, limits["analyses_per_month"] - analyses),
            "projects": max(0, limits["projects"] - current["projects"]),
            "members": max(0, limits["members"] - seats),
        },
        "resets_at": resets_at(current_period),
        "features": plan.features,
        "plan": org.plan,
    }


def usage_history(db: Session, organization_id: str, months: int) -> list[dict]:
    """Stored months, newest first. A month without activity has no row."""
    return [
        {"period": row.period, "analyses": row.analyses, "exports": row.exports}
        for row in db.scalars(
            select(Usage)
            .where(Usage.organization_id == organization_id)
            .order_by(Usage.period.desc())
            .limit(months)
        )
    ]


def plan_history(db: Session, organization_id: str, limit: int) -> list[dict]:
    """Plan changes, newest first. The actor is not returned: it is the operator."""
    return [
        {
            "changed_at": row.created_at,
            "before": row.details.get("before"),
            "after": row.details.get("after"),
            "limits": row.details.get("limits"),
        }
        for row in db.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organization_id == organization_id,
                AuditEvent.action == "plan.assigned",
            )
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id)
            .limit(limit)
        )
    ]
