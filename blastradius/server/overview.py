"""Workspace overview: counts and lists read from saved analyses, nothing estimated."""

from __future__ import annotations

import time

from fastapi import APIRouter, Query, Request
from sqlalchemy import case, func, select

from blastradius.security.decision import Decision
from blastradius.server.auth import membership, require_user
from blastradius.server.config import Settings
from blastradius.server.db import Database
from blastradius.server.models import (
    Analysis,
    AnalysisStatus,
    Organization,
    Project,
    RepositoryConnection,
)
from blastradius.server.persistence import cutoff
from blastradius.server.plans import entitlements

PROJECT_LIMIT = 50
RECENT_LIMIT = 6
DAY = 86_400


def _count(condition):
    return func.coalesce(func.sum(case((condition, 1), else_=0)), 0)


def _check(row) -> dict:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "base_label": row.base_label,
        "candidate_label": row.candidate_label,
        "candidate_ref": row.candidate_ref,
        "input_type": row.input_type,
        "created_at": row.created_at,
        "status": row.status,
        "decision": row.decision,
    }


CHECK_COLUMNS = (
    Analysis.id,
    Analysis.project_id,
    Analysis.base_label,
    Analysis.candidate_label,
    Analysis.candidate_ref,
    Analysis.input_type,
    Analysis.created_at,
    Analysis.status,
    Analysis.decision,
)


def overview_router(db: Database, settings: Settings) -> APIRouter:
    router = APIRouter()

    @router.get("/api/organizations/{organization_id}/overview")
    def overview(
        organization_id: str, request: Request, days: int = Query(30, ge=1, le=365)
    ):
        with db.session() as session:
            user = require_user(request, session, settings)
            membership(session, user, organization_id)
            org = session.get(Organization, organization_id)
            assert org is not None
            now = time.time()
            # Results past the plan's retention are never counted.
            window = min(days, entitlements(org).retention_days)
            in_window = (
                Analysis.organization_id == organization_id,
                Analysis.created_at > max(now - window * DAY, cutoff(org, now)),
            )
            done = Analysis.status == AnalysisStatus.SUCCEEDED
            totals = session.execute(
                select(
                    func.count().label("checks"),
                    *(
                        _count(done & (Analysis.decision == decision)).label(name)
                        for name, decision in (
                            ("blocked", Decision.BLOCK),
                            ("review", Decision.REVIEW),
                            ("safe", Decision.SAFE),
                        )
                    ),
                    _count(Analysis.status == AnalysisStatus.FAILED).label("failed"),
                    _count(
                        Analysis.status.in_([AnalysisStatus.QUEUED, AnalysisStatus.RUNNING])
                    ).label("running"),
                    func.coalesce(func.sum(Analysis.critical_paths_added), 0).label("paths_added"),
                    func.coalesce(func.sum(Analysis.critical_paths_removed), 0).label(
                        "paths_removed"
                    ),
                ).where(*in_window)
            ).one()
            verified = session.scalar(
                select(func.count()).where(
                    *in_window,
                    done,
                    Analysis.decision != Decision.SAFE,
                    Analysis.result[("remediation", "verification", "status")].as_string()
                    == "verified",
                )
            )
            newest = (
                select(
                    *CHECK_COLUMNS,
                    func.count().over(partition_by=Analysis.project_id).label("checks"),
                    func.row_number()
                    .over(
                        partition_by=Analysis.project_id,
                        order_by=(Analysis.created_at.desc(), Analysis.id),
                    )
                    .label("position"),
                )
                .where(*in_window)
                .subquery()
            )
            rows = session.execute(
                select(
                    Project.id.label("project"),
                    Project.name,
                    Project.archived_at,
                    RepositoryConnection.full_name,
                    newest,
                )
                .outerjoin(newest, (newest.c.project_id == Project.id) & (newest.c.position == 1))
                .outerjoin(
                    RepositoryConnection,
                    (RepositoryConnection.project_id == Project.id)
                    & (RepositoryConnection.status == "active"),
                )
                .where(Project.organization_id == organization_id)
                .order_by(
                    Project.archived_at.is_not(None),
                    newest.c.created_at.is_(None),
                    newest.c.created_at.desc(),
                    Project.name,
                    Project.id,
                )
                .limit(PROJECT_LIMIT)
            ).all()
            return {
                "days": window,
                "generated_at": now,
                "totals": {
                    **{
                        name: int(totals._mapping[name])
                        for name in (
                            "checks",
                            "blocked",
                            "review",
                            "safe",
                            "failed",
                            "running",
                            "paths_added",
                            "paths_removed",
                        )
                    },
                    "verified_fixes": verified or 0,
                },
                "project_total": session.scalar(
                    select(func.count()).where(Project.organization_id == organization_id)
                ),
                "projects": [
                    {
                        "id": row.project,
                        "name": row.name,
                        "archived": row.archived_at is not None,
                        "repository": row.full_name,
                        "checks": row.checks or 0,
                        "latest": _check(row) if row.id else None,
                    }
                    for row in rows
                ],
                "recent": [
                    _check(row)
                    for row in session.execute(
                        select(*CHECK_COLUMNS)
                        .where(*in_window)
                        .order_by(Analysis.created_at.desc(), Analysis.id)
                        .limit(RECENT_LIMIT)
                    )
                ],
            }

    return router
