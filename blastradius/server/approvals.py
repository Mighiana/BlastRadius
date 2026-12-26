"""Approvals: who looked at a REVIEW or BLOCK answer, when, and why. A record, nothing else.

Kept as audit events. An approval never changes the analysis, its report or the GitHub check.
"""

from __future__ import annotations

import unicodedata

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from blastradius.security.decision import Decision
from blastradius.server.auth import membership, require_user
from blastradius.server.beta import strict_origin
from blastradius.server.config import Settings
from blastradius.server.db import Database
from blastradius.server.models import Analysis, AnalysisStatus, AuditEvent, User
from blastradius.server.persistence import visible_analysis
from blastradius.server.quotas import lock_org
from blastradius.server.schemas import StrictModel

ACTION = "analysis.approved"
APPROVERS = ("owner", "admin")
APPROVABLE = (Decision.REVIEW.value, Decision.BLOCK.value)
REASON_LIMIT = 500
APPROVAL_LIMIT = 20
# Control characters, line breaks, unassigned and private code points.
_NOT_TEXT = frozenset({"Cc", "Cs", "Co", "Cn", "Zl", "Zp"})
# Marks that change the reading direction can make a text look like another one.
_DIRECTION = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
# Letters by their category that nobody can see: the Hangul fillers.
_BLANK_LETTERS = frozenset("\u115f\u1160\u3164\uffa0")


def _says_something(value: str) -> bool:
    """A reason of only spaces, marks or invisible characters explains nothing."""
    return any(unicodedata.category(c)[0] in "LN" and c not in _BLANK_LETTERS for c in value)


class ApprovalInput(StrictModel):
    reason: str = Field(min_length=1, max_length=REASON_LIMIT)

    @field_validator("reason")
    @classmethod
    def plain_text(cls, value: str) -> str:
        if any(unicodedata.category(c) in _NOT_TEXT or c in _DIRECTION for c in value):
            raise ValueError("invalid_text")
        if not _says_something(value):
            raise ValueError("invalid_text")
        return value


def _payload(row: AuditEvent, name: str | None) -> dict:
    return {
        "id": row.id,
        "analysis_id": row.target_id,
        "approved_by": {"id": row.actor, "name": name},
        "reason": row.details.get("reason"),
        "decision": row.details.get("decision"),
        "candidate_sha": row.details.get("candidate_sha"),
        "created_at": row.created_at,
    }


def _approvals(db: Session, job: Analysis) -> list[tuple[AuditEvent, str | None]]:
    rows = db.execute(
        select(AuditEvent, User.name)
        .outerjoin(User, User.id == AuditEvent.actor)
        .where(
            AuditEvent.organization_id == job.organization_id,
            AuditEvent.action == ACTION,
            AuditEvent.target_id == job.id,
        )
        .order_by(AuditEvent.created_at, AuditEvent.id)
        .limit(APPROVAL_LIMIT)
    )
    return [(event, name) for event, name in rows]


def _respond(approval: dict, status: int) -> JSONResponse:
    return JSONResponse({"approval": approval}, status_code=status)


def forget_reasons(db: Session, organization_id: str) -> None:
    """Before a workspace is deleted: nobody can read these texts afterwards, so they go."""
    for event in db.scalars(
        select(AuditEvent).where(
            AuditEvent.organization_id == organization_id, AuditEvent.action == ACTION
        )
    ):
        event.details = {key: value for key, value in event.details.items() if key != "reason"}


def approvals_router(db: Database, settings: Settings) -> APIRouter:
    router = APIRouter()

    @router.get("/api/analyses/{analysis_id}/approvals")
    def list_approvals(analysis_id: str, request: Request):
        with db.session() as session:
            user = require_user(request, session, settings)
            job, _ = visible_analysis(session, user, analysis_id)
            return {"approvals": [_payload(*row) for row in _approvals(session, job)]}

    @router.post("/api/analyses/{analysis_id}/approvals", status_code=201)
    def approve(analysis_id: str, body: ApprovalInput, request: Request):
        strict_origin(request, settings)
        with db.session(write=True) as session:
            user = require_user(request, session, settings, True)
            job, _ = visible_analysis(session, user, analysis_id)
            # Always lock Organization before Analysis so concurrent deletes cannot deadlock.
            lock_org(session, job.organization_id)
            membership(session, user, job.organization_id, APPROVERS)
            locked = session.scalar(
                select(Analysis)
                .where(Analysis.id == job.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if locked is None:
                raise HTTPException(404, "not_found")
            if locked.status != AnalysisStatus.SUCCEEDED:
                raise HTTPException(409, "analysis_not_finished")
            if locked.decision not in APPROVABLE:
                raise HTTPException(409, "nothing_to_approve")
            existing = _approvals(session, locked)
            for event, name in existing:
                if event.actor == user.id:
                    if event.details.get("reason") != body.reason:
                        raise HTTPException(409, "already_approved")
                    return _respond(_payload(event, name), 200)
            if len(existing) >= APPROVAL_LIMIT:
                raise HTTPException(409, "approval_limit_reached")
            event = AuditEvent(
                organization_id=locked.organization_id,
                actor=user.id,
                action=ACTION,
                target_id=locked.id,
                details={
                    "reason": body.reason,
                    "decision": locked.decision,
                    "candidate_sha": locked.candidate_sha,
                    "project_id": locked.project_id,
                },
            )
            session.add(event)
            session.flush()
            return _respond(_payload(event, user.name or None), 201)

    return router
