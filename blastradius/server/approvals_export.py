"""The approvals of a workspace as JSON or CSV, for an audit. Reads only."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from blastradius.server.approvals import ACTION
from blastradius.server.auth import require_user
from blastradius.server.config import Settings
from blastradius.server.db import Database
from blastradius.server.lifecycle import MANAGERS, authorized_org
from blastradius.server.models import Analysis, AuditEvent, Organization, Project, User
from blastradius.server.persistence import cutoff
from blastradius.server.plans import require_feature

EXPORT_LIMIT = 1000
LATEST = 10**11
COLUMNS = (
    "time",
    "person",
    "person_id",
    "project",
    "project_id",
    "result",
    "commit",
    "reason",
    "link",
    "analysis_id",
    "approval_id",
)
# A spreadsheet runs a cell that starts with one of these as a formula.
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA) or text.lstrip().startswith(_FORMULA) else text


def _rows(db: Session, org: Organization, events: list[AuditEvent], public_url: str) -> list[dict]:
    """Names and projects are looked up now, in three bounded reads; nothing is copied."""
    people = {
        user_id: name
        for user_id, name in db.execute(
            select(User.id, User.name).where(User.id.in_({event.actor for event in events}))
        )
    }
    oldest = cutoff(org)
    analyses = {
        analysis_id: project_id
        for analysis_id, project_id in db.execute(
            select(Analysis.id, Analysis.project_id).where(
                Analysis.organization_id == org.id,
                Analysis.created_at > oldest,
                Analysis.id.in_({event.target_id for event in events}),
            )
        )
    }
    project_ids = {
        event.id: event.details.get("project_id") or analyses.get(event.target_id)
        for event in events
    }
    projects = {
        project_id: name
        for project_id, name in db.execute(
            select(Project.id, Project.name).where(
                Project.organization_id == org.id,
                Project.id.in_({value for value in project_ids.values() if value}),
            )
        )
    }
    rows = []
    for event in events:
        project_id = project_ids[event.id]
        rows.append(
            {
                "id": event.id,
                "analysis_id": event.target_id,
                "approved_by": {"id": event.actor, "name": people.get(event.actor) or None},
                "project": (
                    {"id": project_id, "name": projects.get(project_id)} if project_id else None
                ),
                "reason": event.details.get("reason"),
                "decision": event.details.get("decision"),
                "candidate_sha": event.details.get("candidate_sha"),
                "created_at": event.created_at,
                "link": (
                    f"{public_url}/dashboard?organization={org.id}&project={analyses[event.target_id]}"
                    f"&analysis={event.target_id}"
                    if event.target_id in analyses
                    else None
                ),
            }
        )
    return rows


def _csv(rows: list[dict]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for row in rows:
        project = row["project"] or {}
        writer.writerow(
            _cell(value)
            for value in (
                datetime.fromtimestamp(row["created_at"], timezone.utc).isoformat(
                    timespec="seconds"
                ),
                row["approved_by"]["name"],
                row["approved_by"]["id"],
                project.get("name"),
                project.get("id"),
                row["decision"],
                row["candidate_sha"],
                row["reason"],
                row["link"],
                row["analysis_id"],
                row["id"],
            )
        )
    return "\ufeff" + out.getvalue()


def approvals_export_router(db: Database, settings: Settings) -> APIRouter:
    router = APIRouter()

    @router.get("/api/organizations/{organization_id}/approvals")
    def export(
        organization_id: str,
        request: Request,
        format: Literal["json", "csv"] = "json",
        since: float | None = Query(None, ge=0, le=LATEST),
        until: float | None = Query(None, ge=0, le=LATEST),
        limit: int = Query(50, ge=1, le=EXPORT_LIMIT),
        offset: int = Query(0, ge=0),
        after: str | None = Query(None, min_length=1, max_length=36),
    ):
        if since is not None and until is not None and since > until:
            raise HTTPException(422, "invalid_time_range")
        with db.session() as session:
            user = require_user(request, session, settings)
            org = authorized_org(session, user, organization_id, MANAGERS)
            require_feature(org, "audit")
            wanted = [AuditEvent.organization_id == org.id, AuditEvent.action == ACTION]
            if since is not None:
                wanted.append(AuditEvent.created_at >= since)
            if until is not None:
                wanted.append(AuditEvent.created_at < until)
            total = session.scalar(select(func.count()).select_from(AuditEvent).where(*wanted))
            place = tuple_(AuditEvent.created_at, AuditEvent.id)
            if after is not None:
                # A place in the list. Unlike a number of records it stays right when others are added.
                last = session.execute(
                    select(AuditEvent.created_at, AuditEvent.id).where(
                        AuditEvent.organization_id == org.id,
                        AuditEvent.action == ACTION,
                        AuditEvent.id == after,
                    )
                ).one_or_none()
                if last is None:
                    raise HTTPException(422, "invalid_after")
                wanted.append(place > tuple_(*last))
            events = list(
                session.scalars(
                    select(AuditEvent)
                    .where(*wanted)
                    .order_by(AuditEvent.created_at, AuditEvent.id)
                    .limit(limit + 1)
                    .offset(offset)
                )
            )
            more = len(events) > limit
            events = events[:limit]
            headers = {"X-Total-Count": str(total), "Cache-Control": "no-store"}
            if more:
                headers["X-Next-After"] = events[-1].id
            rows = _rows(session, org, events, settings.public_url.rstrip("/"))
        if format == "csv":
            return Response(
                _csv(rows).encode("utf-8"),
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="approvals.csv"',
                    **headers,
                },
            )
        return JSONResponse(
            {"approvals": rows, "total": total, "limit": limit, "offset": offset},
            headers=headers,
        )

    return router
