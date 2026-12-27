from __future__ import annotations

import hashlib
import hmac
import json
import re
import time

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from blastradius.server.auth import membership, require_user
from blastradius.server.config import Settings
from blastradius.server.events import record_event
from blastradius.server.db import Database
from blastradius.server.github_api import GitHubAPI, GitHubError
from blastradius.server.github_repos import search
from blastradius.server.github_service import GitHubService
from blastradius.server.github_types import (
    ConnectionInput,
    Installation,
    LifecycleEvent,
    PullEvent,
)
from blastradius.server.lifecycle import authorized_org
from blastradius.server.models import (
    Analysis,
    ConnectionStatus,
    GitHubInstallation,
    GitHubRun,
    InstallationStatus,
    Project,
    RepositoryConnection,
)
from blastradius.server.persistence import audit, cutoff, effective_policy
from blastradius.server.quotas import lock_org


class InstallationTaken(ValueError):
    """The installation belongs to another workspace; only the operator can move it."""


def save_installation(
    session: Session, organization_id: str, record: Installation, actor: str, details: dict
) -> None:
    """Map a verified installation to one workspace. The caller has proved who owns the account."""
    installation = session.get(GitHubInstallation, record.id)
    if installation and (
        installation.organization_id != organization_id
        or installation.account_id != record.account.id
    ):
        raise InstallationTaken("installation already registered to another workspace/account")
    if not installation:
        installation = GitHubInstallation(
            id=record.id,
            organization_id=organization_id,
            account_id=record.account.id,
            account_login=record.account.login,
        )
        session.add(installation)
        session.flush()
    installation.status, installation.verified_at = InstallationStatus.ACTIVE, time.time()
    audit(
        session,
        organization_id,
        actor,
        "github.installation_registered",
        str(record.id),
        details,
    )


def register_installation(
    db: Database,
    settings: Settings,
    organization_id: str,
    installation_id: int,
    account_id: int,
    verification_reference: str,
) -> dict:
    if not settings.admin_enabled or not settings.github_enabled:
        raise ValueError("GitHub registration requires configured App and BR_ADMIN_ENABLED=true")
    if (
        not 0 < installation_id <= 9223372036854775807
        or not 0 < account_id <= 9223372036854775807
        or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", verification_reference)
    ):
        raise ValueError("invalid registration identifiers or verification reference")
    with GitHubAPI(settings) as api:
        record = api.installation(installation_id, account_id)
    with db.session(write=True) as session:
        org = lock_org(session, organization_id)
        save_installation(
            session,
            org.id,
            record,
            "operator",
            {"verification_reference": verification_reference, "account_id": account_id},
        )
    return {
        "installation_id": installation_id,
        "organization_id": organization_id,
        "status": InstallationStatus.ACTIVE,
    }


def connection_payload(connection: RepositoryConnection) -> dict:
    return {
        "id": connection.id,
        "installation_id": connection.installation_id,
        "repository_id": connection.repository_id,
        "full_name": connection.full_name,
        "status": connection.status,
        "created_at": connection.created_at,
    }


def provider_failure(exc: GitHubError, denied: str) -> HTTPException:
    """Map a GitHub failure to a response that tells the user what to do next."""
    if exc.rate_limited:
        return HTTPException(
            429, "github_rate_limited", headers={"Retry-After": str(exc.retry_after or 60)}
        )
    if exc.retryable:
        return HTTPException(503, "github_unavailable")
    if exc.code in ("github_not_configured", "github_key_unavailable"):
        return HTTPException(503, "github_not_configured")
    return HTTPException(409, denied)


def github_router(db: Database, settings: Settings, service: GitHubService) -> APIRouter:
    router = APIRouter()
    lists = service.repository_lists

    @router.get("/api/github/config")
    def configuration():
        available = False
        if settings.github_enabled:
            try:
                with service.api_factory() as api:
                    api.app_token()
                available = True
            except GitHubError:
                pass
        self_service = available and settings.github_self_service_enabled
        return {
            "configured": settings.github_enabled,
            "available": available,
            "mode": "self_service" if self_service else "operator_registration",
            "self_service": self_service,
            "app_slug": settings.github_app_slug or None,
            "installation_url": (
                f"https://github.com/apps/{settings.github_app_slug}/installations/new"
                if available
                else None
            ),
            "reason": (
                "github_not_configured"
                if not available
                else "ready"
                if self_service
                else "operator_registration_required"
            ),
            "permissions": {
                "contents": "read",
                "pull_requests": "write",
                "checks": "write",
                "metadata": "read",
                "members": "read",
            },
        }

    @router.get("/api/organizations/{organization_id}/github/installations")
    def installations(organization_id: str, request: Request):
        with db.session() as session:
            user = require_user(request, session, settings)
            membership(session, user, organization_id)
            return {
                "installations": [
                    {
                        "id": item.id,
                        "account_id": item.account_id,
                        "account_login": item.account_login,
                        "status": item.status,
                        "verified_at": item.verified_at,
                    }
                    for item in session.scalars(
                        select(GitHubInstallation)
                        .where(GitHubInstallation.organization_id == organization_id)
                        .order_by(GitHubInstallation.id)
                        .limit(100)
                    )
                ]
            }

    @router.get(
        "/api/organizations/{organization_id}/github/installations/{installation_id}/repositories"
    )
    def repositories(
        organization_id: str,
        installation_id: int,
        request: Request,
        q: str = Query("", max_length=100),
        page: int = Query(1, ge=1, le=100000),
        per_page: int = Query(30, ge=1, le=100),
        refresh: bool = False,
    ):
        if not settings.github_enabled:
            raise HTTPException(503, "github_not_configured")
        with db.session() as session:
            user = require_user(request, session, settings)
            membership(session, user, organization_id, ("owner", "admin"))
            installation = session.get(GitHubInstallation, installation_id)
            if not installation or installation.organization_id != organization_id:
                raise HTTPException(404, "not_found")
            if installation.status != InstallationStatus.ACTIVE:
                raise HTTPException(409, "github_installation_inactive")
            account_id = installation.account_id
        try:
            listing = lists.get(
                service.api_factory, organization_id, installation_id, account_id, refresh
            )
        except GitHubError as exc:
            # A list that was still valid survives a timeout or a rate limit.
            if not (exc.rate_limited or exc.retryable):
                lists.forget(installation_id)
            raise provider_failure(exc, "github_installation_unavailable") from None
        matches = search(listing, q)
        shown = matches[(page - 1) * per_page : page * per_page]
        with db.session() as session:
            user = require_user(request, session, settings)
            membership(session, user, organization_id, ("owner", "admin"))
            installation = session.get(GitHubInstallation, installation_id)
            if (
                not installation
                or installation.organization_id != organization_id
                or installation.status != InstallationStatus.ACTIVE
            ):
                raise HTTPException(404, "not_found")
            # A repository belongs to its project also while that connection is
            # disconnected or revoked. A project of another workspace stays unnamed.
            connected: dict[int, dict | None] = {}
            for connection, project in session.execute(
                select(RepositoryConnection, Project)
                .join(Project, Project.id == RepositoryConnection.project_id)
                .where(RepositoryConnection.repository_id.in_([item.id for item in shown]))
            ):
                connected[connection.repository_id] = (
                    {
                        "id": project.id,
                        "name": project.name,
                        "active": connection.status == ConnectionStatus.ACTIVE,
                    }
                    if project.organization_id == organization_id
                    else None
                )
        return {
            "repositories": [
                {
                    "id": item.id,
                    "full_name": item.full_name,
                    "owner": item.owner.login,
                    "name": item.full_name.split("/", 1)[1],
                    "private": item.private,
                    "connected_project": connected.get(item.id),
                    "in_use": item.id in connected,
                }
                for item in shown
            ],
            "total": len(matches),
            "available": len(listing.repositories),
            "page": page,
            "per_page": per_page,
            "truncated": listing.truncated,
            "fetched_at": listing.fetched_at,
        }

    @router.get("/api/projects/{project_id}/github/health")
    def health(project_id: str, request: Request):
        with db.session() as session:
            user = require_user(request, session, settings)
            project = session.get(Project, project_id)
            if not project:
                raise HTTPException(404, "not_found")
            membership(session, user, project.organization_id)
            connection = session.scalar(
                select(RepositoryConnection).where(RepositoryConnection.project_id == project_id)
            )
            installation = (
                session.get(GitHubInstallation, connection.installation_id) if connection else None
            )
            if not connection or not installation:
                return {"state": "not_connected", "checked_at": time.time()}
            if connection.status != ConnectionStatus.ACTIVE:
                return {"state": connection.status, "checked_at": time.time()}
            if installation.status != InstallationStatus.ACTIVE:
                state = (
                    "installation_suspended"
                    if installation.status == InstallationStatus.SUSPENDED
                    else "installation_removed"
                )
                return {"state": state, "checked_at": time.time()}
            installation_id, account_id = installation.id, installation.account_id
            repository_id, connection_id = connection.repository_id, connection.id
        if not settings.github_enabled:
            return {"state": "github_not_configured", "checked_at": time.time()}

        def check() -> str:
            state = "healthy"
            try:
                with service.api_factory() as api:
                    problem = api.installation_problem(installation_id, account_id)
                    if problem:
                        state = problem
                    else:
                        try:
                            token = api.installation_token(installation_id, repository_id)
                            api.repository(token, repository_id, account_id)
                        except GitHubError as exc:
                            if exc.rate_limited or exc.retryable:
                                raise
                            state = "repository_unavailable"
            except GitHubError as exc:
                state = (
                    "rate_limited"
                    if exc.rate_limited
                    else "github_not_configured"
                    if exc.code in ("github_not_configured", "github_key_unavailable")
                    or exc.status == 401
                    else "github_unavailable"
                )
            return state

        state, checked_at = lists.health(connection_id, check)
        return {"state": state, "checked_at": checked_at}

    @router.get("/api/projects/{project_id}/github")
    def status(project_id: str, request: Request):
        with db.session(write=True) as session:
            user = require_user(request, session, settings)
            project = session.get(Project, project_id)
            if not project:
                raise HTTPException(404, "not_found")
            org = authorized_org(session, user, project.organization_id)
            connection = session.scalar(
                select(RepositoryConnection).where(RepositoryConnection.project_id == project_id)
            )
            run = (
                session.scalar(
                    select(GitHubRun)
                    .where(
                        GitHubRun.connection_id == connection.id,
                        GitHubRun.created_at > cutoff(org),
                    )
                    .order_by(GitHubRun.created_at.desc())
                    .limit(1)
                )
                if connection
                else None
            )
            return {
                "connection": connection_payload(connection) if connection else None,
                "latest_run": {
                    "id": run.id,
                    "analysis_id": run.analysis_id,
                    "pull_number": run.pull_number,
                    "base_sha": run.base_sha,
                    "head_sha": run.head_sha,
                    "base_ref": run.base_ref,
                    "head_ref": run.head_ref,
                    "head_repository_id": run.head_repository_id,
                    "status": run.status,
                    "error": run.error,
                    "check_id": run.check_id,
                }
                if run
                else None,
            }

    @router.put("/api/projects/{project_id}/github")
    def connect(project_id: str, body: ConnectionInput, request: Request):
        if not settings.github_enabled:
            raise HTTPException(503, "github_not_configured")
        with db.session(write=True) as session:
            user = require_user(request, session, settings, mutation=True)
            project = session.get(Project, project_id)
            if not project:
                raise HTTPException(404, "not_found")
            authorized_org(session, user, project.organization_id, ("owner", "admin"))
            installation = session.get(GitHubInstallation, body.installation_id)
            if not installation or installation.organization_id != project.organization_id:
                raise HTTPException(404, "not_found")
            if installation.status != InstallationStatus.ACTIVE or project.archived_at is not None:
                raise HTTPException(409, "github_connection_unavailable")
            account_id = installation.account_id
        try:
            with service.api_factory() as api:
                api.installation(body.installation_id, account_id)
                token = api.installation_token(body.installation_id, body.repository_id)
                repo = api.repository(token, body.repository_id, account_id)
        except GitHubError as exc:
            if not (exc.rate_limited or exc.retryable):
                lists.forget(body.installation_id)
            raise provider_failure(exc, "github_repository_unavailable") from None
        try:
            with db.session(write=True) as session:
                user = require_user(request, session, settings, mutation=True)
                project = session.get(Project, project_id)
                if not project:
                    raise HTTPException(404, "not_found")
                authorized_org(session, user, project.organization_id, ("owner", "admin"))
                installation = session.get(GitHubInstallation, body.installation_id)
                if (
                    not installation
                    or installation.organization_id != project.organization_id
                    or installation.status != InstallationStatus.ACTIVE
                    or project.archived_at is not None
                ):
                    raise HTTPException(409, "github_connection_unavailable")
                connection = session.scalar(
                    select(RepositoryConnection).where(
                        RepositoryConnection.project_id == project_id
                    )
                )
                if connection and connection.repository_id == repo.id:
                    if connection.installation_id != installation.id:
                        # The App was installed again: the same repository under a new
                        # verified installation of this workspace keeps its history.
                        audit(
                            session,
                            project.organization_id,
                            user.id,
                            "github.installation_changed",
                            connection.id,
                            {"previous_installation_id": connection.installation_id},
                        )
                        connection.installation_id = installation.id
                elif connection:
                    if connection.status == ConnectionStatus.ACTIVE:
                        raise HTTPException(409, "github_project_already_connected")
                    # Results of the previous repository must never read as results of
                    # the new one, so a project that has any keeps its repository.
                    used = session.scalar(
                        select(GitHubRun.id)
                        .where(GitHubRun.connection_id == connection.id)
                        .limit(1)
                    ) or session.scalar(
                        select(Analysis.id)
                        .where(Analysis.project_id == project.id, Analysis.input_type == "github")
                        .limit(1)
                    )
                    if used:
                        raise HTTPException(409, "github_project_has_results")
                    # A new row, so a late webhook or queued delivery that still carries
                    # the previous connection is rejected.
                    audit(
                        session,
                        project.organization_id,
                        user.id,
                        "github.repository_replaced",
                        connection.id,
                        {"previous_repository_id": connection.repository_id},
                    )
                    session.delete(connection)
                    session.flush()
                    connection = None
                if not connection:
                    connection = RepositoryConnection(
                        installation_id=installation.id,
                        repository_id=repo.id,
                        project_id=project_id,
                        full_name=repo.full_name,
                        created_by=user.id,
                    )
                    session.add(connection)
                    record_event(
                        session,
                        "github_connected",
                        user_id=user.id,
                        organization_id=project.organization_id,
                        project_id=project.id,
                    )
                elif connection.status != ConnectionStatus.ACTIVE:
                    record_event(
                        session,
                        "github_connected",
                        user_id=user.id,
                        organization_id=project.organization_id,
                        project_id=project.id,
                    )
                connection.full_name, connection.status = repo.full_name, ConnectionStatus.ACTIVE
                project.repository, project.repository_provider = repo.full_name, "github"
                project.default_branch, project.updated_at = repo.default_branch, time.time()
                session.flush()
                audit(session, project.organization_id, user.id, "github.connected", connection.id)
                return connection_payload(connection)
        except IntegrityError:
            raise HTTPException(409, "github_repository_already_connected") from None

    @router.delete("/api/projects/{project_id}/github", status_code=204)
    def disconnect(project_id: str, request: Request):
        with db.session(write=True) as session:
            user = require_user(request, session, settings, mutation=True)
            project = session.get(Project, project_id)
            if not project:
                raise HTTPException(404, "not_found")
            authorized_org(session, user, project.organization_id, ("owner", "admin"))
            connection = session.scalar(
                select(RepositoryConnection).where(RepositoryConnection.project_id == project_id)
            )
            if connection:
                connection.status = ConnectionStatus.DISCONNECTED
                audit(
                    session, project.organization_id, user.id, "github.disconnected", connection.id
                )

        service.replays.forget(project_id)

    @router.get("/api/projects/{project_id}/replay")
    @router.post("/api/projects/{project_id}/replay", status_code=202)
    def replay(project_id: str, request: Request):
        if not settings.replay:
            raise HTTPException(404, "not_found")
        start = request.method == "POST"
        with db.session(write=start) as session:
            user = require_user(request, session, settings, mutation=start)
            project = session.get(Project, project_id)
            if not project:
                raise HTTPException(404, "not_found")
            if not start:
                membership(session, user, project.organization_id)
                return service.replays.record(project_id, project.organization_id)
            org = authorized_org(session, user, project.organization_id, ("owner", "admin", "developer"))
            if project.archived_at is not None:
                raise HTTPException(409, "project_archived")
            connection = session.scalar(
                select(RepositoryConnection).join(GitHubInstallation).where(
                    RepositoryConnection.project_id == project_id,
                    RepositoryConnection.status == ConnectionStatus.ACTIVE,
                    GitHubInstallation.organization_id == org.id,
                    GitHubInstallation.status == InstallationStatus.ACTIVE,
                )
            )
            if not connection or not settings.github_enabled:
                raise HTTPException(409, "github_not_connected")
            return service.replays.record(
                project_id, org.id, (connection.id, project.terraform_root, effective_policy(org, project))
            )

    @router.post("/api/github/webhook", status_code=202)
    async def webhook(request: Request):
        if not settings.github_enabled:
            raise HTTPException(503, "github_not_configured")
        raw = await request.body()
        signature = request.headers.get("x-hub-signature-256", "")
        expected = (
            "sha256="
            + hmac.new(settings.github_webhook_secret.encode(), raw, hashlib.sha256).hexdigest()
        )
        if not hmac.compare_digest(signature.encode(), expected.encode()):
            raise HTTPException(401, "github_signature_invalid")
        delivery_id = request.headers.get("x-github-delivery", "")
        event = request.headers.get("x-github-event", "")
        if not re.fullmatch(r"[A-Za-z0-9-]{1,100}", delivery_id) or not re.fullmatch(
            r"[a-z_]{1,40}", event
        ):
            raise HTTPException(400, "github_headers_invalid")
        payload: PullEvent | LifecycleEvent | None = None
        try:
            if event == "pull_request":
                obj = json.loads(raw)
                if not isinstance(obj, dict):
                    raise ValueError
                if obj.get("action") in ("opened", "synchronize", "reopened", "edited"):
                    payload = PullEvent.model_validate(obj)
            elif event in ("installation", "installation_repositories"):
                payload = LifecycleEvent.model_validate_json(raw)
        except (ValueError, ValidationError, RecursionError):
            raise HTTPException(400, "github_payload_invalid") from None
        digest = hashlib.sha256(event.encode() + b"\0" + raw).hexdigest()
        return await run_in_threadpool(service.receive, delivery_id, digest, event, payload)

    return router
