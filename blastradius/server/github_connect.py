"""A workspace admin connects a GitHub account by proving, on GitHub, that they administer it.

Nothing the browser sends is proof. The only proof is GitHub's own answer to a request made with
the token of the user who has just signed in there. That token is used for one check, is never
stored or logged, and is revoked at once. See docs/github-installation-ownership-proposal.md.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import time
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from blastradius.server.auth import current_session, membership, require_user
from blastradius.server.config import Settings
from blastradius.server.db import Database
from blastradius.server.github_api import WRITE_PERMISSIONS, GitHubError
from blastradius.server.github_routes import InstallationTaken, provider_failure, save_installation
from blastradius.server.github_service import GitHubService
from blastradius.server.github_sign_in import github_sign_in_router, sign_in_answer
from blastradius.server.github_types import AccountChoice, InstallationInput, UserInstallation
from blastradius.server.lifecycle import authorized_org
from blastradius.server.models import AuditEvent, GitHubInstallation, InstallationStatus, LoginSession
from blastradius.server.observability import log_event
from blastradius.server.persistence import audit

LOGGER = logging.getLogger("blastradius.github")
MANAGERS = ("owner", "admin")
LIFETIME = 600
STARTS_PER_HOUR = 10
# The choices travel in a signed cookie, which must stay below 4 KB.
MAX_CHOICES = 20
_STARTED, _PROVED = "github_connect_started", "github_connect_proved"


def _fingerprint(session: LoginSession) -> str:
    """Names one browser session without revealing its token."""
    return hashlib.sha256(b"github-connect:" + session.token_hash.encode()).hexdigest()[:32]


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def administered(
    user_id: int, organizations: set[int], installations: list[UserInstallation], app_id: int
) -> tuple[list[AccountChoice], list[str], list[str]]:
    """The installations this GitHub user administers, the names of the others, and the unclear ones.

    GitHub leaves an organization out of the person's memberships, without an error, as long as
    the App may not read its members. Then nobody can be confirmed, not even the owner.
    """
    allowed, refused, unconfirmed = [], [], []
    for item in installations:
        if item.app_id != app_id:
            continue
        owner = item.account.type
        if (owner == "User" and item.account.id == user_id) or (
            owner == "Organization" and item.account.id in organizations
        ):
            problem = (
                "suspended"
                if item.suspended_at is not None
                else "permissions_missing"
                if any(item.permissions.get(k) != v for k, v in WRITE_PERMISSIONS.items())
                else ""
            )
            allowed.append(
                AccountChoice(
                    installation_id=item.id,
                    account_id=item.account.id,
                    account_login=item.account.login,
                    problem=problem,
                )
            )
        elif owner == "Organization" and item.permissions.get("members") not in ("read", "write"):
            unconfirmed.append(item.account.login)
        else:
            refused.append(item.account.login)
    return allowed, refused, unconfirmed


def github_connect_router(db: Database, settings: Settings, service: GitHubService) -> APIRouter:
    router = APIRouter()
    redirect_uri = settings.public_url.rstrip("/") + "/api/github/callback"

    def finished(organization_id: str | None, result: str) -> RedirectResponse:
        query = {"organization": organization_id} if organization_id else {}
        return RedirectResponse(
            f"{settings.public_url.rstrip('/')}/integrations?{urlencode({**query, 'github': result})}",
            status_code=303,
        )

    def limited(session: Session, organization_id: str, action: str) -> bool:
        """Whether this workspace did `action` too often in the last hour."""
        count = session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.organization_id == organization_id,
                AuditEvent.action == action,
                AuditEvent.created_at > time.time() - 3600,
            )
        )
        return (count or 0) >= STARTS_PER_HOUR

    def valid(request: Request, session: Session, name: str, organization_id: str | None = None) -> dict[str, Any] | None:
        """The stored step `name` when it belongs to this user, browser session and workspace."""
        step = request.session.get(name)
        login = current_session(request, session)
        if (
            not isinstance(step, dict)
            or login is None
            or not login.user_id
            or step.get("expires", 0) < time.time()
            or step.get("user") != login.user_id
            or step.get("browser") != _fingerprint(login)
            or (organization_id is not None and step.get("organization") != organization_id)
        ):
            return None
        return step

    router.include_router(github_sign_in_router(db, settings, redirect_uri, _challenge))

    @router.post("/api/organizations/{organization_id}/github/connect/start")
    def start(organization_id: str, request: Request):
        if not settings.github_self_service_enabled:
            raise HTTPException(409, "github_self_service_disabled")
        with db.session(write=True) as session:
            user = require_user(request, session, settings, mutation=True)
            authorized_org(session, user, organization_id, MANAGERS)
            if limited(session, organization_id, "github.connect_started"):
                raise HTTPException(429, "github_connect_limit", headers={"Retry-After": "3600"})
            audit(session, organization_id, user.id, "github.connect_started", organization_id)
            login = current_session(request, session)
            assert login is not None
            state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
            request.session.pop(_PROVED, None)
            request.session[_STARTED] = {
                "state": state,
                "verifier": verifier,
                "user": user.id,
                "browser": _fingerprint(login),
                "organization": organization_id,
                "expires": time.time() + LIFETIME,
            }
        query = urlencode(
            {
                "client_id": settings.github_client_id,
                "redirect_uri": redirect_uri,
                "state": state,
                "code_challenge": _challenge(verifier),
                "code_challenge_method": "S256",
                "allow_signup": "false",
            }
        )
        return {"authorize_url": f"https://github.com/login/oauth/authorize?{query}"}

    @router.get("/api/github/callback", include_in_schema=False)
    def callback(request: Request, state: str = "", code: str = ""):
        # GitHub has one address for both flows. A state belongs to the flow that made it.
        signed_in = sign_in_answer(request, db, settings, service, redirect_uri, state, code)
        if signed_in is not None:
            return signed_in
        if not settings.github_self_service_enabled:
            return finished(None, "disabled")
        with db.session() as session:
            step = valid(request, session, _STARTED)
        given = state.encode()
        if step is None or not hmac.compare_digest(str(step["state"]).encode(), given):
            # A stranger's link must not end a flow this browser has really started.
            return finished(None, "expired")
        request.session.pop(_STARTED, None)
        organization_id = step["organization"]
        if not code or len(code) > 200:
            return finished(organization_id, "cancelled")
        with db.session(write=True) as session:
            # A saved cookie can bring the same start back, so the answers are counted too.
            try:
                user = require_user(request, session, settings)
                authorized_org(session, user, organization_id, MANAGERS)
            except HTTPException:
                return finished(organization_id, "failed")
            if limited(session, organization_id, "github.connect_answered"):
                return finished(organization_id, "limited")
            audit(session, organization_id, user.id, "github.connect_answered", organization_id)
        try:
            with service.api_factory() as api:
                token = api.user_token(code, step["verifier"], redirect_uri)
                try:
                    github_user = api.user(token)
                    installations = api.user_installations(token)
                    organizations = (
                        api.administered_organizations(token)
                        if any(item.account.type == "Organization" for item in installations)
                        else set()
                    )
                finally:
                    api.revoke_user_token(token)
        except GitHubError as exc:
            log_event(LOGGER, logging.WARNING, "github.connect_failed", code=exc.code)
            return finished(organization_id, "unavailable" if exc.retryable or exc.rate_limited else "failed")
        # Counts only: they show whether GitHub named the organizations at all.
        log_event(
            LOGGER, logging.INFO, "github.connect_answered",
            installations=len(installations), administered_organizations=len(organizations),
        )
        allowed, refused, unconfirmed = administered(
            github_user.id, organizations, installations, settings.github_app_id
        )
        with db.session(write=True) as session:
            # The role may have changed while the user was on GitHub.
            login = current_session(request, session)
            if login is None or login.user_id != step["user"] or _fingerprint(login) != step["browser"]:
                return finished(organization_id, "expired")
            try:
                user = require_user(request, session, settings)
                authorized_org(session, user, organization_id, MANAGERS)
            except HTTPException:
                return finished(organization_id, "failed")
            if not allowed:
                audit(
                    session, organization_id, user.id, "github.connect_refused", str(github_user.id),
                    {
                        "github_login": github_user.login,
                        "reason": "members_permission_missing"
                        if unconfirmed
                        else "not_an_admin"
                        if refused
                        else "not_installed",
                    },
                )
            request.session[_PROVED] = {
                "user": step["user"],
                "browser": step["browser"],
                "organization": organization_id,
                "expires": time.time() + LIFETIME,
                "github_user": [github_user.id, github_user.login],
                "accounts": [
                    [item.installation_id, item.account_id, item.account_login, item.problem]
                    for item in allowed[:MAX_CHOICES]
                ],
                "refused": refused[:5],
                "unconfirmed": unconfirmed[:5],
            }
        return finished(organization_id, "choose")

    @router.get("/api/organizations/{organization_id}/github/connect")
    def choices(organization_id: str, request: Request):
        with db.session() as session:
            user = require_user(request, session, settings)
            membership(session, user, organization_id, MANAGERS)
            step = valid(request, session, _PROVED, organization_id)
            if not settings.github_self_service_enabled or step is None:
                return {
                    "verified": False, "github_login": None, "accounts": [], "refused": [], "unconfirmed": [],
                }
            ids = [account[0] for account in step["accounts"]]
            connected = {
                item.id: item.organization_id == organization_id
                for item in session.scalars(select(GitHubInstallation).where(GitHubInstallation.id.in_(ids)))
                if item.organization_id != organization_id or item.status == InstallationStatus.ACTIVE
            }
        return {
            "verified": True,
            "github_login": step["github_user"][1],
            "accounts": [
                {
                    "installation_id": installation_id,
                    "account_login": login,
                    "state": problem
                    or {True: "connected", False: "other_workspace", None: "ready"}[connected.get(installation_id)],
                }
                for installation_id, _, login, problem in step["accounts"]
            ],
            "refused": step["refused"],
            "unconfirmed": step.get("unconfirmed", []),
        }

    @router.post("/api/organizations/{organization_id}/github/connect")
    def connect(organization_id: str, body: InstallationInput, request: Request):
        if not settings.github_self_service_enabled:
            raise HTTPException(409, "github_self_service_disabled")
        with db.session() as session:
            user = require_user(request, session, settings, mutation=True)
            membership(session, user, organization_id, MANAGERS)
            step = valid(request, session, _PROVED, organization_id)
        account = next((a for a in step["accounts"] if a[0] == body.installation_id), None) if step else None
        if step is None or account is None:
            raise HTTPException(409, "github_proof_expired")
        try:
            with service.api_factory() as api:
                record = api.installation(body.installation_id, account[1])
        except GitHubError as exc:
            raise provider_failure(exc, "github_installation_unavailable") from None
        try:
            with db.session(write=True) as session:
                user = require_user(request, session, settings, mutation=True)
                authorized_org(session, user, organization_id, MANAGERS)
                save_installation(
                    session,
                    organization_id,
                    record,
                    user.id,
                    {
                        "method": "github_sign_in",
                        "account_id": record.account.id,
                        "github_user_id": step["github_user"][0],
                        "github_login": step["github_user"][1],
                    },
                )
        except (InstallationTaken, IntegrityError):
            raise HTTPException(409, "github_installation_other_workspace") from None
        service.repository_lists.forget(record.id)
        return {"installation_id": record.id, "account_login": record.account.login}

    return router
