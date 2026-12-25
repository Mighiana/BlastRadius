"""A person signs in with GitHub, beside the OIDC provider.

Only the number and the login name of the GitHub user are read. No e-mail is read, so such an
account is never joined with another one: it is always its own account with its own workspace.
The token is used for one request, is never stored or logged, and is revoked at once.

GitHub sends the person back to the address of "Connect GitHub". The two flows keep their steps
under different names, and each one accepts only the state it has made itself.
"""

from __future__ import annotations

import hmac
import logging
import secrets
import time
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from blastradius.server.auth import create_session, current_session, provision
from blastradius.server.config import GITHUB_ISSUER, Settings
from blastradius.server.db import Database
from blastradius.server.github_api import GitHubError
from blastradius.server.github_service import GitHubService
from blastradius.server.observability import log_event

LOGGER = logging.getLogger("blastradius.github")
LIFETIME = 600
_STARTED = "github_sign_in_started"
LOGIN_PATH = "/api/auth/github/login"


def _finished(settings: Settings, result: str = "") -> RedirectResponse:
    query = f"?{urlencode({'sign_in': result})}" if result else ""
    return RedirectResponse(f"{settings.public_url.rstrip('/')}/dashboard{query}", status_code=303)


def _signed_in(request: Request, db: Database) -> bool:
    with db.session() as session:
        login = current_session(request, session)
        return bool(login and login.user_id)


def github_sign_in_router(db: Database, settings: Settings, redirect_uri: str, challenge) -> APIRouter:
    router = APIRouter()

    @router.get(LOGIN_PATH, include_in_schema=False)
    def start(request: Request):
        if not settings.github_sign_in:
            raise HTTPException(404, "github_sign_in_disabled")
        if _signed_in(request, db):
            # Nobody is changed into another user. They sign out first.
            return _finished(settings)
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        request.session[_STARTED] = {"state": state, "verifier": verifier, "expires": time.time() + LIFETIME}
        query = urlencode(
            {
                "client_id": settings.github_client_id,
                "redirect_uri": redirect_uri,
                "state": state,
                "code_challenge": challenge(verifier),
                "code_challenge_method": "S256",
            }
        )
        return RedirectResponse(f"https://github.com/login/oauth/authorize?{query}", status_code=303)

    return router


def sign_in_answer(
    request: Request, db: Database, settings: Settings, service: GitHubService,
    redirect_uri: str, state: str, code: str,
) -> RedirectResponse | None:
    """GitHub's answer to a sign-in. None when this browser started no sign-in with this state."""
    step = request.session.get(_STARTED)
    if (
        not settings.github_sign_in
        or not isinstance(step, dict)
        or not hmac.compare_digest(str(step.get("state", "")).encode(), state.encode())
    ):
        return None
    request.session.pop(_STARTED, None)
    if step.get("expires", 0) < time.time():
        return _finished(settings, "expired")
    if _signed_in(request, db):
        return _finished(settings, "signed_in")
    if not code or len(code) > 200:
        return _finished(settings, "cancelled")
    try:
        with service.api_factory() as api:
            token = api.user_token(code, str(step.get("verifier", "")), redirect_uri)
            try:
                person = api.user(token)
            finally:
                api.revoke_user_token(token)
    except GitHubError as exc:
        log_event(LOGGER, logging.WARNING, "auth.github_sign_in_failed", code=exc.code)
        return _finished(settings, "unavailable" if exc.retryable or exc.rate_limited else "failed")
    response = _finished(settings)
    with db.session(write=True) as session:
        old = current_session(request, session)
        if old and old.user_id:
            return _finished(settings, "signed_in")
        user = provision(session, GITHUB_ISSUER, str(person.id), person.login, "")
        if old:
            session.delete(old)
        create_session(response, session, settings, user.id)
    # Nothing of an earlier flow in this browser belongs to the new person.
    request.session.clear()
    return response
