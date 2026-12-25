"""Sign-in with GitHub: its own account, never joined with another, never mixed with "Connect GitHub"."""

import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from blastradius.server.app import create_app
from blastradius.server.auth import COOKIE, provision, token_hash
from blastradius.server.config import GITHUB_ISSUER, Settings
from blastradius.server.github_api import GitHubAPI
from blastradius.server.models import LoginSession, Membership, Organization, User
from blastradius.server.operator import is_platform_admin
from tests.test_github_connect import CODE, SECRET, USER_TOKEN, GitHub, pem  # noqa: F401

GOOGLE = "https://accounts.example.test"


@pytest.fixture
def site(tmp_path, monkeypatch, pem, request):  # noqa: F811
    key = tmp_path / "github.pem"
    key.write_bytes(pem)
    key.chmod(0o600)
    values = dict(
        environment="test", database_url=f"sqlite:///{tmp_path / 'db.sqlite'}", data_dir=tmp_path / "data",
        static_dir=tmp_path / "static", auth_mode="oidc", oidc_issuer=GOOGLE, oidc_client_id="google-client",
        oidc_client_secret="google-secret", public_url="http://testserver", rate_limit=1000, auth_rate_limit=1000,
        github_app_id=40, github_app_slug="blastradius-test", github_private_key_file=key,
        github_webhook_secret="test-secret-" * 4, github_self_service=True, github_client_id="Iv1.test",
        github_client_secret=SECRET, github_sign_in=True)
    settings = Settings(**{**values, **getattr(request, "param", {})})
    settings.validate()
    github = GitHub()
    monkeypatch.setattr("blastradius.server.app.build_demos", lambda _: {})
    app = create_app(settings)
    app.state.github.api_factory = lambda: GitHubAPI(settings, transport=httpx.MockTransport(github))
    with TestClient(app, follow_redirects=False) as client:
        yield app, client, github


def begin(site):
    _, client, github = site
    response = client.get("/api/auth/github/login")
    assert response.status_code == 303, response.text
    url = urlsplit(response.headers["location"])
    assert (url.scheme, url.netloc, url.path) == ("https", "github.com", "/login/oauth/authorize")
    query = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert query["client_id"] == "Iv1.test" and query["code_challenge_method"] == "S256" and SECRET not in url.query
    assert query["redirect_uri"] == "http://testserver/api/github/callback" and "scope" not in query
    github.challenge = query["code_challenge"]
    return query["state"]


def come_back(site, state, code=CODE):
    response = site[1].get("/api/github/callback", params={"state": state, "code": code})
    assert response.status_code == 303
    target = urlsplit(response.headers["location"])
    assert (target.scheme, target.netloc) == ("http", "testserver")
    return target.path, {k: v[0] for k, v in parse_qs(target.query).items()}


def me(site):
    return site[1].get("/api/me").json()


def google_person(site, email="mina@example.com"):
    """Somebody who has signed in with the OIDC provider, without asking the provider."""
    app, client, _ = site
    with app.state.db.session(write=True) as session:
        user = provision(session, GOOGLE, "google-1", "Mina", email, email_verified=True)
        session.add(LoginSession(token_hash=token_hash("google-session"), user_id=user.id, csrf_token="csrf-of-google",
                                 expires_at=time.time() + 600, oidc_authenticated=True))
        user_id = user.id
    client.cookies.set(COOKIE, "google-session")
    client.headers["X-CSRF-Token"] = "csrf-of-google"
    return user_id


def people(site):
    with site[0].state.db.session() as session:
        return sorted((u.issuer, u.subject, u.name, u.email, u.email_verified) for u in session.scalars(select(User)))


def count(site, model):
    with site[0].state.db.session() as session:
        return session.scalar(select(func.count()).select_from(model))


def test_a_person_signs_in_with_github_and_gets_an_own_workspace(site):
    _, client, github = site
    assert me(site)["auth"]["github_login_url"] == "/api/auth/github/login"
    assert come_back(site, begin(site)) == ("/dashboard", {})
    session = me(site)
    assert session["authenticated"] and session["user"]["name"] == "mina" and session["user"]["github"] is True
    assert (session["user"]["email"], session["user"]["email_verified"]) == ("", False)
    assert [org["role"] for org in session["organizations"]] == ["owner"]
    assert people(site) == [(GITHUB_ISSUER, "900", "mina", "", False)]
    # Only the person is read, and the token is revoked. Nothing about e-mail, organizations or installations.
    assert [r for r in github.requests] == [
        ("POST", "github.com", "/login/oauth/access_token"), ("GET", "api.github.com", "/user"),
        ("DELETE", "api.github.com", "/applications/Iv1.test/token")]
    assert USER_TOKEN not in client.get("/api/me").text


def test_the_same_person_comes_back_to_the_same_account(site):
    come_back(site, begin(site))
    first = me(site)["user"]["id"]
    site[1].cookies.clear()
    site[2].code_used = False
    assert come_back(site, begin(site)) == ("/dashboard", {})
    assert me(site)["user"]["id"] == first
    assert count(site, User) == count(site, Organization) == 1


def test_a_new_session_is_made_at_sign_in(site):
    _, client, _ = site
    before = me(site)
    old_cookie = client.cookies.get(COOKIE)
    state = begin(site)
    come_back(site, state)
    after = me(site)
    assert client.cookies.get(COOKIE) != old_cookie and after["csrf_token"] != before["csrf_token"]
    with site[0].state.db.session() as session:
        assert session.get(LoginSession, token_hash(old_cookie)) is None
        made = session.get(LoginSession, token_hash(client.cookies.get(COOKIE)))
        assert made.user_id == after["user"]["id"] and made.oidc_authenticated is False


def test_an_account_with_the_same_email_is_not_joined(site):
    google = google_person(site)
    site[1].cookies.clear()
    come_back(site, begin(site))
    assert me(site)["user"]["id"] != google
    assert people(site) == [(GOOGLE, "google-1", "Mina", "mina@example.com", True), (GITHUB_ISSUER, "900", "mina", "", False)]
    assert count(site, Organization) == count(site, Membership) == 2


def test_a_signed_in_person_is_not_changed_into_another(site):
    state = begin(site)
    google = google_person(site)
    # Already signed in: no new start, and the answer to the earlier start changes nothing.
    again = site[1].get("/api/auth/github/login")
    assert (again.status_code, again.headers["location"]) == (303, "http://testserver/dashboard")
    assert come_back(site, state) == ("/dashboard", {"sign_in": "signed_in"})
    assert me(site)["user"]["id"] == google and count(site, User) == 1 and site[2].requests == []


def test_a_sign_in_never_connects_an_installation(site):
    state = begin(site)
    google_person(site)
    org = me(site)["organizations"][0]["id"]
    assert come_back(site, state) == ("/dashboard", {"sign_in": "signed_in"})
    assert site[1].get(f"/api/organizations/{org}/github/connect").json()["verified"] is False
    assert site[1].post(f"/api/organizations/{org}/github/connect", json={"installation_id": 10}).status_code == 409


def test_a_connect_never_signs_anybody_in(site):
    _, client, github = site
    google = google_person(site)
    org = me(site)["organizations"][0]["id"]
    started = client.post(f"/api/organizations/{org}/github/connect/start").json()["authorize_url"]
    query = {k: v[0] for k, v in parse_qs(urlsplit(started).query).items()}
    github.challenge = query["code_challenge"]
    # With the person: it is the connect flow, and the person stays who they are.
    assert come_back(site, query["state"]) == ("/integrations", {"organization": org, "github": "choose"})
    assert me(site)["user"]["id"] == google and count(site, User) == 1
    # Without the person (signed out, or another browser session): nobody is signed in.
    restarted = client.post(f"/api/organizations/{org}/github/connect/start").json()["authorize_url"]
    state = parse_qs(urlsplit(restarted).query)["state"][0]
    client.cookies.delete(COOKIE)
    del client.headers["X-CSRF-Token"]
    assert come_back(site, state) == ("/integrations", {"github": "expired"})
    assert me(site)["authenticated"] is False and count(site, User) == 1


def test_a_wrong_reused_or_foreign_state_gives_no_access(site):
    _, client, github = site
    state = begin(site)
    assert come_back(site, "x" * 43) == ("/integrations", {"github": "expired"})
    assert come_back(site, "") == ("/integrations", {"github": "expired"})
    saved = client.cookies.get("br_oidc")
    assert come_back(site, state) == ("/dashboard", {})
    # The same answer once more, also with the saved cookie of the start, and in another browser.
    client.cookies.clear()
    assert come_back(site, state) == ("/integrations", {"github": "expired"})
    client.cookies.set("br_oidc", saved)
    assert come_back(site, state) == ("/dashboard", {"sign_in": "failed"})
    assert me(site)["authenticated"] is False and count(site, User) == 1


def test_a_refused_code_or_a_failure_at_github_gives_no_access(site):
    assert come_back(site, begin(site), code="wrong") == ("/dashboard", {"sign_in": "failed"})
    assert come_back(site, begin(site), code="") == ("/dashboard", {"sign_in": "cancelled"})
    site[2].fail["/user"] = 503
    assert come_back(site, begin(site)) == ("/dashboard", {"sign_in": "unavailable"})
    assert me(site)["authenticated"] is False and count(site, User) == 0
    assert ("DELETE", "api.github.com", "/applications/Iv1.test/token") in site[2].requests


def test_an_old_start_is_refused(site, monkeypatch):
    monkeypatch.setattr("blastradius.server.github_sign_in.LIFETIME", -1)
    assert come_back(site, begin(site)) == ("/dashboard", {"sign_in": "expired"})
    monkeypatch.undo()
    # After ten minutes the browser no longer holds the start at all.
    state = begin(site)
    real = time.time
    monkeypatch.setattr("time.time", lambda: real() + 601)
    assert come_back(site, state)[1] in ({"github": "expired"}, {"sign_in": "expired"})
    assert count(site, User) == 0 and site[2].requests == []


def test_such_an_account_cannot_accept_an_invitation_or_be_an_operator(site):
    app, client, _ = site
    come_back(site, begin(site))
    session = me(site)
    client.headers["X-CSRF-Token"] = session["csrf_token"]
    answer = client.post("/api/invitations/accept", json={"token": "a" * 43})
    assert (answer.status_code, answer.json()["detail"]) == (409, "invitation_needs_verified_email")
    assert session["capabilities"]["platform_admin"] is False
    with app.state.db.session() as db:
        user = db.get(User, session["user"]["id"])
        login = db.scalar(select(LoginSession).where(LoginSession.user_id == user.id))
        settings = Settings(auth_mode="oidc", oidc_issuer=GOOGLE, web_admin_user_ids=(user.id,))
        assert is_platform_admin(user, login, settings) is False


@pytest.mark.parametrize("site", [{"github_sign_in": False}], indirect=True, ids=["off"])
def test_it_is_off_unless_the_owner_turns_it_on(site):
    _, client, github = site
    assert not Settings().github_sign_in and me(site)["auth"]["github_login_url"] is None
    assert client.get("/api/auth/github/login").status_code == 404
    assert come_back(site, "x") == ("/integrations", {"github": "expired"})
    assert github.requests == [] and count(site, User) == 0


def test_the_switch_needs_its_settings_and_the_issuer_is_reserved(monkeypatch):
    oidc = dict(auth_mode="oidc", oidc_issuer=GOOGLE, oidc_client_id="a", oidc_client_secret="b")
    Settings(**oidc, github_sign_in=True, github_client_id="Iv1.test", github_client_secret=SECRET).validate()
    for values in ({**oidc, "github_client_id": "Iv1.test"}, {"auth_mode": "demo", "github_client_id": "Iv1.test", "github_client_secret": SECRET}):
        with pytest.raises(ValueError, match="BR_GITHUB_SIGN_IN requires"):
            Settings(**values, github_sign_in=True).validate()
    for issuer in ("https://github.com", "https://github.com/", "https://GitHub.com", " https://github.com "):
        with pytest.raises(ValueError, match="BR_OIDC_ISSUER must not be"):
            Settings(**{**oidc, "oidc_issuer": issuer}).validate()
    monkeypatch.delenv("BR_GITHUB_SIGN_IN", raising=False)
    assert not Settings.from_env().github_sign_in
    for name, value in {"BR_GITHUB_SIGN_IN": "true", "BR_AUTH_MODE": "oidc", "BR_OIDC_ISSUER": GOOGLE, "BR_OIDC_CLIENT_ID": "a",
                        "BR_OIDC_CLIENT_SECRET": "b", "BR_GITHUB_CLIENT_ID": "Iv1.test", "BR_GITHUB_CLIENT_SECRET": SECRET}.items():
        monkeypatch.setenv(name, value)
    assert Settings.from_env().github_sign_in


def test_starts_are_limited_like_every_sign_in(site):
    assert [site[1].get("/api/auth/github/login").status_code for _ in range(3)] == [303, 303, 303]


@pytest.mark.parametrize("site", [{"auth_rate_limit": 2}], indirect=True, ids=["limit"])
def test_too_many_starts_are_refused(site):
    assert [site[1].get("/api/auth/github/login").status_code for _ in range(3)] == [303, 303, 429]
