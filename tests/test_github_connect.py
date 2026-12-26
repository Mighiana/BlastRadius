"""Connecting a GitHub account: only GitHub's own answer for the signed-in person counts."""

import base64
import hashlib
import json
import logging
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from authlib.jose import JsonWebKey
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from blastradius.server.app import create_app
from blastradius.server.config import Settings
from blastradius.server.github_api import WRITE_PERMISSIONS, GitHubAPI
from blastradius.server.github_routes import register_installation
from blastradius.server.models import AuditEvent, GitHubInstallation, LoginSession, Membership, Organization

SECRET = "client-secret-never-in-an-answer"
USER_TOKEN = "ghu_usertokenneverinananswer"
CODE = "one-time-code"


def installation(number, account, login, kind="Organization", **changes):
    return {"id": number, "app_id": 40, "account": {"id": account, "login": login, "type": kind},
            "permissions": {**WRITE_PERMISSIONS, "members": "read"}, "suspended_at": None, **changes}


class GitHub:
    """Answers like GitHub for one person: 900 (mina), who administers acme (30) and is a member of globex (31)."""

    def __init__(self):
        self.installations = [installation(10, 30, "acme"), installation(11, 31, "globex"), installation(12, 900, "mina", "User")]
        self.memberships = [{"state": "active", "role": "admin", "organization": {"id": 30, "login": "acme"}},
                            {"state": "active", "role": "member", "organization": {"id": 31, "login": "globex"}}]
        self.requests, self.challenge, self.fail, self.code_used = [], None, {}, False

    def __call__(self, request):
        path = request.url.path
        self.requests.append((request.method, request.url.host, path))
        if path in self.fail:
            return httpx.Response(self.fail[path], json={"message": USER_TOKEN})
        if request.url.host == "github.com":
            assert path == "/login/oauth/access_token" and request.method == "POST"
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            assert form["client_id"] == "Iv1.test" and form["client_secret"] == SECRET
            assert form["redirect_uri"] == "http://testserver/api/github/callback"
            digest = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
            if form["code"] != CODE or self.code_used or digest != self.challenge:
                return httpx.Response(200, json={"error": "bad_verification_code", "error_description": USER_TOKEN})
            self.code_used = True
            return httpx.Response(200, json={"access_token": USER_TOKEN, "token_type": "bearer", "scope": ""})
        if path == "/applications/Iv1.test/token":
            assert request.method == "DELETE" and json.loads(request.content) == {"access_token": USER_TOKEN}
            assert request.headers["authorization"].startswith("Basic ")
            return httpx.Response(204)
        if path.startswith("/user"):
            assert request.headers["authorization"] == f"Bearer {USER_TOKEN}"
            page = int(request.url.params.get("page", 1))
            part = slice((page - 1) * 100, page * 100)
            if path == "/user":
                return httpx.Response(200, json={"id": 900, "login": "mina", "type": "User"})
            if path == "/user/installations":
                return httpx.Response(200, json={"total_count": len(self.installations), "installations": self.installations[part]})
            if path == "/user/memberships/orgs":
                return httpx.Response(200, json=self.memberships[part])
        if path.startswith("/app/installations/"):
            found = next((i for i in self.installations if str(i["id"]) == path.rsplit("/", 1)[1]), None)
            return httpx.Response(200, json=found) if found else httpx.Response(404, json={})
        raise AssertionError(f"unexpected request {request.method} {request.url}")


@pytest.fixture(scope="module")
def pem():
    return JsonWebKey.generate_key("RSA", 2048, is_private=True).as_pem(is_private=True)


@pytest.fixture
def flow(tmp_path, monkeypatch, pem, request):
    key = tmp_path / "github.pem"
    key.write_bytes(pem)
    key.chmod(0o600)
    values = dict(
        environment="test", database_url=f"sqlite:///{tmp_path / 'db.sqlite'}", data_dir=tmp_path / "data",
        static_dir=tmp_path / "static", auth_mode="demo", public_url="http://testserver", rate_limit=1000,
        admin_enabled=True, github_app_id=40, github_app_slug="blastradius-test", github_private_key_file=key,
        github_webhook_secret="test-secret-" * 4, github_self_service=True, github_client_id="Iv1.test",
        github_client_secret=SECRET)
    settings = Settings(**{**values, **getattr(request, "param", {})})
    settings.validate()
    github = GitHub()
    monkeypatch.setattr("blastradius.server.app.build_demos", lambda _: {})
    monkeypatch.setattr("blastradius.server.github_routes.GitHubAPI",
                        lambda _: GitHubAPI(settings, transport=httpx.MockTransport(github)))
    app = create_app(settings)
    app.state.github.api_factory = lambda: GitHubAPI(settings, transport=httpx.MockTransport(github))
    with TestClient(app, follow_redirects=False) as client:
        yield app, client, github, sign_in(client)


def sign_in(client):
    """A new person with an own workspace; returns the workspace."""
    client.cookies.clear()
    csrf = client.get("/api/me").json()["csrf_token"]
    assert client.post("/api/auth/demo", headers={"X-CSRF-Token": csrf}).status_code == 200
    me = client.get("/api/me").json()
    client.headers["X-CSRF-Token"] = me["csrf_token"]
    return me["organizations"][0]["id"]


def begin(flow, org=None):
    _, client, github, own = flow
    response = client.post(f"/api/organizations/{org or own}/github/connect/start")
    assert response.status_code == 200, response.text
    url = urlsplit(response.json()["authorize_url"])
    assert (url.scheme, url.netloc, url.path) == ("https", "github.com", "/login/oauth/authorize")
    query = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert query["code_challenge_method"] == "S256" and query["client_id"] == "Iv1.test" and SECRET not in url.query
    github.challenge = query["code_challenge"]
    return query["state"]


def come_back(flow, state, code=CODE, **extra):
    response = flow[1].get("/api/github/callback", params={"state": state, "code": code, **extra})
    assert response.status_code == 303
    target = urlsplit(response.headers["location"])
    assert (target.scheme, target.netloc, target.path) == ("http", "testserver", "/integrations")
    return {k: v[0] for k, v in parse_qs(target.query).items()}


def options(flow, org=None):
    return flow[1].get(f"/api/organizations/{org or flow[3]}/github/connect").json()


def choose(flow, number, org=None):
    return flow[1].post(f"/api/organizations/{org or flow[3]}/github/connect", json={"installation_id": number})


def registered(flow):
    with flow[0].state.db.session() as session:
        return {i.id: (i.organization_id, i.status) for i in session.scalars(select(GitHubInstallation))}


def events(flow, action):
    with flow[0].state.db.session() as session:
        return [(e.actor, e.details) for e in session.scalars(select(AuditEvent).where(AuditEvent.action == action))]


def test_an_admin_connects_an_account_without_an_operator(flow, caplog):
    caplog.set_level(logging.DEBUG)
    _, client, github, org = flow
    assert client.get("/api/github/config").json()["self_service"] is True
    assert options(flow) == {"verified": False, "github_login": None, "accounts": [], "refused": [], "unconfirmed": []}
    assert come_back(flow, begin(flow)) == {"organization": org, "github": "choose"}
    found = options(flow)
    assert found["accounts"] == [{"installation_id": 10, "account_login": "acme", "state": "ready"},
                                 {"installation_id": 12, "account_login": "mina", "state": "ready"}]
    assert found["refused"] == ["globex"] and found["github_login"] == "mina"
    assert registered(flow) == {}   # the person still has to choose
    assert choose(flow, 10).json() == {"installation_id": 10, "account_login": "acme"}
    assert registered(flow) == {10: (org, "active")}
    ((actor, details),) = events(flow, "github.installation_registered")
    assert actor != "operator" and details == {"method": "github_sign_in", "account_id": 30, "github_user_id": 900, "github_login": "mina"}
    assert [a["state"] for a in options(flow)["accounts"]] == ["connected", "ready"]
    assert choose(flow, 10).status_code == 200   # again changes nothing
    # The user's token is used, revoked and appears nowhere.
    assert github.requests.count(("DELETE", "api.github.com", "/applications/Iv1.test/token")) == 1
    logged = "".join(r.getMessage() for r in caplog.records if r.name not in {"httpx", "httpx2"})   # the test's own browser
    seen = logged + json.dumps(found) + json.dumps(details) + "".join(client.cookies.values())
    decoded = "".join(base64.urlsafe_b64decode(v.split(".")[0] + "===").decode("latin-1") for v in client.cookies.values() if v.startswith("ey"))
    assert all(secret not in seen + decoded for secret in (USER_TOKEN, SECRET, CODE))


@pytest.mark.parametrize("number", [11, 13, 999], ids=["only-a-member", "of-a-stranger", "unknown"])
def test_an_account_the_person_does_not_administer_is_refused(flow, number):
    flow[2].installations.append(installation(13, 32, "stranger", "User"))
    come_back(flow, begin(flow), installation_id="13", setup_action="install")
    assert number not in [a["installation_id"] for a in options(flow)["accounts"]]
    response = choose(flow, number)
    assert (response.status_code, response.json()["detail"]) == (409, "github_proof_expired")
    assert registered(flow) == {}


@pytest.mark.parametrize("membership", [
    {"state": "pending", "role": "admin"}, {"state": "active", "role": "billing_manager"}, {"state": "active", "role": "member"}, None,
], ids=["pending", "billing", "member", "none"])
def test_only_an_active_administrator_counts(flow, membership):
    flow[2].installations = flow[2].installations[:1]
    flow[2].memberships = [{**membership, "organization": {"id": 30, "login": "acme"}}] if membership else []
    come_back(flow, begin(flow))
    assert options(flow)["accounts"] == [] and options(flow)["refused"] == ["acme"]
    assert events(flow, "github.connect_refused")[0][1] == {"github_login": "mina", "reason": "not_an_admin"}


def test_an_organization_with_the_number_of_the_person_does_not_count_as_theirs(flow):
    flow[2].installations = [installation(14, 900, "same-number"), installation(15, 30, "acme", "Enterprise"),
                             installation(16, 30, "acme", app_id=41), {"id": 17, "account": {"id": 30, "slug": "enterprise"}}]
    come_back(flow, begin(flow))
    assert options(flow)["accounts"] == []


@pytest.mark.parametrize("change, state", [({"suspended_at": "2026-01-01T00:00:00Z"}, "suspended"),
                                           ({"permissions": {"contents": "read"}}, "permissions_missing")])
def test_an_unusable_installation_is_shown_and_cannot_be_chosen(flow, change, state):
    flow[2].installations = [installation(10, 30, "acme", **change)]
    come_back(flow, begin(flow))
    assert options(flow)["accounts"][0]["state"] == state
    assert choose(flow, 10).status_code == 409 and registered(flow) == {}


def test_a_link_from_somebody_else_does_nothing(flow):
    state = begin(flow)
    for wrong in ("", "x", state[:-1], state + "x", "é"):
        assert come_back(flow, wrong) == {"github": "expired"}
    assert flow[2].requests == []
    assert come_back(flow, state)["github"] == "choose"   # the real flow goes on
    assert come_back(flow, state) == {"github": "expired"}   # and works once


def test_another_browser_or_person_cannot_finish_the_flow(flow):
    app, client, github, org = flow
    state = begin(flow)
    other = TestClient(app, follow_redirects=False)   # a second browser on the same service
    assert "github=expired" in other.get("/api/github/callback", params={"state": state, "code": CODE}).headers["location"]
    sign_in(other)
    assert "github=expired" in other.get("/api/github/callback", params={"state": state, "code": CODE}).headers["location"]
    # Even with the signed cookie of the first browser.
    other.cookies.set("br_oidc", client.cookies["br_oidc"])
    assert "github=expired" in other.get("/api/github/callback", params={"state": state, "code": CODE}).headers["location"]
    come_back(flow, state)
    own = other.get("/api/me").json()["organizations"][0]["id"]
    other.cookies.delete("br_oidc")
    other.cookies.set("br_oidc", client.cookies["br_oidc"])
    assert other.get(f"/api/organizations/{own}/github/connect").json()["verified"] is False
    assert other.post(f"/api/organizations/{own}/github/connect", json={"installation_id": 10}).status_code == 409
    assert other.get(f"/api/organizations/{org}/github/connect").status_code == 404
    assert registered(flow) == {}


def test_the_proof_counts_for_one_workspace_and_ten_minutes(flow, monkeypatch):
    app, client, _, org = flow
    with app.state.db.session(write=True) as session:
        second = Organization(name="Second")
        session.add(second)
        session.flush()
        person = session.scalar(select(LoginSession.user_id).where(LoginSession.user_id.is_not(None)))
        session.add(Membership(user_id=person, organization_id=second.id, role="owner"))
        other = second.id
    come_back(flow, begin(flow))
    assert options(flow, other)["verified"] is False and choose(flow, 10, other).status_code == 409
    now = time.time()
    monkeypatch.setattr("blastradius.server.github_connect.time.time", lambda: now + 601)
    assert options(flow)["verified"] is False and choose(flow, 10).status_code == 409
    assert registered(flow) == {}


def test_an_old_start_is_refused(flow, monkeypatch):
    state, now = begin(flow), time.time()
    monkeypatch.setattr("blastradius.server.github_connect.time.time", lambda: now + 601)
    assert come_back(flow, state) == {"github": "expired"} and flow[2].requests == []


@pytest.mark.parametrize("role", ["developer", "viewer"])
def test_only_workspace_admins_can_connect(flow, role):
    app, client, _, org = flow

    def become(value):
        with app.state.db.session(write=True) as session:
            session.scalar(select(Membership).where(Membership.organization_id == org)).role = value

    state = begin(flow)
    become(role)
    assert client.post(f"/api/organizations/{org}/github/connect/start").status_code == 403
    assert come_back(flow, state)["github"] == "failed"
    become("admin")
    come_back(flow, begin_again(flow))
    become(role)
    assert client.get(f"/api/organizations/{org}/github/connect").status_code == 403
    assert choose(flow, 10).status_code == 403 and registered(flow) == {}


def begin_again(flow):
    flow[2].code_used = False
    return begin(flow)


def test_requests_from_other_sites_are_refused(flow):
    _, client, _, org = flow
    for path, body in ((f"/api/organizations/{org}/github/connect/start", None), (f"/api/organizations/{org}/github/connect", {"installation_id": 10})):
        assert client.post(path, json=body, headers={"X-CSRF-Token": "wrong"}).status_code == 403
        assert client.post(path, json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    client.cookies.clear()
    assert client.post(f"/api/organizations/{org}/github/connect/start").status_code in (401, 403)


def test_an_account_of_another_workspace_stays_there(flow):
    app, client, _, org = flow
    with app.state.db.session(write=True) as session:
        first = Organization(name="First")
        session.add(first)
        session.flush()
        owner = first.id
    register_installation(app.state.db, app.state.settings, owner, 10, 30, "ticket-1")
    come_back(flow, begin(flow))
    assert options(flow)["accounts"][0]["state"] == "other_workspace"
    response = choose(flow, 10)
    assert (response.status_code, response.json()["detail"]) == (409, "github_installation_other_workspace")
    assert registered(flow) == {10: (owner, "active")} and str(owner) not in response.text


def test_a_removed_installation_can_be_connected_again(flow):
    app = flow[0]
    come_back(flow, begin(flow))
    assert choose(flow, 10).status_code == 200
    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).status = "deleted"
    assert options(flow)["accounts"][0]["state"] == "ready"
    assert choose(flow, 10).status_code == 200 and registered(flow)[10][1] == "active"


def test_the_installation_is_checked_again_when_it_is_chosen(flow):
    come_back(flow, begin(flow))
    flow[2].installations = []
    assert (choose(flow, 10).status_code, registered(flow)) == (409, {})


@pytest.mark.parametrize("path, status, result", [
    ("/login/oauth/access_token", 500, "unavailable"), ("/login/oauth/access_token", 404, "failed"), ("/user", 401, "failed"),
    ("/user/installations", 403, "failed"), ("/user/memberships/orgs", 403, "failed"), ("/user", 429, "unavailable"),
    ("/applications/Iv1.test/token", 500, "choose"),
])
def test_a_failure_at_github_gives_no_access(flow, path, status, result, monkeypatch):
    monkeypatch.setattr("blastradius.server.github_api.time.sleep", lambda _: None)
    state = begin(flow)
    flow[2].fail[path] = status
    assert come_back(flow, state)["github"] == result
    assert options(flow)["verified"] is (result == "choose")
    if path.startswith("/user"):
        assert ("DELETE", "api.github.com", "/applications/Iv1.test/token") in flow[2].requests


def test_a_wrong_or_missing_code_gives_no_access(flow):
    assert come_back(flow, begin(flow), code="wrong")["github"] == "failed"
    assert come_back(flow, begin(flow), code="", error="access_denied")["github"] == "cancelled"
    assert options(flow)["verified"] is False


def test_attempts_are_limited_per_workspace(flow):
    _, client, _, org = flow
    for _ in range(10):
        begin(flow)
    response = client.post(f"/api/organizations/{org}/github/connect/start")
    assert (response.status_code, response.json()["detail"]) == (429, "github_connect_limit")


def test_many_accounts_fit_in_the_cookie(flow):
    flow[2].installations = [installation(1000 + n, 5000 + n, f"organization-with-a-long-name-{n:09}"[:39]) for n in range(150)]
    flow[2].memberships = [{"state": "active", "role": "admin", "organization": {"id": 5000 + n}} for n in range(150)]
    come_back(flow, begin(flow))
    assert len(options(flow)["accounts"]) == 20
    assert len(flow[1].cookies["br_oidc"]) < 3800


@pytest.mark.parametrize("flow", [{"github_self_service": False}], indirect=True, ids=["off"])
def test_it_is_off_unless_the_owner_turns_it_on(flow):
    _, client, github, org = flow
    configuration = client.get("/api/github/config").json()
    assert (configuration["self_service"], configuration["mode"]) == (False, "operator_registration")
    assert client.post(f"/api/organizations/{org}/github/connect/start").json()["detail"] == "github_self_service_disabled"
    assert choose(flow, 10).status_code == 409
    assert come_back(flow, "x") == {"github": "disabled"}
    assert options(flow)["verified"] is False and github.requests == []
    assert not Settings().github_self_service


def test_the_switch_needs_all_settings():
    with pytest.raises(ValueError, match="BR_GITHUB_SELF_SERVICE requires"):
        Settings(github_self_service=True).validate()
    with pytest.raises(ValueError, match="client ID"):
        Settings(github_client_id="a b").validate()


def test_nothing_is_started_in_the_database(flow):
    """The flow lives in the signed cookie, so it needs no table and leaves nothing behind."""
    come_back(flow, begin(flow))
    with flow[0].state.db.session() as session:
        assert session.scalar(select(func.count()).select_from(GitHubInstallation)) == 0


def test_a_saved_start_cookie_does_not_go_around_the_limit(flow):
    _, client, github, _ = flow
    state = begin(flow)
    saved = client.cookies["br_oidc"]
    results = []
    for _ in range(12):
        client.cookies.delete("br_oidc")
        client.cookies.set("br_oidc", saved)
        github.code_used = False
        results.append(come_back(flow, state)["github"])
    assert results == ["choose"] * 10 + ["limited"] * 2
    assert github.requests.count(("POST", "github.com", "/login/oauth/access_token")) == 10


def test_the_log_shows_counts_but_no_names(flow):
    lines: list[str] = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(record.getMessage())  # type: ignore[method-assign]
    logger = logging.getLogger("blastradius.github")
    logger.addHandler(handler)
    try:
        come_back(flow, begin(flow))
    finally:
        logger.removeHandler(handler)
    answered = [json.loads(line) for line in lines if "github.connect_answered" in line]
    assert [set(line) for line in answered] == [{"event", "installations", "administered_organizations"}]
    assert all(type(value) is int for key, value in answered[0].items() if key != "event")


def test_an_organization_that_hides_its_members_is_not_called_a_refusal(flow):
    # The first real organization did this: no error, and the owner was missing from the list.
    _, _, github, _ = flow
    github.installations = [installation(10, 30, "acme", permissions=dict(WRITE_PERMISSIONS))]
    github.memberships = []
    come_back(flow, begin(flow))
    found = options(flow)
    assert found["accounts"] == [] and found["refused"] == [] and found["unconfirmed"] == ["acme"]
    assert events(flow, "github.connect_refused")[0][1]["reason"] == "members_permission_missing"
    assert choose(flow, 10).status_code == 409 and registered(flow) == {}
