"""Repository picker and connection health, against fake GitHub responses."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

pytest.importorskip("fastapi", reason="install .[server,dev] for GitHub App tests")
pytest.importorskip("sqlalchemy", reason="install .[server,dev] for GitHub App tests")

from authlib.jose import JsonWebKey
from fastapi.testclient import TestClient
from sqlalchemy import select

from blastradius.server import github_repos
from blastradius.server.admin import assign_plan
from blastradius.server.app import create_app
from blastradius.server.config import Settings
from blastradius.server.github_api import (
    GitHubAPI,
    GitHubError,
    LIST_PERMISSIONS,
    READ_PERMISSIONS,
    WRITE_PERMISSIONS,
)
from blastradius.server.github_routes import register_installation
from blastradius.server.models import (
    Analysis,
    AuditEvent,
    GitHubInstallation,
    GitHubRun,
    InstallationStatus,
    Membership,
    Organization,
    Project,
    RepositoryConnection,
    User,
)

TOKEN = "listing-secret-not-for-clients"
ACCOUNT = {"id": 30, "login": "acme"}


def repo(number, name=None, private=True, owner=ACCOUNT):
    return {
        "id": number,
        "full_name": f"{owner['login']}/{name or f'service-{number:04d}'}",
        "owner": owner,
        "private": private,
        "default_branch": "main",
        "description": "must never reach the client",
        "clone_url": "https://github.com/secret.git",
    }


class Provider:
    def __init__(self):
        self.repos = [
            repo(20, "infra"),
            repo(21, "website", private=False),
            repo(22, "Platform-Infra"),
        ]
        self.permissions = dict(WRITE_PERMISSIONS)
        self.suspended = None
        self.installation_status = 200
        self.fail = None  # (status, headers) for the next repository listing
        self.fail_always = False
        self.during = None  # called once while a repository listing is being answered
        self.requests = []
        self.token_bodies = []

    def __call__(self, request):
        path, method = request.url.path, request.method
        self.requests.append((method, path, dict(request.url.params)))
        if path.startswith("/app/installations/11"):
            path = path.replace("/11", "/10", 1)  # the same account after a reinstall
            self.requests[-1] = (method, path, dict(request.url.params))
            number = 11
        else:
            number = 10
        if path == "/app/installations/10":
            if self.installation_status != 200:
                return httpx.Response(self.installation_status, json={"message": TOKEN})
            return httpx.Response(
                200,
                json={
                    "id": number,
                    "app_id": 40,
                    "account": ACCOUNT,
                    "permissions": self.permissions,
                    "suspended_at": self.suspended,
                },
            )
        if path == "/app/installations/10/access_tokens":
            body = json.loads(request.content)
            self.token_bodies.append(body)
            assert body["permissions"] in [LIST_PERMISSIONS, READ_PERMISSIONS, WRITE_PERMISSIONS]
            if body["permissions"] == LIST_PERMISSIONS:
                assert "repository_ids" not in body
            expires = datetime.now(timezone.utc) + timedelta(seconds=3600)
            return httpx.Response(
                201,
                json={
                    "token": TOKEN,
                    "expires_at": expires.isoformat(),
                    "permissions": body["permissions"],
                },
            )
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        if path == "/installation/repositories":
            if self.during:
                during, self.during = self.during, None
                during()
            if self.fail:
                status, headers = self.fail
                if not self.fail_always:
                    self.fail = None
                return httpx.Response(status, headers=headers, json={"message": TOKEN})
            scoped = self.token_bodies[-1].get("repository_ids")
            repos = [r for r in self.repos if not scoped or r["id"] in scoped]
            size = int(request.url.params.get("per_page", 30))
            page = int(request.url.params.get("page", 1))
            return httpx.Response(
                200,
                json={
                    "total_count": len(repos),
                    "repositories": repos[(page - 1) * size : page * size],
                },
            )
        raise AssertionError(f"unexpected mocked request {method} {path}")


@pytest.fixture
def settings(tmp_path):
    key = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    pem = tmp_path / "github.pem"
    pem.write_bytes(key.as_pem(is_private=True))
    pem.chmod(0o600)
    return Settings(
        environment="test",
        database_url=f"sqlite:///{tmp_path / 'db.sqlite'}",
        data_dir=tmp_path / "data",
        static_dir=tmp_path / "static",
        auth_mode="demo",
        public_url="http://testserver",
        rate_limit=1000,
        admin_enabled=True,
        github_app_id=40,
        github_app_slug="blastradius-test",
        github_private_key_file=pem,
        github_webhook_secret="test-secret-" * 4,
    )


@pytest.fixture
def harness(settings, monkeypatch):
    provider = Provider()

    def factory():
        return GitHubAPI(settings, transport=httpx.MockTransport(provider))

    monkeypatch.setattr("blastradius.server.app.build_demos", lambda _: {})
    monkeypatch.setattr("blastradius.server.github_routes.GitHubAPI", lambda _: factory())
    monkeypatch.setattr("blastradius.server.github_api.time.sleep", lambda _: None)
    monkeypatch.setattr(github_repos, "MIN_REFRESH_SECONDS", 0.0)
    monkeypatch.setattr(github_repos, "HEALTH_SECONDS", 0.0)
    app = create_app(settings)
    app.state.github.api_factory = factory
    with TestClient(app) as client:
        csrf = client.get("/api/me").json()["csrf_token"]
        assert client.post("/api/auth/demo", headers={"X-CSRF-Token": csrf}).status_code == 200
        me = client.get("/api/me").json()
        client.headers["X-CSRF-Token"] = me["csrf_token"]
        org_id = me["organizations"][0]["id"]
        project = client.post(
            "/api/projects", json={"name": "Infra", "organization_id": org_id}
        ).json()
        assign_plan(app.state.db, org_id, "team")
        register_installation(app.state.db, settings, org_id, 10, 30, "verified-ticket-1")
        provider.requests.clear()
        yield app, client, provider, project, me


def listing_url(me, installation=10):
    org_id = me["organizations"][0]["id"]
    return f"/api/organizations/{org_id}/github/installations/{installation}/repositories"


def connect(client, project, repository_id=20, installation=10):
    return client.put(
        f"/api/projects/{project['id']}/github",
        json={"installation_id": installation, "repository_id": repository_id},
    )


def set_role(app, me, role):
    with app.state.db.session(write=True) as session:
        session.get(Membership, (me["user"]["id"], me["organizations"][0]["id"])).role = role


def test_lists_names_owner_and_visibility_without_tokens_or_extra_metadata(harness):
    _, client, provider, _, me = harness
    response = client.get(listing_url(me))
    assert response.status_code == 200
    body = response.json()
    assert body["repositories"] == [
        {
            "id": 20,
            "full_name": "acme/infra",
            "owner": "acme",
            "name": "infra",
            "private": True,
            "connected_project": None,
            "in_use": False,
        },
        {
            "id": 22,
            "full_name": "acme/Platform-Infra",
            "owner": "acme",
            "name": "Platform-Infra",
            "private": True,
            "connected_project": None,
            "in_use": False,
        },
        {
            "id": 21,
            "full_name": "acme/website",
            "owner": "acme",
            "name": "website",
            "private": False,
            "connected_project": None,
            "in_use": False,
        },
    ]
    assert body["total"] == body["available"] == 3 and body["truncated"] is False
    assert TOKEN not in response.text and "clone_url" not in response.text
    assert "must never reach" not in response.text
    # The listing token can read metadata only and is not limited to one repository.
    assert provider.token_bodies == [{"permissions": LIST_PERMISSIONS}]


def test_search_is_case_insensitive_and_matches_every_word(harness):
    _, client, _, _, me = harness
    names = lambda q: [  # noqa: E731
        r["full_name"] for r in client.get(listing_url(me), params={"q": q}).json()["repositories"]
    ]
    assert names("INFRA") == ["acme/infra", "acme/Platform-Infra"]
    assert names("platform infra") == ["acme/Platform-Infra"]
    assert names("acme/web") == ["acme/website"]
    empty = client.get(listing_url(me), params={"q": "nothing-like-this"}).json()
    assert empty["repositories"] == [] and empty["total"] == 0 and empty["available"] == 3
    assert client.get(listing_url(me), params={"q": "x" * 101}).status_code == 422


def test_large_organization_is_paged_from_github_and_to_the_client(harness):
    _, client, provider, _, me = harness
    provider.repos = [repo(1000 + n) for n in range(250)]
    first = client.get(listing_url(me), params={"per_page": 100}).json()
    assert first["total"] == 250 and len(first["repositories"]) == 100
    pages = [r[2]["page"] for r in provider.requests if r[1] == "/installation/repositories"]
    assert pages == ["1", "2", "3"]
    provider.requests.clear()
    last = client.get(listing_url(me), params={"per_page": 100, "page": 3}).json()
    assert [r["id"] for r in last["repositories"]] == list(range(1200, 1250))
    assert (
        client.get(listing_url(me), params={"page": 4, "per_page": 100}).json()["repositories"]
        == []
    )
    assert provider.requests == []  # served from the short cache
    assert client.get(listing_url(me), params={"per_page": 101}).status_code == 422
    assert client.get(listing_url(me), params={"page": 0}).status_code == 422


def test_listing_is_cut_at_the_limit_and_says_so(harness, monkeypatch):
    _, client, provider, _, me = harness
    provider.repos = [repo(1000 + n) for n in range(450)]
    monkeypatch.setattr(GitHubAPI.repositories, "__defaults__", (200,))
    body = client.get(listing_url(me)).json()
    assert body["truncated"] is True and body["available"] == 200
    pages = [r for r in provider.requests if r[1] == "/installation/repositories"]
    assert len(pages) == 2


def test_refresh_fetches_again_and_cache_expires(harness, monkeypatch):
    _, client, provider, _, me = harness
    assert client.get(listing_url(me)).json()["total"] == 3
    provider.repos.append(repo(23, "new-service"))
    assert client.get(listing_url(me)).json()["total"] == 3
    assert client.get(listing_url(me), params={"refresh": "true"}).json()["total"] == 4
    provider.repos.append(repo(24, "newer-service"))
    monkeypatch.setattr(github_repos, "CACHE_SECONDS", 0.0)
    assert client.get(listing_url(me)).json()["total"] == 5


def test_refresh_is_throttled(harness, monkeypatch):
    _, client, provider, _, me = harness
    monkeypatch.setattr(github_repos, "MIN_REFRESH_SECONDS", 5.0)
    client.get(listing_url(me))
    provider.requests.clear()
    for _ in range(5):
        assert client.get(listing_url(me), params={"refresh": "true"}).status_code == 200
    assert provider.requests == []


def test_repositories_of_another_owner_are_dropped(harness):
    _, client, provider, _, me = harness
    provider.repos.append(repo(99, "stolen", owner={"id": 31, "login": "other"}))
    names = [r["full_name"] for r in client.get(listing_url(me)).json()["repositories"]]
    assert "other/stolen" not in names and len(names) == 3


def test_connected_repository_is_marked(harness):
    _, client, _, project, me = harness
    assert connect(client, project).status_code == 200
    first = client.get(listing_url(me)).json()["repositories"][0]
    assert first["connected_project"] == {"id": project["id"], "name": "Infra", "active": True}
    assert first["in_use"] is True


@pytest.mark.parametrize("role,status", [("developer", 403), ("viewer", 403), ("admin", 200)])
def test_only_owners_and_admins_can_list(harness, role, status):
    app, client, _, _, me = harness
    set_role(app, me, role)
    assert client.get(listing_url(me)).status_code == status


def test_signed_out_user_cannot_list(harness):
    _, client, provider, _, me = harness
    client.cookies.clear()
    assert client.get(listing_url(me)).status_code == 401
    assert provider.requests == []


def other_workspace(app):
    """A second customer with its own installation 11 and a member that is not us."""
    with app.state.db.session(write=True) as session:
        org = Organization(name="Other customer")
        session.add(org)
        session.flush()
        session.add(
            GitHubInstallation(id=11, organization_id=org.id, account_id=31, account_login="other")
        )
        return org.id


def test_one_customer_cannot_list_another_customers_installation(harness):
    app, client, provider, project, me = harness
    other = other_workspace(app)
    own = me["organizations"][0]["id"]
    # Their installation through our workspace, our installation through theirs, theirs through theirs.
    for org_id, installation in [(own, 11), (other, 10), (other, 11)]:
        url = f"/api/organizations/{org_id}/github/installations/{installation}/repositories"
        assert client.get(url).status_code == 404
    assert client.get(listing_url(me, 12345)).status_code == 404
    assert provider.requests == []


def test_one_customer_cannot_connect_another_customers_installation_or_repository(harness):
    app, client, provider, project, me = harness
    other_workspace(app)
    response = client.put(
        f"/api/projects/{project['id']}/github",
        json={"installation_id": 11, "repository_id": 20},
    )
    assert response.status_code == 404 and provider.requests == []
    # A repository that our installation cannot reach is refused by GitHub's own answer.
    assert connect(client, project, 777).status_code == 409
    with app.state.db.session() as session:
        assert session.scalar(select(RepositoryConnection)) is None


def test_moved_installation_is_not_served_from_the_cache(harness):
    app, client, _, _, me = harness
    assert client.get(listing_url(me)).status_code == 200
    other = other_workspace(app)
    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).organization_id = other
    assert client.get(listing_url(me)).status_code == 404


@pytest.mark.parametrize("status", [InstallationStatus.SUSPENDED, InstallationStatus.DELETED])
def test_inactive_installation_is_not_listed(harness, status):
    app, client, provider, _, me = harness
    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).status = status
    response = client.get(listing_url(me))
    assert response.status_code == 409
    assert response.json()["detail"] == "github_installation_inactive"
    assert provider.requests == []


@pytest.mark.parametrize(
    "failure,status,code",
    [
        ((403, {"x-ratelimit-remaining": "0"}), 429, "github_rate_limited"),
        ((403, {"retry-after": "60"}), 429, "github_rate_limited"),
        ((429, {}), 429, "github_rate_limited"),
        ((503, {}), 503, "github_unavailable"),
        ((403, {}), 409, "github_installation_unavailable"),
        ((404, {}), 409, "github_installation_unavailable"),
    ],
)
def test_github_failures_give_actionable_codes_and_no_secret(harness, failure, status, code):
    _, client, provider, _, me = harness
    provider.fail, provider.fail_always = failure, True
    response = client.get(listing_url(me))
    assert response.status_code == status and response.json()["detail"] == code
    assert TOKEN not in response.text
    expected = {"retry-after": "60"} if status == 429 else {}
    assert {k: v for k, v in response.headers.items() if k == "retry-after"} == expected
    provider.fail = None
    assert client.get(listing_url(me)).status_code == 200  # a failure is not cached


def test_timeout_is_reported_as_unavailable(harness):
    app, client, _, _, me = harness

    def slow(request):
        raise httpx.ReadTimeout("slow")

    app.state.github.api_factory = lambda: GitHubAPI(
        app.state.settings, transport=httpx.MockTransport(slow)
    )
    response = client.get(listing_url(me))
    assert response.status_code == 503 and response.json()["detail"] == "github_unavailable"


def test_one_transient_failure_is_retried(harness):
    _, client, provider, _, me = harness
    provider.fail = (502, {})
    assert client.get(listing_url(me)).status_code == 200


def test_unconfigured_github_is_reported(settings, monkeypatch):
    monkeypatch.setattr("blastradius.server.app.build_demos", lambda _: {})
    from dataclasses import replace

    app = create_app(replace(settings, github_app_id=0))
    with TestClient(app) as client:
        response = client.get("/api/organizations/x/github/installations/10/repositories")
        assert response.status_code == 503
        assert response.json()["detail"] == "github_not_configured"


def health(client, project):
    response = client.get(f"/api/projects/{project['id']}/github/health")
    assert response.status_code == 200
    assert set(response.json()) == {"state", "checked_at"}
    return response.json()["state"]


def test_health_follows_the_connection_and_github(harness):
    app, client, provider, project, _ = harness
    assert health(client, project) == "not_connected"
    assert provider.requests == []
    assert connect(client, project).status_code == 200
    assert health(client, project) == "healthy"

    provider.suspended = "2026-01-01T00:00:00Z"
    assert health(client, project) == "installation_suspended"
    provider.suspended = None

    provider.permissions = {**WRITE_PERMISSIONS, "checks": "read"}
    assert health(client, project) == "permissions_missing"
    provider.permissions = dict(WRITE_PERMISSIONS)

    provider.installation_status = 404
    assert health(client, project) == "installation_removed"
    provider.installation_status = 200

    provider.repos = [r for r in provider.repos if r["id"] != 20]
    assert health(client, project) == "repository_unavailable"
    provider.repos.append(repo(20, "infra"))

    provider.fail, provider.fail_always = (403, {"x-ratelimit-remaining": "0"}), True
    assert health(client, project) == "rate_limited"
    provider.fail = (503, {})
    assert health(client, project) == "github_unavailable"
    provider.fail = None
    assert health(client, project) == "healthy"

    # Health never changes stored state.
    with app.state.db.session() as session:
        assert session.scalar(select(RepositoryConnection)).status == "active"

    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).status = InstallationStatus.SUSPENDED
    provider.requests.clear()
    assert health(client, project) == "installation_suspended"
    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).status = InstallationStatus.DELETED
    assert health(client, project) == "installation_removed"
    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).status = InstallationStatus.ACTIVE
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 204
    assert health(client, project) == "disconnected"
    assert provider.requests == []


def test_health_is_visible_to_members_only(harness):
    app, client, _, project, me = harness
    assert connect(client, project).status_code == 200
    set_role(app, me, "viewer")
    assert health(client, project) == "healthy"
    with app.state.db.session(write=True) as session:
        other = Organization(name="Other customer")
        session.add(other)
        session.flush()
        session.get(Project, project["id"]).organization_id = other.id
    assert client.get(f"/api/projects/{project['id']}/github/health").status_code == 404
    assert client.get("/api/projects/missing/github/health").status_code == 404


def test_connect_reports_rate_limit_and_outage_separately(harness):
    _, client, provider, project, _ = harness
    provider.fail = (403, {"x-ratelimit-remaining": "0"})
    response = connect(client, project)
    assert (response.status_code, response.json()["detail"]) == (429, "github_rate_limited")
    provider.fail, provider.fail_always = (503, {}), True
    response = connect(client, project)
    assert (response.status_code, response.json()["detail"]) == (503, "github_unavailable")
    provider.fail = None
    assert connect(client, project).status_code == 200


def test_disconnect_then_reconnect_same_repository_keeps_the_connection(harness):
    app, client, _, project, _ = harness
    first = connect(client, project).json()
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 204
    again = connect(client, project).json()
    assert again["id"] == first["id"] and again["status"] == "active"


def test_active_project_cannot_be_switched_without_disconnecting(harness):
    _, client, _, project, _ = harness
    assert connect(client, project).status_code == 200
    response = connect(client, project, 21)
    assert response.status_code == 409
    assert response.json()["detail"] == "github_project_already_connected"


def test_disconnected_project_without_results_can_connect_another_repository(harness):
    app, client, _, project, me = harness
    first = connect(client, project).json()
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 204
    second = connect(client, project, 21)
    assert second.status_code == 200
    body = second.json()
    assert set(body) == set(first)  # the response of PUT keeps its shape
    assert body["full_name"] == "acme/website" and body["repository_id"] == 21
    # A new connection: a late webhook or queued delivery of the old one finds nothing.
    assert body["id"] != first["id"]
    with app.state.db.session() as session:
        assert session.get(RepositoryConnection, first["id"]) is None
        assert [c.repository_id for c in session.scalars(select(RepositoryConnection))] == [21]
        actions = [e.action for e in session.scalars(select(AuditEvent))]
        assert "github.repository_replaced" in actions
        assert session.get(Project, project["id"]).repository == "acme/website"
    with pytest.raises(GitHubError, match="github_connection_revoked"):
        from blastradius.server.github_publish import active

        active(app.state.db, first["id"])
    # The freed repository can be connected to another project.
    other = client.post(
        "/api/projects", json={"name": "Second", "organization_id": me["organizations"][0]["id"]}
    ).json()
    assert connect(client, other, 20).status_code == 200


@pytest.mark.parametrize("kind", ["run", "analysis"])
def test_project_with_pull_request_results_keeps_its_repository(harness, kind):
    app, client, _, project, me = harness
    first = connect(client, project).json()
    with app.state.db.session(write=True) as session:
        if kind == "run":
            session.add(
                GitHubRun(
                    id="r" * 64,
                    connection_id=first["id"],
                    pull_number=1,
                    base_sha="a" * 40,
                    head_sha="b" * 40,
                    head_repository_id=20,
                    base_ref="main",
                    head_ref="feature",
                )
            )
        else:
            session.add(
                Analysis(
                    project_id=project["id"],
                    organization_id=me["organizations"][0]["id"],
                    created_by=me["user"]["id"],
                    base_label="main",
                    candidate_label="feature",
                    status="failed",
                    input_type="github",
                )
            )
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 204
    response = connect(client, project, 21)
    assert response.status_code == 409
    assert response.json()["detail"] == "github_project_has_results"
    with app.state.db.session() as session:
        assert session.get(RepositoryConnection, first["id"]).repository_id == 20
    # The same repository can still be connected again.
    assert connect(client, project).json()["id"] == first["id"]


def test_two_projects_cannot_take_one_repository_at_the_same_time(harness):
    """The unique repository rule in the database decides, not the earlier read."""
    app, client, _, project, me = harness
    other = client.post(
        "/api/projects", json={"name": "Second", "organization_id": me["organizations"][0]["id"]}
    ).json()
    with app.state.db.session(write=True) as session:
        session.add(
            RepositoryConnection(
                installation_id=10,
                project_id=other["id"],
                repository_id=20,
                full_name="acme/infra",
                created_by=me["user"]["id"],
            )
        )
    response = connect(client, project)
    assert response.status_code == 409
    assert response.json()["detail"] == "github_repository_already_connected"
    assert "Second" not in response.text


def test_lifecycle_event_drops_the_cached_list(harness):
    app, client, provider, _, me = harness
    assert client.get(listing_url(me)).json()["total"] == 3
    app.state.github.repository_lists.forget(10)
    provider.repos.append(repo(23, "new-service"))
    assert client.get(listing_url(me)).json()["total"] == 4
    import inspect

    from blastradius.server.github_service import GitHubService

    assert "repository_lists.forget" in inspect.getsource(GitHubService._lifecycle)


def test_cache_is_per_workspace(harness):
    app, client, provider, _, me = harness
    client.get(listing_url(me))
    assert list(app.state.github.repository_lists.entries) == [(me["organizations"][0]["id"], 10)]


def test_health_asks_github_once_per_interval(harness, monkeypatch):
    _, client, provider, project, _ = harness
    assert connect(client, project).status_code == 200
    monkeypatch.setattr(github_repos, "HEALTH_SECONDS", 15.0)
    assert health(client, project) == "healthy"
    provider.requests.clear()
    for _ in range(5):
        assert health(client, project) == "healthy"
    assert provider.requests == []


def test_rate_limit_waiting_time_is_passed_on(harness):
    _, client, provider, _, me = harness
    provider.fail, provider.fail_always = (429, {"retry-after": "120"}), True
    response = client.get(listing_url(me))
    assert response.status_code == 429 and response.headers["retry-after"] == "120"
    provider.fail = (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "99999999999"})
    assert client.get(listing_url(me)).headers["retry-after"] == "3600"


def test_repository_connected_elsewhere_is_refused(harness):
    _, client, _, project, me = harness
    assert connect(client, project).status_code == 200
    other = client.post(
        "/api/projects", json={"name": "Second", "organization_id": me["organizations"][0]["id"]}
    ).json()
    response = connect(client, other, 20)
    assert response.status_code == 409
    assert response.json()["detail"] == "github_repository_already_connected"


def test_listing_token_must_be_metadata_only(settings):
    def handler(request):
        expires = datetime.now(timezone.utc) + timedelta(seconds=3600)
        return httpx.Response(
            201,
            json={
                "token": TOKEN,
                "expires_at": expires.isoformat(),
                "permissions": {"metadata": "read", "contents": "write"},
            },
        )

    with GitHubAPI(settings, transport=httpx.MockTransport(handler)) as api:
        with pytest.raises(GitHubError, match="github_token_invalid"):
            api.listing_token(10)


def test_user_table_is_untouched_by_listing(harness):
    app, client, _, _, me = harness
    client.get(listing_url(me))
    with app.state.db.session() as session:
        assert len(list(session.scalars(select(User)))) == 1


def add_run(app, connection_id):
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubRun(
                id="r" * 64,
                connection_id=connection_id,
                pull_number=1,
                base_sha="a" * 40,
                head_sha="b" * 40,
                head_repository_id=20,
                base_ref="main",
                head_ref="feature",
            )
        )


def test_reinstalled_app_keeps_the_project_its_repository_and_history(harness, settings):
    """A reinstall gives a new installation number; the repository is still the same."""
    app, client, _, project, me = harness
    first = connect(client, project).json()
    add_run(app, first["id"])
    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).status = InstallationStatus.DELETED
        session.get(RepositoryConnection, first["id"]).status = "revoked"
    register_installation(app.state.db, settings, me["organizations"][0]["id"], 11, 30, "ticket-2")
    response = connect(client, project, installation=11)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["id"] == first["id"] and body["installation_id"] == 11
    assert body["status"] == "active" and body["repository_id"] == 20
    with app.state.db.session() as session:
        assert session.scalar(select(GitHubRun.connection_id)) == first["id"]
        actions = [e.action for e in session.scalars(select(AuditEvent))]
        assert "github.installation_changed" in actions
        assert "github.repository_replaced" not in actions
    # A different repository is still refused, because the project has results.
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 204
    assert connect(client, project, 21, installation=11).json()["detail"] == (
        "github_project_has_results"
    )


def test_webhook_during_a_running_list_request_is_not_lost(harness, monkeypatch):
    app, client, provider, _, me = harness
    monkeypatch.setattr(github_repos, "MIN_REFRESH_SECONDS", 5.0)
    lists = app.state.github.repository_lists

    def webhook():
        lists.forget(10)

    provider.during = webhook
    assert client.get(listing_url(me)).json()["total"] == 3
    # The answer that was already on its way is shown once, but not kept.
    assert lists.entries == {}
    provider.repos.append(repo(23, "added-after-the-webhook"))
    assert client.get(listing_url(me)).json()["total"] == 4


def test_parallel_requests_share_one_fetch(harness, monkeypatch):
    import threading

    app, _, provider, _, me = harness
    monkeypatch.setattr(github_repos, "MIN_REFRESH_SECONDS", 5.0)
    lists, org_id = app.state.github.repository_lists, me["organizations"][0]["id"]
    started, release, results = threading.Event(), threading.Event(), []

    def slow():
        started.set()
        assert release.wait(10)

    provider.during = slow

    def fetch():
        results.append(lists.get(app.state.github.api_factory, org_id, 10, 30))

    threads = [threading.Thread(target=fetch) for _ in range(4)]
    threads[0].start()
    assert started.wait(10)
    for thread in threads[1:]:
        thread.start()
    release.set()
    for thread in threads:
        thread.join(10)
    assert len(results) == 4 and len({id(item) for item in results}) == 1
    assert [r[1] for r in provider.requests].count("/installation/repositories") == 1


def test_repository_held_by_a_disconnected_project_is_shown_as_taken(harness):
    app, client, _, project, me = harness
    org_id = me["organizations"][0]["id"]
    assert connect(client, project).status_code == 200
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 204
    rows = {r["id"]: r for r in client.get(listing_url(me)).json()["repositories"]}
    assert rows[20]["connected_project"] == {
        "id": project["id"],
        "name": "Infra",
        "active": False,
    }
    assert rows[20]["in_use"] is True and rows[21]["in_use"] is False
    other = client.post("/api/projects", json={"name": "Second", "organization_id": org_id}).json()
    assert connect(client, other).json()["detail"] == "github_repository_already_connected"
    # Held by a project of another workspace: taken, but that project is not named.
    with app.state.db.session(write=True) as session:
        foreign = Organization(name="Other customer")
        session.add(foreign)
        session.flush()
        session.get(Project, project["id"]).organization_id = foreign.id
    row = client.get(listing_url(me)).json()["repositories"][0]
    assert row["id"] == 20 and row["connected_project"] is None and row["in_use"] is True


@pytest.mark.parametrize(
    ("status", "state"),
    [(404, "installation_removed"), (401, "github_not_configured"), (403, "github_unavailable")],
)
def test_only_404_means_the_installation_was_removed(harness, status, state):
    _, client, provider, project, _ = harness
    assert connect(client, project).status_code == 200
    provider.installation_status = status
    assert health(client, project) == state


def test_rate_limited_request_is_not_repeated(harness):
    _, client, provider, _, me = harness
    provider.fail, provider.fail_always = (429, {"retry-after": "60"}), True
    assert client.get(listing_url(me)).status_code == 429
    assert [r[1] for r in provider.requests].count("/installation/repositories") == 1


def test_failed_refresh_keeps_a_list_that_is_still_valid(harness):
    app, client, provider, _, me = harness
    assert client.get(listing_url(me)).status_code == 200
    provider.fail = (503, {})
    provider.fail_always = True
    assert client.get(listing_url(me), params={"refresh": "true"}).status_code == 503
    provider.requests.clear()
    assert client.get(listing_url(me)).json()["total"] == 3
    assert provider.requests == []
    # Access denied is different: the list may no longer be ours to show.
    provider.fail = (403, {})
    assert client.get(listing_url(me), params={"refresh": "true"}).status_code == 409
    assert app.state.github.repository_lists.entries == {}


def test_reading_from_github_stops_at_the_limit_also_for_filtered_records(harness, monkeypatch):
    _, client, provider, _, me = harness
    stranger = {"id": 99, "login": "stranger"}
    provider.repos = [repo(1000 + n, owner=stranger) for n in range(450)]
    monkeypatch.setattr("blastradius.server.github_api.MAX_LISTED_REPOSITORIES", 200)
    monkeypatch.setattr(GitHubAPI.repositories, "__defaults__", (200,))
    body = client.get(listing_url(me)).json()
    assert body["available"] == 0 and body["truncated"] is True
    assert [r[1] for r in provider.requests].count("/installation/repositories") == 2


def test_two_simultaneous_connections_give_the_repository_to_one_project(harness):
    """Both requests pass the GitHub check before either one writes."""
    import threading

    app, client, provider, project, me = harness
    other = client.post(
        "/api/projects", json={"name": "Second", "organization_id": me["organizations"][0]["id"]}
    ).json()
    barrier = threading.Barrier(2, timeout=10)
    original = GitHubAPI.repository

    def together(self, token, repository_id, account_id):
        result = original(self, token, repository_id, account_id)
        barrier.wait()
        return result

    GitHubAPI.repository = together
    try:
        codes = []
        threads = [
            threading.Thread(target=lambda p=p: codes.append(connect(client, p).status_code))
            for p in (project, other)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
    finally:
        GitHubAPI.repository = original
    assert sorted(codes) == [200, 409]
    with app.state.db.session() as session:
        rows = list(session.scalars(select(RepositoryConnection)))
        assert len(rows) == 1 and rows[0].repository_id == 20
