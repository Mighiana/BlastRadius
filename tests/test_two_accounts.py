from __future__ import annotations

import secrets
import time
import uuid
from http.cookies import SimpleCookie
from pathlib import Path

import pytest
from fastapi import Response
from fastapi.testclient import TestClient

from blastradius.server.app import create_app
from blastradius.server.auth import create_session, token_hash
from blastradius.server.config import Settings
from blastradius.server.models import Invitation, Membership, Organization, Project, User

ROOT = Path(__file__).resolve().parents[1]
SAFE_TF = (ROOT / "examples/safe/main.tf").read_text(encoding="utf-8")
VULN_TF = (ROOT / "examples/vulnerable/main.tf").read_text(encoding="utf-8")
GHOST = "00000000-0000-4000-8000-000000000099"


def _make_client(app, session_tuple: tuple[str, str] | None = None) -> TestClient:
    headers = {"Origin": "http://testserver"}
    cookies = {}
    if session_tuple is not None:
        cookie, csrf = session_tuple
        headers["X-CSRF-Token"] = csrf
        cookies["br_session"] = cookie
    return TestClient(app, headers=headers, cookies=cookies)


def _analysis_payload(project_id: str) -> dict:
    return {
        "project_id": project_id,
        "base_label": "safe",
        "candidate_label": "vuln",
        "before_files": {"main.tf": SAFE_TF},
        "after_files": {"main.tf": VULN_TF},
    }


def _create_user_session(
    app,
    settings: Settings,
    *,
    subject: str,
    name: str,
    email: str,
    email_verified: bool = True,
    oidc_authenticated: bool = True,
) -> tuple[str, tuple[str, str]]:
    with app.state.db.session(write=True) as db:
        user = User(
            issuer="https://idp.local.test",
            subject=subject,
            name=name,
            email=email,
            email_verified=email_verified,
        )
        db.add(user)
        db.flush()
        response = Response()
        login = create_session(
            response, db, settings, user.id, oidc_authenticated=oidc_authenticated
        )
        db.flush()
        cookie = SimpleCookie(response.headers["set-cookie"])["br_session"].value
        return user.id, (cookie, login.csrf_token)


def _wait_analysis(client: TestClient, analysis_id: str) -> dict:
    for _ in range(100):
        response = client.get(f"/api/analyses/{analysis_id}")
        assert response.status_code == 200
        payload = response.json()
        if payload["status"] in ("succeeded", "failed"):
            return payload
        time.sleep(0.05)
    raise AssertionError("analysis did not finish in time")


@pytest.fixture()
def two_workspaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("blastradius.server.app.build_demos", lambda _: {})
    settings = Settings(
        environment="test",
        auth_mode="demo",
        public_url="http://testserver",
        data_dir=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'two_accounts.db'}",
        static_dir=tmp_path / "no-static",
        rate_limit=10000,
        auth_rate_limit=10000,
    )
    app = create_app(settings)
    with TestClient(app):
        users: dict[str, str] = {}
        sessions: dict[str, tuple[str, str]] = {}
        orgs: dict[str, str] = {}
        projects: dict[str, str] = {}

        for key, org_name in (("A", "Workspace Alpha"), ("B", "Workspace Beta")):
            with app.state.db.session(write=True) as db:
                org = Organization(name=org_name, plan="team")
                db.add(org)
                db.flush()
                project = Project(name=f"{org_name} Infra", organization_id=org.id)
                db.add(project)
                db.flush()
                orgs[key] = org.id
                projects[key] = project.id

        for key, roles in (
            ("A", ("owner", "admin", "developer", "viewer")),
            ("B", ("owner",)),
        ):
            for role in roles:
                uid, sess = _create_user_session(
                    app,
                    settings,
                    subject=f"{key}-{role}-{uuid.uuid4()}",
                    name=f"{key} {role}",
                    email=f"{key.lower()}-{role}@example.test",
                )
                users[f"{key}:{role}"] = uid
                sessions[f"{key}:{role}"] = sess
                with app.state.db.session(write=True) as db:
                    db.add(Membership(user_id=uid, organization_id=orgs[key], role=role))

        owner_a = _make_client(app, sessions["A:owner"])
        created = owner_a.post("/api/analyses", json=_analysis_payload(projects["A"]))
        assert created.status_code == 202, created.text
        analysis_a = _wait_analysis(owner_a, created.json()["id"])
        assert analysis_a["status"] == "succeeded"

        invite_resp = owner_a.post(
            f"/api/organizations/{orgs['A']}/invitations",
            json={"email": "pending-invitee@example.test", "role": "developer"},
        )
        assert invite_resp.status_code == 201
        invite_a = invite_resp.json()

        yield {
            "app": app,
            "settings": settings,
            "orgs": orgs,
            "projects": projects,
            "users": users,
            "sessions": sessions,
            "analysis_a": analysis_a["id"],
            "invite_a_id": invite_a["id"],
            "invite_a_token": invite_a["invitation_url"].split("#token=")[1],
        }


def test_foreign_ids_are_indistinguishable_from_nonexistent_ids(two_workspaces):
    app = two_workspaces["app"]
    org_a = two_workspaces["orgs"]["A"]
    proj_a = two_workspaces["projects"]["A"]
    ana_a = two_workspaces["analysis_a"]
    inv_a = two_workspaces["invite_a_id"]
    admin_a = two_workspaces["users"]["A:admin"]

    route_pairs = [
        ("GET", f"/api/organizations/{org_a}/usage", f"/api/organizations/{GHOST}/usage"),
        (
            "GET",
            f"/api/organizations/{org_a}/usage/history",
            f"/api/organizations/{GHOST}/usage/history",
        ),
        (
            "GET",
            f"/api/organizations/{org_a}/plan-history",
            f"/api/organizations/{GHOST}/plan-history",
        ),
        ("GET", f"/api/organizations/{org_a}/overview", f"/api/organizations/{GHOST}/overview"),
        ("GET", f"/api/organizations/{org_a}/billing", f"/api/organizations/{GHOST}/billing"),
        ("GET", f"/api/organizations/{org_a}/policy", f"/api/organizations/{GHOST}/policy"),
        ("GET", f"/api/organizations/{org_a}/members", f"/api/organizations/{GHOST}/members"),
        (
            "GET",
            f"/api/organizations/{org_a}/invitations",
            f"/api/organizations/{GHOST}/invitations",
        ),
        ("GET", f"/api/organizations/{org_a}/audit", f"/api/organizations/{GHOST}/audit"),
        ("DELETE", f"/api/organizations/{org_a}", f"/api/organizations/{GHOST}"),
        (
            "DELETE",
            f"/api/organizations/{org_a}/members/{admin_a}",
            f"/api/organizations/{GHOST}/members/{GHOST}",
        ),
        (
            "DELETE",
            f"/api/organizations/{org_a}/invitations/{inv_a}",
            f"/api/organizations/{GHOST}/invitations/{GHOST}",
        ),
        ("GET", f"/api/projects/{proj_a}", f"/api/projects/{GHOST}"),
        ("GET", f"/api/projects/{proj_a}/policy", f"/api/projects/{GHOST}/policy"),
        ("GET", f"/api/projects/{proj_a}/analyses", f"/api/projects/{GHOST}/analyses"),
        (
            "GET",
            f"/api/projects/{proj_a}/github",
            f"/api/projects/{GHOST}/github",
        ),
        (
            "GET",
            f"/api/projects/{proj_a}/github/health",
            f"/api/projects/{GHOST}/github/health",
        ),
        ("GET", f"/api/analyses/{ana_a}", f"/api/analyses/{GHOST}"),
        ("GET", f"/api/analyses/{ana_a}/findings", f"/api/analyses/{GHOST}/findings"),
        ("GET", f"/api/analyses/{ana_a}/paths", f"/api/analyses/{GHOST}/paths"),
        ("GET", f"/api/analyses/{ana_a}/artifacts", f"/api/analyses/{GHOST}/artifacts"),
        ("GET", f"/api/analyses/{ana_a}/feedback", f"/api/analyses/{GHOST}/feedback"),
        ("DELETE", f"/api/analyses/{ana_a}", f"/api/analyses/{GHOST}"),
        (
            "GET",
            f"/api/analyses/{ana_a}/report?format=web",
            f"/api/analyses/{GHOST}/report?format=web",
        ),
        (
            "GET",
            f"/api/analyses/{ana_a}/report?format=json",
            f"/api/analyses/{GHOST}/report?format=json",
        ),
        (
            "GET",
            f"/api/analyses/{ana_a}/report?format=markdown",
            f"/api/analyses/{GHOST}/report?format=markdown",
        ),
        (
            "GET",
            f"/api/analyses/{ana_a}/report?format=sarif",
            f"/api/analyses/{GHOST}/report?format=sarif",
        ),
    ]

    owner_b = _make_client(app, two_workspaces["sessions"]["B:owner"])
    for method, foreign_path, ghost_path in route_pairs:
        foreign = owner_b.request(method, foreign_path)
        ghost = owner_b.request(method, ghost_path)
        assert foreign.status_code == 404, (method, foreign_path, foreign.status_code)
        assert ghost.status_code == 404, (method, ghost_path, ghost.status_code)
        assert foreign.json() == ghost.json() == {"detail": "not_found"}, (
            method,
            foreign_path,
            foreign.json(),
            ghost.json(),
        )


def test_live_demotion_and_removal_revoke_access_immediately(two_workspaces):
    app = two_workspaces["app"]
    org_a = two_workspaces["orgs"]["A"]
    proj_a = two_workspaces["projects"]["A"]
    ana_a = two_workspaces["analysis_a"]
    admin_id = two_workspaces["users"]["A:admin"]

    owner_a = _make_client(app, two_workspaces["sessions"]["A:owner"])
    admin_a = _make_client(app, two_workspaces["sessions"]["A:admin"])
    assert admin_a.get(f"/api/organizations/{org_a}/members").status_code == 200

    # Owner demotes admin -> viewer while admin is signed in.
    demote = owner_a.patch(
        f"/api/organizations/{org_a}/members/{admin_id}", json={"role": "viewer"}
    )
    assert demote.status_code == 200

    # Next requests with the exact same session cookie immediately enforce viewer role.
    assert admin_a.get(f"/api/organizations/{org_a}/members").status_code == 403
    assert admin_a.patch(f"/api/organizations/{org_a}", json={"name": "Hijack"}).status_code == 403
    assert (
        admin_a.post("/api/projects", json={"organization_id": org_a, "name": "Nope"}).status_code
        == 403
    )
    assert admin_a.post("/api/analyses", json=_analysis_payload(proj_a)).status_code == 403
    assert admin_a.get(f"/api/projects/{proj_a}").status_code == 200

    # Owner removes the member while still signed in.
    remove = owner_a.delete(f"/api/organizations/{org_a}/members/{admin_id}")
    assert remove.status_code == 204

    # Next requests with the exact same session cookie immediately lose workspace access.
    assert admin_a.get(f"/api/projects/{proj_a}").status_code == 404
    assert admin_a.get(f"/api/analyses/{ana_a}").status_code == 404
    assert admin_a.get(f"/api/organizations/{org_a}/overview").status_code == 404
    me = admin_a.get("/api/me")
    assert me.status_code == 200
    assert all(org["id"] != org_a for org in me.json()["organizations"])


def test_invitation_after_workspace_deleted_is_unavailable(two_workspaces):
    app = two_workspaces["app"]
    settings = two_workspaces["settings"]
    owner_id, owner_sess = _create_user_session(
        app,
        settings,
        subject=f"del-owner-{uuid.uuid4()}",
        name="Del Owner",
        email="del-owner@example.test",
    )
    _, invitee_sess = _create_user_session(
        app,
        settings,
        subject=f"del-invitee-{uuid.uuid4()}",
        name="Del Invitee",
        email="del-invitee@example.test",
    )
    with app.state.db.session(write=True) as db:
        org = Organization(name="Ephemeral Org", plan="team")
        db.add(org)
        db.flush()
        db.add(Membership(user_id=owner_id, organization_id=org.id, role="owner"))
        org_id = org.id

    owner = _make_client(app, owner_sess)
    invitee = _make_client(app, invitee_sess)
    created = owner.post(
        f"/api/organizations/{org_id}/invitations",
        json={"email": "del-invitee@example.test", "role": "developer"},
    )
    assert created.status_code == 201
    token = created.json()["invitation_url"].split("#token=")[1]

    deleted = owner.delete(f"/api/organizations/{org_id}")
    assert deleted.status_code == 204

    after_delete = invitee.post("/api/invitations/accept", json={"token": token})
    nonexistent = invitee.post("/api/invitations/accept", json={"token": secrets.token_urlsafe(32)})
    assert after_delete.status_code == 404
    assert nonexistent.status_code == 404
    assert after_delete.json() == nonexistent.json() == {"detail": "invitation_unavailable"}


def test_invitation_signed_out_does_not_consume_and_existing_member_rejected(two_workspaces):
    app = two_workspaces["app"]
    settings = two_workspaces["settings"]
    org_a = two_workspaces["orgs"]["A"]
    token = two_workspaces["invite_a_token"]

    # Signed-out attempt is refused and does not consume the token.
    anon = _make_client(app, None)
    signed_out = anon.post("/api/invitations/accept", json={"token": token})
    assert signed_out.status_code in (401, 403)

    # Seed an invitation whose email matches an existing viewer in Workspace A.
    existing_tok = secrets.token_urlsafe(32)
    with app.state.db.session(write=True) as db:
        db.add(
            Invitation(
                organization_id=org_a,
                email="a-viewer@example.test",
                role="admin",
                token_hash=token_hash(existing_tok),
                created_by=two_workspaces["users"]["A:owner"],
                expires_at=time.time() + 3600,
            )
        )

    viewer_a = _make_client(app, two_workspaces["sessions"]["A:viewer"])
    existing_resp = viewer_a.post("/api/invitations/accept", json={"token": existing_tok})
    assert existing_resp.status_code == 404
    assert existing_resp.json() == {"detail": "invitation_unavailable"}
    # Role must remain viewer, not elevated to admin.
    me = viewer_a.get("/api/me").json()
    assert next(o["role"] for o in me["organizations"] if o["id"] == org_a) == "viewer"

    # The original unconsumed token still works for its intended verified recipient.
    _, invitee_sess = _create_user_session(
        app,
        settings,
        subject=f"pending-invitee-{uuid.uuid4()}",
        name="Pending Invitee",
        email="pending-invitee@example.test",
    )
    invitee = _make_client(app, invitee_sess)
    accepted = invitee.post("/api/invitations/accept", json={"token": token})
    assert accepted.status_code == 200
    assert accepted.json() == {"organization_id": org_a, "role": "developer"}
    joined = invitee.get("/api/me").json()["organizations"]
    assert [(o["id"], o["role"]) for o in joined if o["id"] == org_a] == [(org_a, "developer")]
    # It is used up now.
    assert invitee.post("/api/invitations/accept", json={"token": token}).status_code == 404


def test_sign_out_invalidates_replayed_cookie_and_sets_no_store(two_workspaces):
    app = two_workspaces["app"]
    org_a = two_workspaces["orgs"]["A"]
    org_b = two_workspaces["orgs"]["B"]
    cookie_a, csrf_a = two_workspaces["sessions"]["A:owner"]

    owner_a = _make_client(app, (cookie_a, csrf_a))
    owner_b = _make_client(app, two_workspaces["sessions"]["B:owner"])
    before = owner_a.get(f"/api/organizations/{org_a}/overview")
    assert before.status_code == 200
    assert before.headers["cache-control"] == "no-store"

    logout = owner_a.post("/api/auth/logout")
    assert logout.status_code == 200
    assert logout.headers["cache-control"] == "no-store"

    # Replaying A's old session cookie fails immediately.
    replayed_a = _make_client(app, (cookie_a, csrf_a))
    assert replayed_a.get(f"/api/organizations/{org_a}/overview").status_code == 401
    me = replayed_a.get("/api/me")
    assert me.status_code == 200
    assert me.headers["cache-control"] == "no-store"
    assert me.json()["authenticated"] is False

    # B's independent session is unaffected.
    assert owner_b.get(f"/api/organizations/{org_b}/overview").status_code == 200
