from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
import test_server
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select
from test_beta_api import bootstrap, seed_analysis
from test_server import identity_client, login

from blastradius.server.approvals import ACTION, APPROVAL_LIMIT, REASON_LIMIT
from blastradius.server.models import Analysis, AuditEvent, Membership, Project, User

backend_client = test_server.backend_client
demo_results = test_server.demo_results
migration_database = test_server.migration_database
settings = test_server.settings

REVIEW, BLOCK, SAFE = "REVIEW REQUIRED", "BLOCK CHANGE", "SAFE TO MERGE"


def finished(app, me, decision=REVIEW, status="succeeded"):
    analysis_id = seed_analysis(app, me, status)
    with app.state.db.session(write=True) as session:
        job = session.get(Analysis, analysis_id)
        job.decision, job.candidate_sha = decision, "c" * 40
    return analysis_id


def owner(backend_client):
    client, app = backend_client
    me = login(client)
    bootstrap(client)
    return client, app, me


def member(app, me, role):
    other, user_id = identity_client(
        app,
        email=f"{uuid.uuid4().hex}@example.test",
        org_id=me["organizations"][0]["id"],
        role=role,
    )
    bootstrap(other)
    return other, user_id


def stored(app, analysis_id):
    with app.state.db.session() as session:
        return list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == ACTION, AuditEvent.target_id == analysis_id
                )
            )
        )


def snapshot(app, analysis_id):
    with app.state.db.session() as session:
        job = session.get(Analysis, analysis_id)
        return {c.name: getattr(job, c.name) for c in Analysis.__table__.columns}


@pytest.mark.parametrize("decision", [REVIEW, BLOCK])
def test_an_owner_records_an_approval_and_nothing_else_changes(backend_client, decision):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me, decision)
    path = f"/api/analyses/{analysis_id}/approvals"
    before = snapshot(app, analysis_id)
    payload_before = client.get(f"/api/analyses/{analysis_id}").json()
    assert client.get(path).json() == {"approvals": []}
    started = time.time()
    created = client.post(path, json={"reason": "  Agreed with the network team.  "})
    assert created.status_code == 201
    approval = created.json()["approval"]
    assert approval == {
        "id": approval["id"],
        "analysis_id": analysis_id,
        "approved_by": {"id": me["user"]["id"], "name": me["user"]["name"]},
        "reason": "Agreed with the network team.",
        "decision": decision,
        "candidate_sha": "c" * 40,
        "created_at": approval["created_at"],
    }
    assert started <= approval["created_at"] <= time.time()
    assert client.get(path).json() == {"approvals": [approval]}
    assert snapshot(app, analysis_id) == before
    assert client.get(f"/api/analyses/{analysis_id}").json() == payload_before
    assert "approv" not in str(payload_before).lower()
    (row,) = stored(app, analysis_id)
    assert row.actor == me["user"]["id"] and row.organization_id == me["organizations"][0]["id"]
    assert row.details == {
        "reason": "Agreed with the network team.",
        "decision": decision,
        "candidate_sha": "c" * 40,
        "project_id": before["project_id"],
    }


@pytest.mark.parametrize("role,write", [("admin", 201), ("developer", 403), ("viewer", 403)])
def test_roles(backend_client, role, write):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    assert client.post(path, json={"reason": "Owner looked."}).status_code == 201
    other, user_id = member(app, me, role)
    response = other.post(path, json={"reason": "I looked too."})
    assert response.status_code == write
    if write == 403:
        assert response.json()["detail"] == "insufficient_role"
    approvals = other.get(path).json()["approvals"]
    assert [a["approved_by"]["id"] for a in approvals] == (
        [me["user"]["id"], user_id] if write == 201 else [me["user"]["id"]]
    )
    assert approvals[0]["reason"] == "Owner looked."
    assert len(stored(app, analysis_id)) == len(approvals)


def test_another_workspace_sees_and_writes_nothing(backend_client):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    assert client.post(path, json={"reason": "Ours."}).status_code == 201
    stranger, _ = identity_client(app, email="stranger@example.test")
    bootstrap(stranger)
    own = stranger.post("/api/organizations", json={"name": "Other workspace"})
    assert own.status_code in (200, 201)
    assert stranger.get(path).status_code == 404
    answer = stranger.post(path, json={"reason": "Not mine."})
    assert answer.status_code == 404 and answer.json()["detail"] == "not_found"
    assert len(stored(app, analysis_id)) == 1


def test_not_signed_in_wrong_origin_and_wrong_token(backend_client):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    body = {"reason": "Looked."}
    assert (
        client.post(path, json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    )
    assert client.post(path, json=body, headers={"X-CSRF-Token": "bad"}).status_code == 403
    anonymous = TestClient(app)
    assert anonymous.get(path).status_code == 401
    assert anonymous.post(path, json=body, headers={"Origin": "http://testserver"}).status_code in (
        401,
        403,
    )
    assert stored(app, analysis_id) == []


@pytest.mark.parametrize(
    "status,decision,detail",
    [
        ("queued", None, "analysis_not_finished"),
        ("running", None, "analysis_not_finished"),
        ("failed", None, "analysis_not_finished"),
        ("failed", REVIEW, "analysis_not_finished"),
        ("succeeded", SAFE, "nothing_to_approve"),
        ("succeeded", None, "nothing_to_approve"),
    ],
)
def test_only_a_finished_review_or_block_can_be_approved(backend_client, status, decision, detail):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me, decision, status)
    answer = client.post(f"/api/analyses/{analysis_id}/approvals", json={"reason": "Looked."})
    assert answer.status_code == 409 and answer.json()["detail"] == detail
    assert stored(app, analysis_id) == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"reason": ""},
        {"reason": "   "},
        {"reason": "a" * (REASON_LIMIT + 1)},
        {"reason": "line\nbreak"},
        {"reason": "tab\there"},
        {"reason": "bell\x07"},
        {"reason": "turned\u202eround"},
        {"reason": "isolate\u2066d"},
        {"reason": "right\u200fto left"},
        {"reason": "arabic\u061cmark"},
        {"reason": "\u200b"},
        {"reason": "\u200b \u2060\ufeff"},
        {"reason": "\u3164"},
        {"reason": "..."},
        {"reason": "line\u2028separator"},
        {"reason": "private\ue000use"},
        {"reason": 5},
        {"reason": None},
        {"reason": "ok", "decision": SAFE},
        {"reason": "ok", "actor": "someone"},
        {"reason": "ok", "created_at": 1},
    ],
    ids=lambda body: "-".join(sorted(body)) + f"-{len(str(body))}",
)
def test_the_reason_is_short_plain_text_and_nothing_else_is_accepted(backend_client, body):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    assert client.post(f"/api/analyses/{analysis_id}/approvals", json=body).status_code == 422
    assert stored(app, analysis_id) == []


def test_the_longest_reason_and_markup_are_kept_as_text(backend_client):
    client, app, me = owner(backend_client)
    one, two = finished(app, me), finished(app, me)
    assert (
        client.post(f"/api/analyses/{one}/approvals", json={"reason": "é" * REASON_LIMIT}).json()[
            "approval"
        ]["reason"]
        == "é" * REASON_LIMIT
    )
    for text in (
        "Vu\u00a0: d\u2019accord",
        "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
        "ok \U0001f44d\U0001f3fd",
    ):
        job = finished(app, me)
        answer = client.post(f"/api/analyses/{job}/approvals", json={"reason": text})
        assert answer.status_code == 201 and answer.json()["approval"]["reason"] == text
    markup = "<script>alert(1)</script> [x](javascript:1) {{7*7}}"
    answer = client.post(f"/api/analyses/{two}/approvals", json={"reason": markup})
    assert answer.headers["content-type"].startswith("application/json")
    assert answer.json()["approval"]["reason"] == markup


def test_the_same_person_again(backend_client):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    first = client.post(path, json={"reason": "Checked with ops."})
    again = client.post(path, json={"reason": "  Checked with ops. "})
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json() == first.json()
    other = client.post(path, json={"reason": "Another text."})
    assert other.status_code == 409 and other.json()["detail"] == "already_approved"
    (row,) = stored(app, analysis_id)
    assert row.details["reason"] == "Checked with ops."
    # The answer at the moment of the approval stays, also when the stored answer changes later.
    with app.state.db.session(write=True) as session:
        session.get(Analysis, analysis_id).decision = SAFE
    assert client.get(path).json()["approvals"][0]["decision"] == REVIEW
    assert client.post(path, json={"reason": "Checked with ops."}).status_code == 409


def test_simultaneous_requests_give_one_record_per_person(backend_client):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    admin, admin_id = member(app, me, "admin")

    def send(index):
        who = client if index % 2 else admin
        return index % 2, who.post(path, json={"reason": "Looked."})

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(send, range(8)))
    for odd in (0, 1):
        codes = sorted(r.status_code for o, r in results if o == odd)
        assert codes == [200, 200, 200, 201]
        assert len({r.json()["approval"]["id"] for o, r in results if o == odd}) == 1
    assert sorted(row.actor for row in stored(app, analysis_id)) == sorted(
        [me["user"]["id"], admin_id]
    )

    def differ(index):
        return client.post(path, json={"reason": f"Text {index}"})

    other = finished(app, me)
    path = f"/api/analyses/{other}/approvals"
    with ThreadPoolExecutor(max_workers=6) as pool:
        codes = sorted(r.status_code for r in pool.map(differ, range(6)))
    assert codes == [201, 409, 409, 409, 409, 409]
    assert len(stored(app, other)) == 1


def test_the_list_has_an_upper_limit_and_reads_once(backend_client, monkeypatch):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    monkeypatch.setattr("blastradius.server.approvals.APPROVAL_LIMIT", 3)
    assert APPROVAL_LIMIT == 20
    admins = [member(app, me, "admin")[0] for _ in range(3)]
    for admin in admins[:2]:
        assert admin.post(path, json={"reason": "Looked."}).status_code == 201
    assert client.post(path, json={"reason": "Looked."}).status_code == 201
    full = admins[2].post(path, json={"reason": "Looked."})
    assert full.status_code == 409 and full.json()["detail"] == "approval_limit_reached"
    assert client.post(path, json={"reason": "Looked."}).status_code == 200
    approvals = client.get(path).json()["approvals"]
    assert len(approvals) == 3 == len(stored(app, analysis_id))
    assert [a["created_at"] for a in approvals] == sorted(a["created_at"] for a in approvals)

    statements = []
    engine = app.state.db.engine

    def seen(conn, cursor, statement, parameters, context, executemany):
        if "audit_events" in statement:
            statements.append(statement)

    event.listen(engine, "before_cursor_execute", seen)
    try:
        assert len(client.get(path).json()["approvals"]) == 3
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert len(statements) == 1 and "users" in statements[0]


def test_a_person_who_is_gone_has_no_name(backend_client):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    admin, admin_id = member(app, me, "admin")
    assert admin.post(path, json={"reason": "Looked."}).json()["approval"]["approved_by"] == {
        "id": admin_id,
        "name": "Invited",
    }
    with app.state.db.session(write=True) as session:
        session.get(User, admin_id).name = "Renamed"
    assert client.get(path).json()["approvals"][0]["approved_by"]["name"] == "Renamed"
    with app.state.db.session(write=True) as session:
        session.delete(session.get(User, admin_id))
    (approval,) = client.get(path).json()["approvals"]
    assert approval["approved_by"] == {"id": admin_id, "name": None}
    assert approval["reason"] == "Looked."
    assert "Invited" not in str(stored(app, analysis_id)[0].details)


def test_unknown_expired_and_deleted_analysis(backend_client):
    client, app, me = owner(backend_client)
    missing = f"/api/analyses/{uuid.uuid4()}/approvals"
    assert client.get(missing).status_code == 404
    assert client.post(missing, json={"reason": "Looked."}).status_code == 404
    analysis_id = finished(app, me)
    path = f"/api/analyses/{analysis_id}/approvals"
    assert client.post(path, json={"reason": "Looked."}).status_code == 201
    with app.state.db.session(write=True) as session:
        session.get(Analysis, analysis_id).created_at = time.time() - 31 * 86400
    assert client.get(path).status_code == 404
    assert client.post(path, json={"reason": "Looked."}).status_code == 404
    with app.state.db.session(write=True) as session:
        session.get(Analysis, analysis_id).created_at = time.time()
    assert client.delete(f"/api/analyses/{analysis_id}").status_code == 204
    assert client.get(path).status_code == 404
    assert client.post(path, json={"reason": "Looked."}).status_code == 404
    # The record outlives the analysis.
    (row,) = stored(app, analysis_id)
    assert row.details["reason"] == "Looked." and row.organization_id


def test_deleting_the_workspace_removes_the_reasons_and_only_those(backend_client):
    client, app, me = owner(backend_client)
    analysis_id = finished(app, me)
    assert (
        client.post(
            f"/api/analyses/{analysis_id}/approvals", json={"reason": "Private words."}
        ).status_code
        == 201
    )
    second = client.post("/api/organizations", json={"name": "Second workspace"}).json()
    with app.state.db.session(write=True) as session:
        proj = Project(organization_id=second["id"], name="Other")
        session.add(proj)
        session.flush()
        job = Analysis(
            organization_id=second["id"],
            project_id=proj.id,
            created_by=me["user"]["id"],
            base_label="b",
            candidate_label="c",
            status="succeeded",
            decision=BLOCK,
        )
        session.add(job)
        session.flush()
        kept_id = job.id
    assert (
        client.post(f"/api/analyses/{kept_id}/approvals", json={"reason": "Stays."}).status_code
        == 201
    )
    org_id = me["organizations"][0]["id"]
    assert client.delete(f"/api/organizations/{org_id}").status_code == 204
    (row,) = stored(app, analysis_id)
    assert row.organization_id is None
    assert set(row.details) == {"decision", "candidate_sha", "project_id"}
    assert (row.details["decision"], row.details["candidate_sha"]) == (REVIEW, "c" * 40)
    (kept,) = stored(app, kept_id)
    assert kept.details["reason"] == "Stays." and kept.organization_id == second["id"]
    with app.state.db.session() as session:
        texts = session.scalar(
            select(func.count()).select_from(AuditEvent).where(AuditEvent.action == ACTION)
        )
        assert texts == 2
        assert session.get(Membership, (me["user"]["id"], org_id)) is None
