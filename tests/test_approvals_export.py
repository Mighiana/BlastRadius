from __future__ import annotations

import csv
import io
import time

import pytest
import test_server
from fastapi.testclient import TestClient
from sqlalchemy import event
from test_approvals import BLOCK, REVIEW, finished, member, owner
from test_beta_api import bootstrap
from test_server import identity_client

from blastradius.server.approvals import ACTION
from blastradius.server.approvals_export import COLUMNS, EXPORT_LIMIT
from blastradius.server.approvals_export import _cell
from blastradius.server.models import Analysis, AuditEvent, Organization, Project, User

backend_client = test_server.backend_client
demo_results = test_server.demo_results
migration_database = test_server.migration_database
settings = test_server.settings


def team(backend_client, plan="team"):
    client, app, me = owner(backend_client)
    org_id = me["organizations"][0]["id"]
    with app.state.db.session(write=True) as session:
        session.get(Organization, org_id).plan = plan
    return client, app, me, f"/api/organizations/{org_id}/approvals"


def approve(client, analysis_id, reason="Looked."):
    answer = client.post(f"/api/analyses/{analysis_id}/approvals", json={"reason": reason})
    assert answer.status_code == 201
    return answer.json()["approval"]


def table(response):
    assert response.content.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(io.StringIO(response.content.decode("utf-8-sig"), newline="")))
    assert tuple(rows[0]) == COLUMNS
    return [dict(zip(COLUMNS, row, strict=True)) for row in rows[1:]]


def move(app, approval_id, when):
    with app.state.db.session(write=True) as session:
        session.get(AuditEvent, approval_id).created_at = when


def test_json_and_csv_hold_the_same_record(backend_client):
    client, app, me, path = team(backend_client)
    analysis_id = finished(app, me, BLOCK)
    approval = approve(client, analysis_id, 'Agreed, with ops; "quoted"')
    with app.state.db.session() as session:
        project_id = session.get(Analysis, analysis_id).project_id
    link = f"{app.state.settings.public_url.rstrip('/')}/dashboard?organization={me['organizations'][0]['id']}&project={project_id}&analysis={analysis_id}"
    answer = client.get(path)
    assert answer.status_code == 200
    assert answer.json() == {
        "approvals": [
            {
                **approval,
                "project": {"id": project_id, "name": "Synthetic project"},
                "link": link,
            }
        ],
        "total": 1,
        "limit": 50,
        "offset": 0,
    }
    download = client.get(path, params={"format": "csv"})
    assert download.status_code == 200
    assert download.headers["content-type"] == "text/csv; charset=utf-8"
    assert download.headers["content-disposition"] == 'attachment; filename="approvals.csv"'
    assert download.headers["x-total-count"] == "1"
    (row,) = table(download)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(approval["created_at"]))
    assert row == {
        "time": stamp,
        "person": me["user"]["name"],
        "person_id": me["user"]["id"],
        "project": "Synthetic project",
        "project_id": project_id,
        "result": BLOCK,
        "commit": "c" * 40,
        "reason": 'Agreed, with ops; "quoted"',
        "link": link,
        "analysis_id": analysis_id,
        "approval_id": approval["id"],
    }


@pytest.mark.parametrize(
    "reason",
    ["=1+1", "+1", "-2+3", "@SUM(A1)", '=HYPERLINK("http://x.example","y")', "=cmd|' /C calc'!A0"],
)
def test_a_spreadsheet_never_gets_a_formula(backend_client, reason):
    client, app, me, path = team(backend_client)
    analysis_id = finished(app, me)
    approve(client, analysis_id, reason)
    with app.state.db.session(write=True) as session:
        job = session.get(Analysis, analysis_id)
        session.get(Project, job.project_id).name = "=2*2"
        session.get(User, me["user"]["id"]).name = "@me"
        # Written past the API: older or foreign rows must be harmless too.
        (row,) = session.query(AuditEvent).filter(AuditEvent.action == ACTION).all()
        row.details = {**row.details, "decision": "\t=1", "candidate_sha": "\r=1"}
    (row,) = table(client.get(path, params={"format": "csv"}))
    assert row["reason"] == "'" + reason
    assert (row["project"], row["person"]) == ("'=2*2", "'@me")
    assert (row["result"], row["commit"]) == ("'\t=1", "'\r=1")
    for value in row.values():
        assert not value.startswith(("=", "+", "-", "@", "\t", "\r"))
    # JSON is data, not a spreadsheet: unchanged.
    assert client.get(path).json()["approvals"][0]["reason"] == reason


def test_commas_quotes_and_other_scripts_stay_one_cell(backend_client):
    client, app, me, path = team(backend_client)
    reason = 'a, "b"; \u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \U0001f44d'
    approve(client, finished(app, me), reason)
    (row,) = table(client.get(path, params={"format": "csv"}))
    assert row["reason"] == reason


@pytest.mark.parametrize("role,code", [("admin", 200), ("developer", 403), ("viewer", 403)])
def test_roles_as_the_audit_list(backend_client, role, code):
    client, app, me, path = team(backend_client)
    approve(client, finished(app, me))
    other, _ = member(app, me, role)
    for form in ("json", "csv"):
        answer = other.get(path, params={"format": form})
        assert answer.status_code == code
        assert answer.status_code == other.get(path.replace("/approvals", "/audit")).status_code
        if code == 403:
            assert "Looked." not in answer.text


@pytest.mark.parametrize("plan", ["free", "pro"])
def test_the_plan_rule_is_the_audit_lists(backend_client, plan):
    client, app, me, path = team(backend_client, plan)
    approve(client, finished(app, me))
    audit = client.get(path.replace("/approvals", "/audit"))
    for form in ("json", "csv"):
        answer = client.get(path, params={"format": form})
        assert answer.status_code == audit.status_code
        if audit.status_code == 402:
            assert answer.json()["detail"] == "audit_not_entitled"
            assert "Looked." not in answer.text
    assert audit.status_code == 402 or plan != "free"


def test_another_workspace_and_no_sign_in(backend_client):
    client, app, me, path = team(backend_client)
    approve(client, finished(app, me), "Ours only.")
    stranger, _ = identity_client(app, email="stranger@example.test")
    bootstrap(stranger)
    own = stranger.post("/api/organizations", json={"name": "Other workspace"}).json()
    with app.state.db.session(write=True) as session:
        session.get(Organization, own["id"]).plan = "team"
    for form in ("json", "csv"):
        assert stranger.get(path, params={"format": form}).status_code == 404
        assert TestClient(app).get(path, params={"format": form}).status_code == 401
    mine = stranger.get(f"/api/organizations/{own['id']}/approvals")
    assert mine.json() == {"approvals": [], "total": 0, "limit": 50, "offset": 0}
    assert table(stranger.get(f"/api/organizations/{own['id']}/approvals?format=csv")) == []
    assert stranger.get("/api/organizations/unknown/approvals").status_code == 404


def test_time_range_order_and_paging(backend_client):
    client, app, me, path = team(backend_client)
    ids = []
    for index in range(5):
        approval = approve(client, finished(app, me), f"Reason {index}")
        move(app, approval["id"], 1000.0 + index)
        ids.append(approval["id"])
    move(app, ids[4], 1003.0)  # same moment as the fourth: the order must still be fixed

    def got(**params):
        answer = client.get(path, params=params)
        assert answer.status_code == 200
        return [a["id"] for a in answer.json()["approvals"]], answer.json()["total"]

    everything, total = got()
    assert total == 5 and everything[:3] == ids[:3] and set(everything[3:]) == set(ids[3:])
    assert got(since=1001) == (everything[1:], 4)
    assert got(until=1001) == (everything[:1], 1)
    assert got(since=1001, until=1003) == (everything[1:3], 2)
    assert got(since=1003, until=1003) == ([], 0)
    assert got(since=2000) == ([], 0)
    pages = [got(limit=2, offset=offset) for offset in (0, 2, 4, 6)]
    assert [total for _, total in pages] == [5, 5, 5, 5]
    assert [i for page, _ in pages for i in page] == everything
    counted = client.get(path, params={"limit": 2, "offset": 2, "since": 1001})
    assert counted.headers["x-total-count"] == "4" and counted.json()["total"] == 4
    assert counted.headers["cache-control"] == "no-store"
    assert client.get(path, params={"since": 2000}).headers["x-total-count"] == "0"
    download = client.get(path, params={"format": "csv", "limit": 2, "offset": 2, "since": 1001})
    assert [row["approval_id"] for row in table(download)] == everything[3:5]
    assert download.headers["x-total-count"] == "4"


@pytest.mark.parametrize("format", ["json", "csv"])
def test_an_approval_added_between_two_pages_moves_nothing(backend_client, format):
    client, app, me, path = team(backend_client)
    for index in range(4):
        move(app, approve(client, finished(app, me), f"Reason {index}")["id"], 1000.0)

    def page(**params):
        answer = client.get(path, params={"limit": 2, "format": format, **params})
        assert answer.status_code == 200
        rows = table(answer) if format == "csv" else answer.json()["approvals"]
        return [row["approval_id" if format == "csv" else "id"] for row in rows], answer.headers

    everything = [a["id"] for a in client.get(path).json()["approvals"]]
    first, headers = page()
    assert first == everything[:2] and headers["x-next-after"] == first[-1]
    while True:   # one that sorts before the end of the first page
        late = approve(client, finished(app, me), "Added in between")["id"]
        move(app, late, 1000.0)
        if late < first[-1]:
            break
        move(app, late, 3000.0)
    second, headers = page(after=first[-1])
    assert second == everything[2:] and late not in second
    rest = []
    while "x-next-after" in headers:
        more, headers = page(after=headers["x-next-after"])
        rest += more
    assert not set(rest) & set(everything)


def test_a_page_starts_only_after_an_approval_of_this_workspace(backend_client):
    client, app, me, path = team(backend_client)
    approve(client, finished(app, me), "A reason")
    with app.state.db.session() as session:
        other = AuditEvent(organization_id=me["organizations"][0]["id"], actor="x", action="project.created", target_id="x")
        session.add(other)
        session.flush()
        other_id = other.id
    for after in (other_id, "nobody"):
        answer = client.get(path, params={"after": after})
        assert answer.status_code == 422 and answer.json()["detail"] == "invalid_after"


@pytest.mark.parametrize(
    "params",
    [
        {"after": ""},
        {"after": "x" * 37},
        {"format": "xlsx"},
        {"format": "CSV"},
        {"limit": 0},
        {"limit": EXPORT_LIMIT + 1},
        {"limit": "all"},
        {"offset": -1},
        {"since": "yesterday"},
        {"since": -1},
        {"since": "nan"},
        {"until": "inf"},
        {"since": 2000, "until": 1000},
    ],
    ids=lambda params: "-".join(f"{k}={v}" for k, v in params.items()),
)
def test_wrong_parameters(backend_client, params):
    client, app, me, path = team(backend_client)
    assert client.get(path, params=params).status_code == 422
    assert client.get(path, params={"limit": EXPORT_LIMIT}).status_code == 200


def test_people_projects_and_analyses_that_are_gone(backend_client):
    client, app, me, path = team(backend_client)
    kept, expired, deleted = (finished(app, me) for _ in range(3))
    admin, admin_id = member(app, me, "admin")
    approve(admin, kept, "Kept.")
    approve(client, expired, "Expired.")
    approve(client, deleted, "Deleted.")
    with app.state.db.session(write=True) as session:
        projects = {a: session.get(Analysis, a).project_id for a in (kept, expired, deleted)}
        session.get(Analysis, expired).created_at = time.time() - 400 * 86400
        session.delete(session.get(User, admin_id))
    assert client.delete(f"/api/analyses/{deleted}").status_code == 204
    by_reason = {a["reason"]: a for a in client.get(path).json()["approvals"]}
    assert by_reason["Kept."]["approved_by"] == {"id": admin_id, "name": None}
    assert by_reason["Kept."]["link"].endswith(f"analysis={kept}")
    for reason, analysis_id in (("Expired.", expired), ("Deleted.", deleted)):
        record = by_reason[reason]
        assert record["link"] is None and record["analysis_id"] == analysis_id
        assert record["project"] == {"id": projects[analysis_id], "name": "Synthetic project"}
    rows = {row["reason"]: row for row in table(client.get(path, params={"format": "csv"}))}
    assert (rows["Kept."]["person"], rows["Kept."]["person_id"]) == ("", admin_id)
    assert rows["Deleted."]["link"] == "" and rows["Deleted."]["project"] == "Synthetic project"
    # A deleted project keeps its id in the record and loses its name.
    with app.state.db.session(write=True) as session:
        session.delete(session.get(Project, projects[deleted]))
    by_reason = {a["reason"]: a for a in client.get(path).json()["approvals"]}
    assert by_reason["Deleted."]["project"] == {"id": projects[deleted], "name": None}
    # A record from before the project was stored with it, whose analysis is gone.
    with app.state.db.session(write=True) as session:
        row = session.query(AuditEvent).filter(AuditEvent.target_id == deleted).one()
        row.details = {k: v for k, v in row.details.items() if k != "project_id"}
    by_reason = {a["reason"]: a for a in client.get(path).json()["approvals"]}
    assert by_reason["Deleted."]["project"] is None


def test_only_approvals_and_a_bounded_number_of_reads(backend_client):
    client, app, me, path = team(backend_client)
    for index in range(6):
        approve(client, finished(app, me, REVIEW), f"Reason {index}")
    assert client.patch(
        f"/api/organizations/{me['organizations'][0]['id']}", json={"name": "Renamed"}
    ).status_code in (200, 204)
    statements = []

    def seen(conn, cursor, statement, parameters, context, executemany):
        if any(name in statement for name in ("audit_events", "analyses", "projects", "users")):
            statements.append(statement)

    engine = app.state.db.engine
    event.listen(engine, "before_cursor_execute", seen)
    try:
        answer = client.get(path)
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert answer.json()["total"] == 6 and len(answer.json()["approvals"]) == 6
    counted = [s for s in statements if "audit_events" in s or " IN " in s.upper()]
    assert len(counted) == 5  # count, page, people, analyses, projects: not one per record
    with app.state.db.session() as session:
        assert session.query(AuditEvent).count() > 6


@pytest.mark.parametrize("name", [" =1+1", "\n=1+1", " \t@SUM(A1)", "=1+1"])
def test_a_formula_behind_blanks_is_text_too(name):
    assert _cell(name) == "'" + name


def test_plain_text_is_not_changed():
    assert _cell("a = b, 1-2") == "a = b, 1-2"
