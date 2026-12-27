"""The workspace overview counts saved analyses only, and only the caller's own."""

import time

import pytest

from blastradius.security.decision import Decision
from blastradius.server.models import Analysis, Membership, Organization, Project
from test_server import (  # noqa: F401
    app,
    client,
    demo_results,
    login,
    project,
    settings,
    submit,
    terminal,
)

DAY = 86_400


def overview(client, organization, days=30):  # noqa: F811
    return client.get(f"/api/organizations/{organization}/overview?days={days}")


def add(app, organization, project_id, user, **values):  # noqa: F811
    with app.state.db.session(write=True) as session:
        row = Analysis(**({"project_id": project_id, "organization_id": organization, "created_by": user,
                           "base_label": "main", "candidate_label": "change", "status": "succeeded"} | values))
        session.add(row)
        session.flush()
        return row.id


@pytest.fixture
def workspace(app, client):  # noqa: F811
    me = login(client)
    return me["organizations"][0]["id"], me["user"]["id"], project(client, me)["id"]


def test_an_empty_workspace_has_zero_counts(client, workspace):  # noqa: F811
    organization, _, project_id = workspace
    body = overview(client, organization).json()
    assert set(body["totals"].values()) == {0}
    assert body["recent"] == [] and body["project_total"] == 1
    assert body["projects"] == [{"id": project_id, "name": "Infrastructure", "archived": False,
                                 "repository": None, "checks": 0, "latest": None}]


def test_a_real_check_is_counted_with_its_verified_fix(client, workspace):  # noqa: F811
    organization, _, project_id = workspace
    job = terminal(client, submit(client, project_id).json()["id"])
    assert job["result"]["remediation"]["verification"]["status"] == "verified"
    body = overview(client, organization).json()
    assert body["totals"] == {
        "checks": 1, "blocked": 1, "review": 0, "safe": 0, "failed": 0, "running": 0,
        "paths_added": 1, "paths_removed": 0, "verified_fixes": 1}
    assert body["projects"][0]["latest"]["id"] == job["id"] == body["recent"][0]["id"]
    assert "result" not in body["recent"][0]


def test_counts_window_and_latest_check(app, client, workspace):  # noqa: F811
    organization, user, project_id = workspace
    now = time.time()
    values = [
        (1, {"decision": Decision.SAFE, "critical_paths_removed": 2}),
        (2, {"decision": Decision.REVIEW}),
        (3, {"decision": Decision.BLOCK, "critical_paths_added": 1}),
        (4, {"status": "failed", "error": "invalid_input"}),
        (5, {"status": "queued"}),
        (31 * 24, {"decision": Decision.BLOCK, "critical_paths_added": 9}),  # past retention
    ]
    ids = [add(app, organization, project_id, user, created_at=now - age * 3600, **extra) for age, extra in values]
    body = overview(client, organization, 90).json()
    assert body["days"] == 30  # the free plan keeps 30 days, so 90 cannot be shown
    assert body["totals"] == {
        "checks": 5, "blocked": 1, "review": 1, "safe": 1, "failed": 1, "running": 1,
        "paths_added": 1, "paths_removed": 2, "verified_fixes": 0}
    assert [row["id"] for row in body["recent"]] == ids[:5]
    assert body["projects"][0]["checks"] == 5
    assert body["projects"][0]["latest"]["decision"] == "SAFE TO MERGE"


def test_long_retention_allows_a_longer_window(app, client, workspace):  # noqa: F811
    organization, user, project_id = workspace
    with app.state.db.session(write=True) as session:
        session.get(Organization, organization).plan = "team"
    add(app, organization, project_id, user, created_at=time.time() - 40 * DAY, decision=Decision.SAFE)
    assert overview(client, organization, 30).json()["totals"]["checks"] == 0
    assert overview(client, organization, 90).json()["totals"]["checks"] == 1
    assert overview(client, organization, 0).status_code == 422


def test_other_workspaces_are_neither_readable_nor_counted(app, client, workspace):  # noqa: F811
    organization, user, project_id = workspace
    with app.state.db.session(write=True) as session:
        other = Organization(name="Other")
        session.add(other)
        session.flush()
        hidden = Project(organization_id=other.id, name="Hidden")
        session.add(hidden)
        session.flush()
        other_id, hidden_id = other.id, hidden.id
    add(app, other_id, hidden_id, user, decision=Decision.BLOCK)
    assert overview(client, other_id).status_code == 404
    body = overview(client, organization).json()
    assert body["totals"]["checks"] == 0 and body["project_total"] == 1
    with app.state.db.session(write=True) as session:
        session.add(Membership(user_id=user, organization_id=other_id, role="viewer"))
    assert overview(client, other_id).json()["totals"]["blocked"] == 1


def test_signed_out_visitors_get_nothing(client):  # noqa: F811
    assert overview(client, "any").status_code == 401


def test_active_projects_come_first_and_the_list_is_bounded(app, client, workspace):  # noqa: F811
    organization, user, project_id = workspace
    with app.state.db.session(write=True) as session:
        rows = [Project(organization_id=organization, name=f"p{i:02}") for i in range(55)]
        rows[0].archived_at = time.time()
        session.add_all(rows)
        session.flush()
        archived, busy = rows[0].id, rows[30].id
    add(app, organization, archived, user, decision=Decision.BLOCK)
    add(app, organization, busy, user, decision=Decision.REVIEW)
    body = overview(client, organization).json()
    assert body["project_total"] == 56 and len(body["projects"]) == 50
    assert body["projects"][0]["id"] == busy
    assert archived not in [row["id"] for row in body["projects"]]


def test_the_latest_list_is_short(app, client, workspace):  # noqa: F811
    organization, user, project_id = workspace
    for _ in range(9):
        add(app, organization, project_id, user, decision=Decision.SAFE)
    body = overview(client, organization).json()
    assert len(body["recent"]) == 6 and body["totals"]["safe"] == 9
