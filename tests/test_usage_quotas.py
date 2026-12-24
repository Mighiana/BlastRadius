from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone

import pytest
import test_beta_api
import test_server
from fastapi import HTTPException
from sqlalchemy import select

from blastradius.server import quotas
from blastradius.server.admin import assign_plan
from blastradius.server.admin import main as admin_main
from blastradius.server.config import Settings
from blastradius.server.events import terminal_events
from blastradius.server.failures import FailureCode
from blastradius.server.models import Analysis, AnalysisStatus, AuditEvent, Usage
from blastradius.server.schemas import EnterpriseLimits
from blastradius.server.quotas import lock_org, quota, refund_interrupted, resets_at
from test_beta_api import seed_analysis
from test_server import identity_client, login, project, submit

backend_client = test_server.backend_client
operator_client = test_beta_api.operator_client
demo_results = test_server.demo_results
migration_database = test_server.migration_database
settings = test_server.settings


def limits(**values):
    return EnterpriseLimits(
        **{"projects": 2, "analyses_per_month": 3, "retention_days": 30, "members": 3, **values}
    )


def utc(*parts):
    return datetime(*parts, tzinfo=timezone.utc).timestamp()


@pytest.mark.parametrize(
    ("period", "expected"),
    [("2026-12", utc(2027, 1, 1)), ("2027-01", utc(2027, 2, 1)), ("2028-02", utc(2028, 3, 1))],
)
def test_reset_time_is_the_start_of_the_next_utc_month(period, expected):
    assert resets_at(period) == expected


def test_usage_reports_remaining_quota_and_reset_time(backend_client):
    client, app = backend_client
    me = login(client)
    org_id = me["organizations"][0]["id"]
    assign_plan(app.state.db, org_id, "enterprise", limits())
    proj = project(client, me)
    assert submit(client, proj["id"]).status_code == 202
    assert (
        client.post(
            f"/api/organizations/{org_id}/invitations", json={"email": "a@example.test"}
        ).status_code
        == 201
    )
    usage = client.get(f"/api/organizations/{org_id}/usage").json()
    # A pending invitation holds a seat, as in the enforcement itself.
    assert usage["remaining"] == {"analyses_per_month": 2, "projects": 1, "members": 1}
    assert usage["resets_at"] == resets_at(usage["period"])
    assert (
        client.get("/api/me").json()["organizations"][0]["usage"]["remaining"]
        == (usage["remaining"])
    )
    # A downgrade below current use shows zero, never a negative number.
    assign_plan(app.state.db, org_id, "enterprise", limits(projects=1, analyses_per_month=1))
    assign_plan(app.state.db, org_id, "free")
    remaining = client.get(f"/api/organizations/{org_id}/usage").json()["remaining"]
    assert remaining["members"] == 0 and min(remaining.values()) == 0


def test_a_new_month_starts_at_zero_and_keeps_the_old_month(backend_client, monkeypatch):
    client, app = backend_client
    me = login(client)
    org_id = me["organizations"][0]["id"]
    assign_plan(app.state.db, org_id, "enterprise", limits(analyses_per_month=1))
    proj = project(client, me)
    monkeypatch.setattr(quotas, "period", lambda: "2026-12")
    assert submit(client, proj["id"]).status_code == 202
    assert submit(client, proj["id"]).status_code == 402
    monkeypatch.setattr(quotas, "period", lambda: "2027-01")
    usage = client.get(f"/api/organizations/{org_id}/usage").json()
    assert (usage["analyses"], usage["remaining"]["analyses_per_month"]) == (0, 1)
    assert submit(client, proj["id"]).status_code == 202
    history = client.get(f"/api/organizations/{org_id}/usage/history").json()
    assert history == {
        "months": [
            {"period": "2027-01", "analyses": 1, "exports": 0},
            {"period": "2026-12", "analyses": 1, "exports": 0},
        ]
    }
    one = client.get(f"/api/organizations/{org_id}/usage/history?months=1").json()
    assert [month["period"] for month in one["months"]] == ["2027-01"]
    for invalid in ("0", "37", "x"):
        url = f"/api/organizations/{org_id}/usage/history?months={invalid}"
        assert client.get(url).status_code == 422


def test_plan_history_is_visible_on_every_plan_and_only_to_managers(backend_client):
    client, app = backend_client
    me = login(client)
    org_id = me["organizations"][0]["id"]
    url = f"/api/organizations/{org_id}/plan-history"
    assert client.get(url).json() == {"changes": []}
    assign_plan(app.state.db, org_id, "pro")
    assign_plan(app.state.db, org_id, "enterprise", limits())
    assign_plan(app.state.db, org_id, "free")
    # The Free plan has no audit list, but it can still see its own plan changes.
    assert client.get(f"/api/organizations/{org_id}/audit").status_code == 402
    changes = client.get(url).json()["changes"]
    assert [(change["before"], change["after"]) for change in changes] == [
        ("enterprise", "free"),
        ("pro", "enterprise"),
        ("free", "pro"),
    ]
    assert changes[1]["limits"] == limits().model_dump()
    assert all(set(change) == {"changed_at", "before", "after", "limits"} for change in changes)
    assert len(client.get(f"{url}?limit=2").json()["changes"]) == 2
    assert client.get(f"{url}?limit=101").status_code == 422
    stranger, _ = identity_client(app)
    assert stranger.get(url).status_code == 404
    assert stranger.get(f"/api/organizations/{org_id}/usage/history").status_code == 404


def test_reservations_and_refunds_at_the_same_time_never_lose_a_count(backend_client):
    client, app = backend_client
    me = login(client)
    org_id = me["organizations"][0]["id"]
    assign_plan(app.state.db, org_id, "enterprise", limits(analyses_per_month=40))
    interrupted = []
    for _ in range(10):
        analysis_id = seed_analysis(app, me, "running")
        with app.state.db.session(write=True) as session:
            quota(session, lock_org(session, org_id), "analyses_per_month")
        interrupted.append(analysis_id)

    def reserve(_):
        try:
            with app.state.db.session(write=True) as session:
                quota(session, lock_org(session, org_id), "analyses_per_month")
            return 1
        except HTTPException:
            return 0

    def refund(analysis_id):
        with app.state.db.session(write=True) as session:
            job = session.scalar(
                select(Analysis).where(Analysis.id == analysis_id).with_for_update()
            )
            job.status, job.error = AnalysisStatus.FAILED, FailureCode.SERVER_RESTARTED
            # As in jobs.py: the event insert is what keeps a reservation out.
            terminal_events(session, job)
            refund_interrupted(session, job)
        return -1

    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs = [pool.submit(reserve, n) for n in range(20)]
        jobs += [pool.submit(refund, analysis_id) for analysis_id in interrupted]
        changes = [job.result() for job in jobs]
    assert changes.count(1) == 20 and changes.count(-1) == 10
    assert client.get(f"/api/organizations/{org_id}/usage").json()["analyses"] == 20
    with app.state.db.session() as session:
        assert session.get(Usage, (org_id, quotas.period())).analyses == 20


def test_operator_workspace_diagnostics_are_read_only_bounded_and_audited(
    operator_client, monkeypatch, capsys
):
    client, app, user_id = operator_client
    me = client.get("/api/me").json()
    org_id = me["organizations"][0]["id"]
    assign_plan(app.state.db, org_id, "pro")
    failed = seed_analysis(app, me, "failed")
    with app.state.db.session(write=True) as session:
        session.get(Analysis, failed).error = "analysis_timeout"
    response = client.get(f"/api/admin/workspaces/{org_id}")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert set(data) == {
        "id",
        "created_at",
        "usage",
        "usage_history",
        "plan_history",
        "stored_analyses",
        "recent_failures",
    }
    assert data["usage"]["plan"] == "pro" and data["usage"]["remaining"]["projects"] == 4
    assert [(c["before"], c["after"]) for c in data["plan_history"]] == [("free", "pro")]
    assert data["stored_analyses"] == {"failed": 1}
    assert data["recent_failures"][0]["id"] == failed
    assert data["recent_failures"][0]["error"] == "analysis_timeout"
    for private in ("operator@example.test", "Private name", "baseline", "candidate"):
        assert private not in response.text
    assert client.get("/api/admin/workspaces/00000000-0000-4000-8000-000000000000").status_code == (
        404
    )
    with app.state.db.session() as session:
        rows = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "operator.inspect", AuditEvent.target_id == "workspace"
                )
            )
        )
        assert [(row.actor, row.organization_id, row.details) for row in rows] == [
            (user_id, None, {"organization_id": org_id})
        ]

    monkeypatch.setattr(
        Settings,
        "from_env",
        classmethod(lambda cls: replace(app.state.settings, admin_enabled=True)),
    )
    assert admin_main(["inspect-workspace", org_id]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["name"] and printed["usage"] == data["usage"]
    with pytest.raises(SystemExit):
        admin_main(["inspect-workspace", "missing"])


def test_workspace_diagnostics_need_a_platform_administrator(backend_client):
    client, _ = backend_client
    me = login(client)
    org_id = me["organizations"][0]["id"]
    assert client.get(f"/api/admin/workspaces/{org_id}").status_code == 403
