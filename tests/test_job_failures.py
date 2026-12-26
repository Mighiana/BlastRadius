from __future__ import annotations

import copy
import json
import threading
from contextlib import contextmanager

import pytest
import test_server
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError

from blastradius.server.models import Analysis, AnalysisArtifact, AttackPath, Finding, Usage
from blastradius.server.quotas import period
from test_server import login, project, submit, terminal

app = test_server.app
client = test_server.client
demo_results = test_server.demo_results
settings = test_server.settings


@pytest.mark.parametrize(
    "fault",
    [
        "false",
        "missing",
        "string",
        "markdown",
        "sarif",
        "empty",
        "list",
        "null",
        "passed",
        "score",
        "snapshot",
        "verdict",
        "finding",
    ],
)
def test_invalid_worker_result_never_persists_safe(client, app, demo_results, monkeypatch, fault):
    result = copy.deepcopy(demo_results[("public_ssh", "safe")])
    if fault == "false":
        result["analysis_complete"] = False
    elif fault == "missing":
        del result["analysis_complete"]
    elif fault == "string":
        result["analysis_complete"] = "true"
    elif fault == "markdown":
        result["reports"]["markdown"] = "Decision: BLOCK CHANGE"
    elif fault == "sarif":
        result["reports"]["sarif"]["runs"][0]["properties"]["decision"] = "REVIEW REQUIRED"
    elif fault == "passed":
        result["passed"] = False
    elif fault == "score":
        result["score"]["after"] -= 1
    elif fault == "snapshot":
        result["after"]["complete"] = False
    elif fault == "verdict":
        del result["verdict"]
    elif fault == "finding":
        result["findings"] = [{}]
    response = {"result": result}
    if fault == "empty":
        response = {"result": {}}
    elif fault == "list":
        response = []
    elif fault == "null":
        response = None
    monkeypatch.setattr("blastradius.server.jobs.execute", lambda *_: response)
    me = login(client)
    proj = project(client, me)
    job = terminal(client, submit(client, proj["id"]).json()["id"])
    assert job["status"] == "failed"
    assert job["result"] is None and job["decision"] is None
    for format in ("json", "markdown", "sarif", "web"):
        assert client.get(f"/api/analyses/{job['id']}/report?format={format}").status_code == 409
    assert client.get(f"/api/analyses/{job['id']}/artifacts").json() == {
        "artifacts": [],
        "normalized_version": None,
    }
    with app.state.db.session() as session:
        for model in (AnalysisArtifact, AttackPath, Finding):
            assert session.scalar(select(func.count()).select_from(model)) == 0
        stored = session.get(Analysis, job["id"])
        assert stored.normalized_version is None


def test_dispatch_failure_is_terminal_and_not_charged(app, monkeypatch):
    def unavailable(*_):
        raise RuntimeError("executor unavailable")

    with TestClient(app, raise_server_exceptions=False) as client:
        me = login(client)
        proj = project(client, me)
        monkeypatch.setattr(app.state.jobs.executor, "submit", unavailable)
        assert submit(client, proj["id"]).status_code == 500
        with app.state.db.session() as session:
            job = session.scalar(select(Analysis))
            assert job.status == "failed" and job.error == "dispatch_failed"
            assert job.completed_at and job.result is None
            assert session.get(Usage, (proj["organization_id"], period())).analyses == 0
        reservations = [app.state.jobs.reserve() for _ in range(app.state.settings.max_jobs)]
        assert all(reservations)
        assert not app.state.jobs.reserve()
        for _ in reservations:
            app.state.jobs.slots.release()


def test_terminal_persistence_retries_without_restart(client, app, monkeypatch):
    me = login(client)
    proj = project(client, me)
    original = app.state.db.session
    failures = 0

    @contextmanager
    def interrupted(write=False):
        nonlocal failures
        if write and threading.current_thread().name.startswith("analysis") and failures < 2:
            failures += 1
            raise OperationalError("test outage", {}, Exception("disposable fault"))
        with original(write=write) as session:
            yield session

    def execute(*_):
        monkeypatch.setattr(app.state.db, "session", interrupted)
        return {"error": "invalid_analysis_input"}

    monkeypatch.setattr("blastradius.server.jobs.execute", execute)
    job = terminal(client, submit(client, proj["id"]).json()["id"])
    assert failures == 2
    assert job["status"] == "failed" and job["completed_at"]
    assert job["result"] is None and job["decision"] is None


@pytest.mark.parametrize("outage", [2, 3])
def test_result_commit_rollback_and_exhaustion_fail_closed(
    client, app, demo_results, monkeypatch, caplog, outage
):
    me = login(client)
    proj = project(client, me)
    original = app.state.db.session
    failures = 0

    @contextmanager
    def interrupted(write=False):
        nonlocal failures
        with original(write=write) as session:
            yield session
            if (
                write
                and threading.current_thread().name.startswith("analysis")
                and failures < outage
            ):
                failures += 1
                session.flush()
                raise OperationalError("test outage", {}, Exception("disposable commit fault"))

    def execute(*_):
        monkeypatch.setattr(app.state.db, "session", interrupted)
        return {"result": demo_results[("public_ssh", "safe")]}

    monkeypatch.setattr("blastradius.server.jobs.execute", execute)
    job_id = submit(client, proj["id"]).json()["id"]
    app.state.jobs.shutdown()
    assert failures == outage
    assert client.get("/health/ready").status_code == 503
    with original() as session:
        job = session.get(Analysis, job_id)
        assert job.status == ("running" if outage == 3 else "failed")
        assert job.result is None and job.decision is None and job.normalized_version is None
        for model in (AnalysisArtifact, AttackPath, Finding):
            assert session.scalar(select(func.count()).select_from(model)) == 0
    for format in ("json", "markdown", "sarif"):
        assert client.get(f"/api/analyses/{job_id}/report?format={format}").status_code == 409
    if outage == 3:
        assert "analysis.persistence_failed" in caplog.text
        assert not app.state.jobs.reserve()
        monkeypatch.setattr(app.state.db, "session", original)
        app.state.jobs.recover()
        assert client.get(f"/api/analyses/{job_id}").json()["error"] == "server_restarted"


def test_persistence_outage_hides_stale_progress_without_exposing_other_tenants(
    client, app, monkeypatch
):
    me = login(client)
    proj = project(client, me)
    completed = terminal(client, submit(client, proj["id"]).json()["id"])
    original = app.state.db.session

    @contextmanager
    def unavailable(write=False):
        if write and threading.current_thread().name.startswith("analysis"):
            raise OperationalError("test outage", {}, Exception("disposable fault"))
        with original(write=write) as session:
            yield session

    def execute(*_):
        monkeypatch.setattr(app.state.db, "session", unavailable)
        return {"error": "worker_failed"}

    monkeypatch.setattr("blastradius.server.jobs.execute", execute)
    job_id = submit(client, proj["id"]).json()["id"]
    app.state.jobs.shutdown()
    assert app.state.jobs.persistence_failed.is_set()
    for url in (
        f"/api/analyses/{job_id}",
        f"/api/projects/{proj['id']}/analyses",
    ):
        response = client.get(url)
        assert response.status_code == 503
        assert response.json() == {"detail": "analysis_persistence_failed"}
    assert submit(client, proj["id"]).status_code == 503
    assert client.get(f"/api/analyses/{completed['id']}").json() == completed
    assert client.get(f"/api/analyses/{completed['id']}/report").status_code == 200
    assert client.get(f"/api/projects/{proj['id']}/analyses?status=succeeded").status_code == 200
    with original() as session:
        job = session.get(Analysis, job_id)
        assert job.status == "running" and job.result is None and job.decision is None
        assert session.get(Usage, (proj["organization_id"], period())).analyses == 2
    login(client)
    for url in (
        f"/api/analyses/{job_id}",
        f"/api/projects/{proj['id']}/analyses",
        f"/api/analyses/{completed['id']}/report",
    ):
        assert client.get(url).status_code == 404
    assert submit(client, proj["id"]).status_code == 404
    monkeypatch.setattr(app.state.db, "session", original)
    app.state.jobs.recover()
    with original() as session:
        job = session.get(Analysis, job_id)
        assert job.status == "failed" and job.error == "server_restarted"


def test_persistence_bug_is_logged_before_normalizing_to_worker_failed(
    client, app, demo_results, monkeypatch, caplog
):
    me = login(client)
    proj = project(client, me)

    def broken(*_):
        raise KeyError("unexpected_result_shape")

    monkeypatch.setattr("blastradius.server.jobs.apply_prepared_result", broken)
    monkeypatch.setattr(
        "blastradius.server.jobs.execute",
        lambda *_: {"result": demo_results[("public_ssh", "safe")]},
    )
    job = terminal(client, submit(client, proj["id"]).json()["id"])
    assert job["status"] == "failed" and job["error"] == "worker_failed"
    events = [
        json.loads(record.getMessage())
        for record in caplog.records
        if record.getMessage().startswith("{")
    ]
    errors = [event for event in events if event.get("event") == "analysis.persistence_error"]
    assert errors == [
        {
            "event": "analysis.persistence_error",
            "analysis_id": job["id"],
            "attempt": 1,
            "exception": "KeyError",
        }
    ]
    assert not any(event.get("event") == "analysis.persistence_failed" for event in events)


def used(app, organization_id, month=None):
    with app.state.db.session() as session:
        return session.get(Usage, (organization_id, month or period())).analyses


@pytest.mark.parametrize("error, counted", [
    ("server_restarted", 0),
    ("service_lease_lost", 0),
    ("analysis_timeout", 1),
    ("worker_failed", 1),
    ("invalid_analysis_input", 1),
    ("result_too_large", 1),
])
def test_only_service_interruptions_return_the_check(client, app, monkeypatch, error, counted):
    monkeypatch.setattr("blastradius.server.jobs.execute", lambda *_: {"error": error})
    proj = project(client, login(client))
    job = terminal(client, submit(client, proj["id"]).json()["id"])
    assert job["error"] == error
    assert used(app, proj["organization_id"]) == counted
    # A repeated outcome or a restart must not return it again.
    assert app.state.jobs.finish(job["id"], {"error": error}) == "deleted_or_terminal"
    app.state.jobs.recover()
    assert used(app, proj["organization_id"]) == counted


def test_a_check_that_could_not_start_is_given_back(client, app, monkeypatch):
    def refused(*_):
        raise OperationalError("UPDATE analyses", {}, type("Conflict", (Exception,), {"sqlstate": "55P03"})())

    monkeypatch.setattr("blastradius.server.jobs.analysis_event", refused)
    proj = project(client, login(client))
    job = terminal(client, submit(client, proj["id"]).json()["id"])
    assert job["error"] == "dispatch_failed"
    assert used(app, proj["organization_id"]) == 0


@pytest.mark.parametrize("sqlstate", ["08006", "40P01"], ids=["outage", "conflict"])
def test_a_check_given_back_stays_given_back_when_saving_fails_once(client, app, monkeypatch, sqlstate):
    from blastradius.server import jobs

    real, failed = jobs.terminal_events, []

    def once(session, job):
        if not failed:
            failed.append(1)
            raise OperationalError("UPDATE analyses", {}, type("Lost", (Exception,), {"sqlstate": sqlstate})())
        real(session, job)

    monkeypatch.setattr(jobs, "terminal_events", once)
    monkeypatch.setattr(jobs, "execute", lambda *_: {"error": "server_restarted"})
    proj = project(client, login(client))
    job = terminal(client, submit(client, proj["id"]).json()["id"])
    assert failed and job["error"] == "server_restarted"
    assert used(app, proj["organization_id"]) == 0


@pytest.mark.parametrize("input_type, counted", [("hcl", 1), ("plan", 1), ("github", 2)])
def test_restart_returns_interrupted_uploads_to_the_charged_month(client, app, input_type, counted):
    me = login(client)
    proj = project(client, me)
    org_id = proj["organization_id"]
    with app.state.db.session(write=True) as session:
        session.add(Usage(organization_id=org_id, period="2026-01", analyses=2, exports=3))
        session.add(Usage(organization_id=org_id, period="2026-02", analyses=5, exports=0))
        session.add(Analysis(
            project_id=proj["id"], organization_id=org_id, created_by=me["user"]["id"],
            base_label="before", candidate_label="after", input_type=input_type,
            status="running", created_at=1769903999.0,  # 2026-01-31 23:59:59 UTC
        ))
    app.state.jobs.recover()
    app.state.jobs.recover()
    assert (used(app, org_id, "2026-01"), used(app, org_id, "2026-02")) == (counted, 5)
    with app.state.db.session() as session:
        assert session.get(Usage, (org_id, "2026-01")).exports == 3
