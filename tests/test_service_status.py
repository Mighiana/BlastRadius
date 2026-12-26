"""Operator status: counts, ages and sizes only, and the checks built on them."""

from __future__ import annotations

import json
import time

import pytest

pytest.importorskip("fastapi")

from blastradius.server import status as status_module  # noqa: E402
from blastradius.server.models import (  # noqa: E402
    Analysis,
    AnalysisStatus,
    AuditEvent,
    DeliveryStatus,
    GitHubDelivery,
    Project,
)
from blastradius.server.status import problems, service_status  # noqa: E402
from sqlalchemy import select  # noqa: E402
import test_server  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from test_beta_api import operator_client  # noqa: E402, F401
from test_server import identity_client  # noqa: E402

demo_results = test_server.demo_results
migration_database = test_server.migration_database
settings = test_server.settings

NOW = 1_800_000_000.0
LIMITS = {
    "max_queue_seconds": 900,
    "max_running_seconds": 900,
    "max_failures_hour": 2,
    "max_delivery_seconds": 3600,
}
PRIVATE = (
    "operator@example.test",
    "Private name",
    "Secret project",
    "secret-base",
    "secret-candidate",
    "acme/private-repo",
    "main.tf",
    "payload-body",
)


def seed(app, me) -> None:
    with app.state.db.session(write=True) as session:
        project = Project(organization_id=me["organizations"][0]["id"], name="Secret project")
        session.add(project)
        session.flush()

        def analysis(status, error=None, created=NOW, started=None, completed=None):
            session.add(
                Analysis(
                    organization_id=project.organization_id,
                    project_id=project.id,
                    created_by=me["user"]["id"],
                    base_label="secret-base",
                    candidate_label="secret-candidate",
                    status=status,
                    error=error,
                    created_at=created,
                    started_at=started,
                    completed_at=completed,
                )
            )

        analysis(AnalysisStatus.QUEUED, created=NOW - 1200)
        analysis(AnalysisStatus.QUEUED, created=NOW - 5)
        analysis(AnalysisStatus.RUNNING, created=NOW - 100, started=NOW - 60)
        analysis(AnalysisStatus.SUCCEEDED, completed=NOW - 10)
        analysis(AnalysisStatus.SUCCEEDED, completed=NOW - 7200)
        analysis(AnalysisStatus.FAILED, "analysis_timeout", completed=NOW - 20)
        analysis(
            AnalysisStatus.FAILED, "invalid_analysis_input|candidate|3|main.tf|", completed=NOW - 30
        )
        analysis(AnalysisStatus.FAILED, "something acme/private-repo", completed=NOW - 40)
        analysis(AnalysisStatus.FAILED, "worker_failed", completed=NOW - 7200)
        analysis(AnalysisStatus.FAILED, "worker_failed", completed=NOW - 90000)
        for number, (state, age, attempts) in enumerate(
            (
                (DeliveryStatus.RETRYABLE, 4000, 3),
                (DeliveryStatus.PENDING, 10, 0),
                (DeliveryStatus.HANDLED, 9000, 1),
                (DeliveryStatus.REJECTED, 50, 1),
                (DeliveryStatus.REJECTED, 90000, 1),
            )
        ):
            session.add(
                GitHubDelivery(
                    id=f"delivery-{number}",
                    body_hash=f"{number:064d}",
                    event="pull_request",
                    status=state,
                    attempts=attempts,
                    error="acme/private-repo",
                    payload="payload-body",
                    created_at=NOW - age,
                )
            )


def test_status_reports_counts_and_ages_without_customer_data(operator_client):
    client, app, _ = operator_client
    seed(app, client.get("/api/me").json())
    with app.state.db.session() as session:
        status = service_status(session, NOW)
    assert status["queue"] == {
        "queued": 2,
        "oldest_queued_seconds": 1200,
        "running": 1,
        "longest_running_seconds": 60,
    }
    assert status["analyses"]["last_hour"] == {
        "succeeded": 1,
        "failed": 3,
        "failures": {"analysis_failed": 1, "analysis_timeout": 1, "invalid_analysis_input": 1},
    }
    assert status["analyses"]["last_day"]["succeeded"] == 2
    assert status["analyses"]["last_day"]["failures"]["worker_failed"] == 1
    assert status["github"] == {
        "waiting": 2,
        "retrying": 1,
        "oldest_waiting_seconds": 4000,
        "most_attempts": 3,
        "rejected_last_day": 1,
    }
    database = status["database"]
    assert database["size_bytes"] > 0
    assert database["migration_head"] == database["expected_migration_head"]
    text = json.dumps(status)
    assert not [value for value in PRIVATE if value in text]


def test_an_empty_service_has_no_problems(operator_client):
    _, app, _ = operator_client
    with app.state.db.session() as session:
        status = service_status(session, NOW)
    assert status["queue"]["oldest_queued_seconds"] == 0
    assert status["github"]["oldest_waiting_seconds"] == 0
    assert problems(status, **LIMITS, max_database_bytes=10**12) == []


def test_each_limit_names_its_problem_without_customer_data(operator_client):
    client, app, _ = operator_client
    seed(app, client.get("/api/me").json())
    with app.state.db.session() as session:
        status = service_status(session, NOW)
    size = status["database"]["size_bytes"]
    found = problems(status, **LIMITS, max_database_bytes=size, max_database_percent=80)
    assert found == [
        "queue stuck: 2 waiting, oldest for 1200s",
        "3 failed checks in the last hour",
        "GitHub deliveries stuck: 2 waiting, oldest for 4000s",
        "database is 100% full",
    ]
    assert not [value for value in PRIVATE if value in " ".join(found)]
    assert problems(status, **{**LIMITS, "max_running_seconds": 30})[1] == "check running for 60s"
    assert "database is" not in " ".join(problems(status, **LIMITS, max_database_bytes=size * 2))
    status["database"]["migration_head"] = "older"
    assert "database schema differs from this release" in problems(status, **LIMITS)


def test_status_endpoint_needs_a_platform_administrator_and_is_audited(operator_client):
    client, app, user_id = operator_client
    response = client.get("/api/admin/status")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {"generated_at", "queue", "analyses", "github", "database", "problems"}
    assert body["problems"] == []
    with app.state.db.session() as session:
        event = session.scalars(select(AuditEvent).where(AuditEvent.target_id == "status")).one()
        assert (event.organization_id, event.actor, event.action) == (
            None,
            user_id,
            "operator.inspect",
        )
    other, _ = identity_client(app)
    assert other.get("/api/admin/status").status_code == 403
    assert TestClient(app).get("/api/admin/status").status_code == 401


def run(monkeypatch, settings, *arguments, admin="true"):
    monkeypatch.setenv("BR_ADMIN_ENABLED", admin)
    monkeypatch.setenv("BR_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("BR_DATA_DIR", str(settings.data_dir))
    return status_module.main(list(arguments))


def test_cli_prints_ok_or_problems_and_sets_the_exit_code(operator_client, monkeypatch, capsys):
    client, app, _ = operator_client
    settings = app.state.settings
    assert run(monkeypatch, settings, "--check") == 0
    assert capsys.readouterr().out == "OK\n"
    with pytest.raises(SystemExit):
        run(monkeypatch, settings, "--check", admin="false")
    capsys.readouterr()

    me = client.get("/api/me").json()
    with app.state.db.session(write=True) as session:
        project = Project(organization_id=me["organizations"][0]["id"], name="Secret project")
        session.add(project)
        session.flush()
        session.add(
            Analysis(
                organization_id=project.organization_id,
                project_id=project.id,
                created_by=me["user"]["id"],
                base_label="secret-base",
                candidate_label="secret-candidate",
                status=AnalysisStatus.QUEUED,
                created_at=time.time() - 5000,
            )
        )
    assert run(monkeypatch, settings, "--check") == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("PROBLEM: queue stuck: 1 waiting, oldest for ")
    assert run(monkeypatch, settings, "--check", "--max-queue-seconds", "9000") == 0
    capsys.readouterr()

    assert run(monkeypatch, settings) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["problems"] == [] and printed["status"]["queue"]["queued"] == 1
    assert "Secret project" not in json.dumps(printed)


def test_cli_reports_a_service_that_is_down_and_an_unreachable_database(
    operator_client, monkeypatch, capsys, tmp_path
):
    _, app, _ = operator_client
    settings = app.state.settings
    monkeypatch.setattr(status_module, "_ready", lambda url: False)
    assert (
        run(monkeypatch, settings, "--check", "--ready-url", "https://service.invalid/health/ready")
        == 1
    )
    assert capsys.readouterr().err == "PROBLEM: service is not ready\n"
    with pytest.raises(SystemExit):
        run(monkeypatch, settings, "--check", "--ready-url", "file:///etc/passwd")
    capsys.readouterr()

    monkeypatch.setenv("BR_ADMIN_ENABLED", "true")
    monkeypatch.setenv("BR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv(
        "BR_DATABASE_URL", "postgresql+psycopg://user:hunter2@127.0.0.1:1/app?connect_timeout=1"
    )
    assert status_module.main(["--check"]) == 1
    error = capsys.readouterr().err
    assert error.startswith("PROBLEM: database unreachable (")
    assert "hunter2" not in error and "127.0.0.1" not in error


def test_a_redirect_to_another_page_is_not_readiness():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/health/ready":
                self.send_response(302)
                self.send_header("Location", "/login")
            else:
                self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        assert status_module._ready(f"{base}/login") is True
        assert status_module._ready(f"{base}/health/ready") is False
    finally:
        server.shutdown()
        server.server_close()
