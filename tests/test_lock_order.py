from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.cookies import SimpleCookie
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import Response
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import OperationalError

import blastradius.server.app as app_mod
import blastradius.server.jobs as jobs_mod
from blastradius.server.app import create_app
from blastradius.server.auth import create_session
from blastradius.server.config import Settings
from blastradius.server.models import (
    Analysis,
    AnalysisArtifact,
    AnalysisStatus,
    Finding,
    Membership,
    Organization,
    Project,
    Usage,
    User,
)
from blastradius.server.persistence import cleanup
from blastradius.server.quotas import lock_org, period, quota
from scripts.verify_two_workspaces import validate_disposable_database_url
from tests.log_capture import capture_once

PG_URL = os.environ.get("BR_TEST_DATABASE_URL")


@contextmanager
def _captured(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    logger = logging.getLogger("blastradius")
    capture_once(logger, caplog.handler)
    try:
        yield
    finally:
        logger.removeHandler(caplog.handler)


class _PgError(Exception):
    def __init__(self, sqlstate: str) -> None:
        super().__init__(f"pg error {sqlstate}")
        self.sqlstate = sqlstate


def _sample_result(finding_count: int = 2) -> dict:
    snapshot = {
        "label": "main",
        "complete": True,
        "paths_truncated": False,
        "score": 80,
        "risk_level": "HIGH",
        "attack_paths": [
            {
                "id": "p1",
                "severity": "CRITICAL",
                "nodes": ["INTERNET", "aws_security_group.web"],
                "labels": ["Internet", "web"],
                "explanation": "Public SSH exposed",
                "reaches_sensitive": True,
                "edges": [
                    {
                        "source": "INTERNET",
                        "target": "aws_security_group.web",
                        "relationship": "exposes",
                    }
                ],
            }
        ],
        "score_breakdown": [],
        "exposed_resources": ["aws_security_group.web"],
        "reachable_sensitive": [],
        "graph": {"nodes": [], "edges": []},
    }
    return {
        "schema_version": 1,
        "analysis_complete": True,
        "change_analysis_complete": False,
        "decision": "BLOCK CHANGE",
        "passed": False,
        "headline": "New public SSH exposure",
        "verdict": "REGRESSION",
        "score": {"before": 100, "after": 80, "delta": -20},
        "before": {**snapshot, "score": 100, "risk_level": "LOW", "attack_paths": []},
        "after": snapshot,
        "findings": [
            {
                "label": f"Finding {i}",
                "detail": f"Detail {i}",
                "delta": -1,
                "severity": "HIGH",
            }
            for i in range(finding_count)
        ],
        "new_attack_paths": snapshot["attack_paths"],
        "removed_attack_paths": [],
        "new_critical_paths": snapshot["attack_paths"],
        "removed_critical_paths": [],
        "newly_exposed": ["aws_security_group.web"],
        "newly_reachable_sensitive": [],
        "new_nodes": [],
        "removed_nodes": [],
        "new_edges": [],
        "removed_edges": [],
        "responsible_change": "aws_security_group.web",
        "responsible_changes": [],
        "diagnostics": [],
        "limitations": [],
        "remediation": {
            "recommendations": [],
            "patched_files": {},
            "diff": "",
            "can_autofix": False,
            "verification": None,
        },
        "reports": {
            "markdown": "# Report\n\nDecision: BLOCK CHANGE\n",
            "sarif": {
                "version": "2.1.0",
                "runs": [
                    {
                        "properties": {
                            "decision": "BLOCK CHANGE",
                            "analysisComplete": True,
                            "pathsTruncated": False,
                        }
                    }
                ],
            },
        },
    }


@pytest.mark.parametrize("sqlstate", ["40P01", "40001", "55P03"])
def test_db_deadlock_serialization_and_lock_timeout_return_503_with_retry_after(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    sqlstate: str,
) -> None:
    monkeypatch.setattr(app_mod, "build_demos", lambda _settings: {})
    settings = Settings(
        environment="test",
        auth_mode="demo",
        public_url="http://testserver",
        data_dir=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
    )
    app = create_app(settings)

    @app.get("/api/_test_pg_conflict")
    def _boom() -> dict[str, str]:
        raise OperationalError(
            "SELECT secret_sql FROM users WHERE email = %s",
            {"email": "secret@example.com"},
            _PgError(sqlstate),
        )

    with caplog.at_level("WARNING"), _captured(caplog), TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/api/_test_pg_conflict")
        assert response.status_code == 503
        assert response.headers.get("Retry-After") == "1"
        assert response.json() == {"detail": "temporary_conflict_retry"}

    conflict_logs = [rec.getMessage() for rec in caplog.records if "db.conflict" in rec.getMessage()]
    assert len(conflict_logs) == 1
    assert sqlstate in conflict_logs[0]
    assert "secret_sql" not in conflict_logs[0]
    assert "secret@example.com" not in conflict_logs[0]


def test_unexpected_dbapi_error_is_reraised_logged_and_returns_500(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(app_mod, "build_demos", lambda _settings: {})
    settings = Settings(
        environment="test",
        auth_mode="demo",
        public_url="http://testserver",
        data_dir=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
    )
    app = create_app(settings)

    @app.get("/api/_test_pg_unexpected")
    def _boom() -> dict[str, str]:
        raise OperationalError(
            "SELECT secret_sql FROM users WHERE email = %s",
            {"email": "secret@example.com"},
            _PgError("08006"),
        )

    with caplog.at_level("WARNING"), _captured(caplog), TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/api/_test_pg_unexpected")
        assert response.status_code == 500
        assert response.json() == {"detail": "internal_error"}

    unhandled_logs = [
        rec.getMessage() for rec in caplog.records if "unhandled_exception" in rec.getMessage()
    ]
    assert len(unhandled_logs) == 1
    assert "OperationalError" in unhandled_logs[0]
    assert "request_id" in unhandled_logs[0]
    assert "secret_sql" not in unhandled_logs[0]
    assert "secret@example.com" not in unhandled_logs[0]


@pytest.mark.parametrize("sqlstate", ["40P01", "40001", "55P03"])
def test_finish_retries_with_original_result_on_transient_db_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sqlstate: str,
) -> None:
    monkeypatch.setattr(app_mod, "build_demos", lambda _settings: {})
    settings = Settings(
        environment="test",
        auth_mode="demo",
        public_url="http://testserver",
        data_dir=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
    )
    app = create_app(settings)
    with TestClient(app):
        with app.state.db.session(write=True) as db:
            org = Organization(name="Retry Org", plan="team")
            db.add(org)
            db.flush()
            proj = Project(name="Retry Proj", organization_id=org.id)
            db.add(proj)
            db.flush()
            u = User(
                issuer="https://idp.test",
                subject="retry-u",
                name="Retry User",
                email="retry@test.local",
                email_verified=True,
            )
            db.add(u)
            db.flush()
            job = Analysis(
                project_id=proj.id,
                organization_id=org.id,
                created_by=u.id,
                base_label="main",
                candidate_label="pr",
                input_type="hcl",
                status=AnalysisStatus.RUNNING,
            )
            db.add(job)
            db.flush()
            aid = job.id

        real_apply = jobs_mod.apply_prepared_result
        calls = {"n": 0}

        def flaky_apply(db, job, result, summary, rows) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                raise OperationalError("UPDATE analyses", {}, _PgError(sqlstate))
            real_apply(db, job, result, summary, rows)

        order: list[str] = []
        real_prepare, real_lock = jobs_mod.prepare_result, jobs_mod.lock_org_if_exists
        monkeypatch.setattr(jobs_mod, "prepare_result", lambda *args: order.append("prepare") or real_prepare(*args))
        monkeypatch.setattr(jobs_mod, "lock_org_if_exists", lambda *args: order.append("lock") or real_lock(*args))
        monkeypatch.setattr(jobs_mod, "apply_prepared_result", flaky_apply)
        outcome = app.state.jobs.finish(aid, {"result": _sample_result(3)})
        assert outcome == AnalysisStatus.SUCCEEDED
        assert order == ["prepare", "lock"] * 2   # the workspace is not locked while the rows are made
        assert calls["n"] == 2

        with app.state.db.session() as db:
            saved = db.get(Analysis, aid)
            assert saved is not None
            assert saved.status == AnalysisStatus.SUCCEEDED
            assert saved.error is None
            assert saved.decision == "BLOCK CHANGE"
            assert db.scalar(select(func.count(Finding.id)).where(Finding.analysis_id == aid)) == 3


@pytest.mark.parametrize(("failures", "status"), [(1, AnalysisStatus.RUNNING), (3, AnalysisStatus.QUEUED)])
def test_the_start_of_a_check_is_tried_again_after_a_database_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failures: int, status: AnalysisStatus,
) -> None:
    monkeypatch.setattr(app_mod, "build_demos", lambda _settings: {})
    app = create_app(Settings(
        environment="test", auth_mode="demo", public_url="http://testserver", data_dir=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
    ))
    with TestClient(app):
        with app.state.db.session(write=True) as db:
            org = Organization(name="Start Org", plan="team")
            user = User(issuer="https://idp.test", subject="start-u", name="U", email="start@test.local", email_verified=True)
            db.add_all([org, user])
            db.flush()
            project = Project(name="Start Proj", organization_id=org.id)
            db.add(project)
            db.flush()
            job = Analysis(project_id=project.id, organization_id=org.id, created_by=user.id, base_label="main",
                           candidate_label="pr", input_type="hcl", status=AnalysisStatus.QUEUED)
            db.add(job)
            db.flush()
            aid = job.id
        real, calls = jobs_mod.analysis_event, []

        def flaky(*args) -> None:
            calls.append(args)
            if len(calls) <= failures:
                raise OperationalError("UPDATE analyses", {}, _PgError("55P03"))
            real(*args)

        monkeypatch.setattr(jobs_mod, "analysis_event", flaky)
        if failures < 3:
            assert app.state.jobs._start(aid) is not None
        else:
            with pytest.raises(OperationalError):
                app.state.jobs._start(aid)
        assert len(calls) == min(failures + 1, 3)
        with app.state.db.session() as db:
            assert db.get(Analysis, aid).status == status


def test_verify_two_workspaces_refuses_non_loopback_and_non_empty_database(tmp_path: Path) -> None:
    for url in ("db.prod.example:5432/prod", "127.0.0.1/prod?host=db.prod.example", "localhost/prod?hostaddr=192.0.2.1",
                "localhost/prod?service=prod"):
        with pytest.raises(ValueError, match="non-loopback"):
            validate_disposable_database_url(f"postgresql+psycopg://user:pass@{url}")

    db_path = tmp_path / "existing.db"
    engine = create_engine(f"sqlite:///{db_path}")
    try:
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE sentinel (id INTEGER PRIMARY KEY)"))
    finally:
        engine.dispose()

    with pytest.raises(ValueError, match="not empty"):
        validate_disposable_database_url(f"sqlite:///{db_path}")


@pytest.mark.skipif(not PG_URL, reason="Set BR_TEST_DATABASE_URL to run PostgreSQL lock-order test")
def test_postgres_concurrent_running_finish_approve_feedback_quota_cleanup_and_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multi-round threaded PostgreSQL test racing real running finish() against approve/feedback/quota/cleanup/delete."""
    assert PG_URL is not None
    monkeypatch.setattr(app_mod, "build_demos", lambda _settings: {})
    port = 8197
    base_url = f"http://127.0.0.1:{port}"
    settings = Settings(
        environment="test",
        auth_mode="demo",
        public_url=base_url,
        data_dir=tmp_path / "data",
        database_url=PG_URL,
        rate_limit=10000,
        auth_rate_limit=10000,
    )
    app = create_app(settings)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical", access_log=False)
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        for _ in range(100):
            try:
                if httpx.get(f"{base_url}/api/me", timeout=1).status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            pytest.fail("Local server did not start")

        def make_cred(db, suffix: str) -> tuple[str, dict[str, str]]:
            u = User(
                issuer="https://idp.local.test",
                subject=f"lock-{suffix}-{uuid.uuid4().hex[:8]}",
                name=f"Lock User {suffix}",
                email=f"lock-{suffix}-{uuid.uuid4().hex[:8]}@test.local",
                email_verified=True,
            )
            db.add(u)
            db.flush()
            resp = Response()
            sess = create_session(resp, db, settings, u.id, oidc_authenticated=True)
            db.flush()
            cookie = SimpleCookie(resp.headers["set-cookie"])["br_session"].value
            return u.id, {"cookie": cookie, "csrf": sess.csrf_token}

        def client_for(cred: dict[str, str]) -> httpx.Client:
            return httpx.Client(
                base_url=base_url,
                headers={"Origin": base_url, "X-CSRF-Token": cred["csrf"]},
                cookies={"br_session": cred["cookie"]},
                timeout=30,
            )

        with app.state.db.session(write=True) as db:
            org = Organization(name=f"Lock Org {uuid.uuid4().hex[:6]}", plan="team")
            db.add(org)
            db.flush()
            proj = Project(name="Lock Project", organization_id=org.id)
            db.add(proj)
            db.flush()
            u1_id, cred1 = make_cred(db, "owner")
            u2_id, cred2 = make_cred(db, "admin")
            db.add_all(
                [
                    Membership(user_id=u1_id, organization_id=org.id, role="owner"),
                    Membership(user_id=u2_id, organization_id=org.id, role="admin"),
                ]
            )
            org_id, proj_id = org.id, proj.id

        expected_usage = 0
        sample = _sample_result(5)

        # Rounds 0-2: real RUNNING job finishes concurrently with approve, feedback, quota, and cleanup (no delete).
        # Rounds 3-5: same plus concurrent DELETE /analyses/{id}.
        for round_idx in range(6):
            with_delete = round_idx >= 3
            with app.state.db.session(write=True) as db:
                locked_org = lock_org(db, org_id)
                quota(db, locked_org, "analyses_per_month")
                expected_usage += 1
                job = Analysis(
                    project_id=proj_id,
                    organization_id=org_id,
                    created_by=u1_id,
                    base_label="main",
                    candidate_label=f"run-{round_idx}",
                    input_type="hcl",
                    status=AnalysisStatus.RUNNING,
                )
                db.add(job)
                db.flush()
                aid = job.id

            workers = 6 if with_delete else 5
            barrier = threading.Barrier(workers)

            def do_finish() -> str:
                barrier.wait(timeout=5)
                return app.state.jobs.finish(aid, {"result": sample})

            def do_approve() -> int:
                with client_for(cred1) as cl:
                    barrier.wait(timeout=5)
                    return cl.post(
                        f"/api/analyses/{aid}/approvals",
                        json={"reason": f"Round {round_idx} approval"},
                    ).status_code

            def do_feedback() -> int:
                with client_for(cred1) as cl:
                    barrier.wait(timeout=5)
                    return cl.put(
                        f"/api/analyses/{aid}/feedback",
                        json={"useful": True, "message": f"Round {round_idx} feedback"},
                    ).status_code

            def do_quota() -> None:
                barrier.wait(timeout=5)
                with app.state.db.session(write=True) as db:
                    locked_org = lock_org(db, org_id)
                    quota(db, locked_org, "analyses_per_month")

            def do_cleanup() -> int:
                barrier.wait(timeout=5)
                return cleanup(app.state.db)

            def do_delete() -> int:
                with client_for(cred2) as cl:
                    barrier.wait(timeout=5)
                    return cl.delete(f"/api/analyses/{aid}").status_code

            with ThreadPoolExecutor(max_workers=workers) as pool:
                f_fin = pool.submit(do_finish)
                f_app = pool.submit(do_approve)
                f_fb = pool.submit(do_feedback)
                f_q = pool.submit(do_quota)
                f_cln = pool.submit(do_cleanup)
                f_del = pool.submit(do_delete) if with_delete else None
                outcome = f_fin.result()
                c_app = f_app.result()
                c_fb = f_fb.result()
                f_q.result()
                f_cln.result()
                c_del = f_del.result() if f_del is not None else None

            expected_usage += 1
            assert c_app in (201, 404, 409), f"round {round_idx}: approve returned {c_app}"
            assert c_fb in (200, 404, 409), f"round {round_idx}: feedback returned {c_fb}"
            if with_delete:
                assert c_del in (200, 204), f"round {round_idx}: delete returned {c_del}"
                assert outcome in (AnalysisStatus.SUCCEEDED, "deleted_or_terminal")
            else:
                assert outcome == AnalysisStatus.SUCCEEDED
                with app.state.db.session() as db:
                    saved = db.get(Analysis, aid)
                    assert saved is not None
                    assert saved.status == AnalysisStatus.SUCCEEDED
                    assert saved.decision == "BLOCK CHANGE"
                    assert (
                        db.scalar(select(func.count(Finding.id)).where(Finding.analysis_id == aid))
                        == 5
                    )
                    assert (
                        db.scalar(
                            select(func.count(AnalysisArtifact.id)).where(
                                AnalysisArtifact.analysis_id == aid
                            )
                        )
                        == 3
                    )

            with app.state.db.session() as db:
                usage = db.scalar(
                    select(Usage).where(
                        Usage.organization_id == org_id, Usage.period == period()
                    )
                )
                assert usage is not None
                assert usage.analyses == expected_usage

        with client_for(cred1) as cl:
            assert cl.delete(f"/api/organizations/{org_id}").status_code == 204
    finally:
        server.should_exit = True
        thread.join(timeout=5)
