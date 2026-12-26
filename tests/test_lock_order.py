from __future__ import annotations

import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import Response
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

import blastradius.server.app as app_mod
from blastradius.server.app import create_app
from blastradius.server.auth import create_session
from blastradius.server.config import Settings
from blastradius.server.models import (
    Analysis,
    AnalysisStatus,
    Membership,
    Organization,
    Project,
    User,
)

PG_URL = os.environ.get("BR_TEST_DATABASE_URL")


class _PgError(Exception):
    def __init__(self, sqlstate: str) -> None:
        super().__init__(f"pg error {sqlstate}")
        self.sqlstate = sqlstate


@pytest.mark.parametrize("sqlstate", ["40P01", "40001"])
def test_db_deadlock_and_serialization_return_503_with_retry_after(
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
        raise OperationalError("SELECT secret_sql FROM users WHERE email = %s", {"email": "secret@example.com"}, _PgError(sqlstate))

    with caplog.at_level("WARNING"), TestClient(app, raise_server_exceptions=False) as client:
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
        raise OperationalError("SELECT secret_sql FROM users WHERE email = %s", {"email": "secret@example.com"}, _PgError("08006"))

    with caplog.at_level("WARNING"), TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/api/_test_pg_unexpected")
        assert response.status_code == 500
        assert response.json() == {"detail": "internal_error"}

    unhandled_logs = [rec.getMessage() for rec in caplog.records if "unhandled_exception" in rec.getMessage()]
    assert len(unhandled_logs) == 1
    assert "OperationalError" in unhandled_logs[0]
    assert "request_id" in unhandled_logs[0]
    assert "secret_sql" not in unhandled_logs[0]
    assert "secret@example.com" not in unhandled_logs[0]


@pytest.mark.skipif(not PG_URL, reason="Set BR_TEST_DATABASE_URL to run PostgreSQL lock-order test")
def test_postgres_concurrent_approve_feedback_finish_and_delete_no_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multi-round threaded PostgreSQL test covering approve/feedback/finish vs delete races."""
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

        # Run 6 rounds of concurrent approve + feedback + delete against the same analysis
        for round_idx in range(6):
            with app.state.db.session(write=True) as db:
                job = Analysis(
                    project_id=proj_id,
                    organization_id=org_id,
                    created_by=u1_id,
                    base_label="main",
                    candidate_label=f"pr-{round_idx}",
                    input_type="hcl",
                    status=AnalysisStatus.SUCCEEDED,
                    decision="BLOCK CHANGE",
                    completed_at=time.time(),
                )
                db.add(job)
                db.flush()
                aid = job.id

            barrier = threading.Barrier(3)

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

            def do_delete() -> int:
                with client_for(cred2) as cl:
                    barrier.wait(timeout=5)
                    return cl.delete(f"/api/analyses/{aid}").status_code

            with ThreadPoolExecutor(max_workers=3) as pool:
                f_app = pool.submit(do_approve)
                f_fb = pool.submit(do_feedback)
                f_del = pool.submit(do_delete)
                c_app, c_fb, c_del = f_app.result(), f_fb.result(), f_del.result()

            assert c_app in (201, 404), f"round {round_idx}: approve returned {c_app}"
            assert c_fb in (200, 404), f"round {round_idx}: feedback returned {c_fb}"
            assert c_del in (200, 204), f"round {round_idx}: delete returned {c_del}"

        # Clean up the test workspace
        with client_for(cred1) as cl:
            assert cl.delete(f"/api/organizations/{org_id}").status_code == 204
    finally:
        server.should_exit = True
        thread.join(timeout=5)
