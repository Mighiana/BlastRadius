#!/usr/bin/env python3
"""Repeatable local-only two-workspace security, approvals, export, delete, and browser suite.

Starts a local BlastRadius server on 127.0.0.1 with a disposable database and fixed test accounts.
Never sends traffic to any external or live system.

Note: Analyses run in isolated Python, so BlastRadius must be installed in the active Python
environment (for example, `pip install -e .`); setting PYTHONPATH alone is not enough.

Usage:
    python scripts/verify_two_workspaces.py
    python scripts/verify_two_workspaces.py --build-web
    python scripts/verify_two_workspaces.py --database-url postgresql+psycopg://...
    python scripts/verify_two_workspaces.py --skip-browser
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, TypedDict

import httpx
import uvicorn
from fastapi import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session


class CheckResult(TypedDict):
    id: str
    name: str
    ok: bool
    detail: str


class Cred(TypedDict):
    cookie: str
    csrf: str
    user_id: str
    email: str


def _add_result(
    results: list[CheckResult], check_id: str, name: str, ok: bool, detail: str = ""
) -> None:
    results.append({"id": check_id, "name": name, "ok": ok, "detail": detail})
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {check_id:5} {name}" + (f" — {detail}" if detail else ""), flush=True)


def _find_node() -> tuple[str, str]:
    node = shutil.which("node")
    npm = shutil.which("npm")
    if not node:
        nvm_root = Path.home() / ".nvm" / "versions" / "node"
        if nvm_root.exists():
            candidates = sorted(nvm_root.glob("v*/bin/node"), reverse=True)
            if candidates:
                node = str(candidates[0])
                npm = str(candidates[0].parent / "npm")
    if not node or not npm:
        raise RuntimeError("node and npm are required unless --skip-browser is used")
    return node, npm


def _find_chromium() -> str | None:
    for env_key in ("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH", "CHROME_BIN"):
        val = os.environ.get(env_key)
        if val and Path(val).exists():
            return val
    for candidate in (
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        str(Path.home() / ".local" / "bin" / "google-chrome"),
    ):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def _configure_logging(verbose: bool) -> None:
    if verbose:
        return
    for name in (
        "blastradius",
        "blastradius.http",
        "blastradius.jobs",
        "blastradius.server",
        "uvicorn",
        "uvicorn.access",
        "uvicorn.error",
    ):
        logger = logging.getLogger(name)
        logger.setLevel(logging.CRITICAL)
        logger.propagate = False


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_disposable_database_url(database_url: str) -> None:
    """Refuse non-loopback or non-empty databases before anything is migrated or written."""
    from sqlalchemy import create_engine, inspect, make_url

    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        host = (url.host or "").strip("[]").lower()
        elsewhere = {"host", "hostaddr", "service", "servicefile"} & url.query.keys()   # these win over the host of the URL
        if host not in _LOOPBACK_HOSTS or elsewhere:
            raise ValueError(
                f"Refusing --database-url with non-loopback host {url.host!r}; "
                "use a disposable local database on 127.0.0.1, localhost, or ::1."
            )
    engine = create_engine(database_url)
    try:
        tables = inspect(engine).get_table_names()
        if tables:
            raise ValueError(
                f"Refusing --database-url because the database is not empty "
                f"(found {len(tables)} existing table(s), e.g. {tables[0]!r}); "
                "point --database-url at a fresh, empty disposable database."
            )
    finally:
        engine.dispose()


def run_suite(
    repo: Path,
    port: int,
    database_url: str | None,
    skip_browser: bool,
    build_web: bool,
    verbose: bool,
) -> int:
    if database_url is not None:
        validate_disposable_database_url(database_url)
    repo = repo.resolve()
    if str(repo) not in sys.path:
        sys.path.insert(0, str(repo))

    import blastradius.server.app as app_mod
    from blastradius.server.app import create_app
    from blastradius.server.auth import create_session
    from blastradius.server.config import Settings
    from blastradius.server.models import (
        Analysis,
        AnalysisArtifact,
        AnalysisFeedback,
        AttackPath,
        AttackPathHop,
        AuditEvent,
        Finding,
        GitHubInstallation,
        GitHubRun,
        Invitation,
        Membership,
        Organization,
        ProductEvent,
        Project,
        RepositoryConnection,
        Usage,
        User,
    )

    web_dist = repo / "web" / "dist"
    node_bin: str | None = None
    if not skip_browser or build_web or not (web_dist / "index.html").exists():
        node_bin, npm_bin = _find_node()
        if build_web or not (web_dist / "index.html").exists():
            env = os.environ.copy()
            env["PATH"] = f"{Path(node_bin).parent}:{env.get('PATH', '')}"
            subprocess.run([npm_bin, "run", "build"], cwd=repo / "web", env=env, check=True)

    tmp = Path(tempfile.mkdtemp(prefix="br-two-ws-"))
    db_url = database_url or f"sqlite:///{tmp / 'test.db'}"
    base_url = f"http://127.0.0.1:{port}"
    settings = Settings(
        environment="test",
        auth_mode="demo",
        public_url=base_url,
        data_dir=tmp / "data",
        database_url=db_url,
        static_dir=web_dist,
        rate_limit=10000,
        auth_rate_limit=10000,
    )

    def _no_demos(_settings: Settings) -> dict[tuple[str, str], dict[str, Any]]:
        return {}

    setattr(app_mod, "build_demos", _no_demos)
    app = create_app(settings)
    _configure_logging(verbose)

    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="info" if verbose else "critical",
            access_log=verbose,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    results: list[CheckResult] = []
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{base_url}/api/me", timeout=1).status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Local BlastRadius server did not become ready")
        _configure_logging(verbose)

        def make_user(
            db: Session, subject: str, name: str, email: str, verified: bool = True
        ) -> tuple[str, Cred]:
            u = User(
                issuer="https://idp.local.test",
                subject=subject,
                name=name,
                email=email,
                email_verified=verified,
            )
            db.add(u)
            db.flush()
            resp = Response()
            sess = create_session(resp, db, settings, u.id, oidc_authenticated=True)
            db.flush()
            cookie = SimpleCookie(resp.headers["set-cookie"])["br_session"].value
            return u.id, {
                "cookie": cookie,
                "csrf": sess.csrf_token,
                "user_id": u.id,
                "email": email,
            }

        def client_for(cred: Cred) -> httpx.Client:
            return httpx.Client(
                base_url=base_url,
                headers={"Origin": base_url, "X-CSRF-Token": cred["csrf"]},
                cookies={"br_session": cred["cookie"]},
                timeout=30,
            )

        with app.state.db.session(write=True) as db:
            org_a = Organization(name="Workspace Alpha", plan="team")
            org_b = Organization(name="Workspace Beta", plan="team")
            org_free = Organization(name="Workspace Free", plan="free")
            org_del = Organization(name="Workspace Deleted", plan="team")
            org_del_ui = Organization(name="Workspace Remove UI", plan="team")
            db.add_all([org_a, org_b, org_free, org_del, org_del_ui])
            db.flush()

            proj_a = Project(name="Alpha Core", organization_id=org_a.id)
            proj_b = Project(name="Beta Core", organization_id=org_b.id)
            proj_del = Project(name="Deleted Core", organization_id=org_del.id)
            db.add_all([proj_a, proj_b, proj_del])
            db.flush()

            a_owner_id, c_a_owner = make_user(db, "a-owner", "Alpha Owner", "a-owner@test.local")
            a_admin_id, c_a_admin = make_user(db, "a-admin", "Alpha Admin", "a-admin@test.local")
            a_admin2_id, c_a_admin2 = make_user(
                db, "a-admin2", "Alpha Admin Two", "a-admin2@test.local"
            )
            a_dev_id, c_a_dev = make_user(db, "a-dev", "Alpha Dev", "a-dev@test.local")
            a_view_id, c_a_view = make_user(db, "a-view", "Alpha Viewer", "a-view@test.local")
            b_owner_id, c_b_owner = make_user(db, "b-owner", "Beta Owner", "b-owner@test.local")
            del_owner_id, c_del_owner = make_user(
                db, "del-owner", "Del Owner", "del-owner@test.local"
            )
            del_owner2_id, c_del_owner2 = make_user(
                db, "del-owner2", "Del Owner Two", "del-owner2@test.local"
            )
            _, c_inv_ok = make_user(db, "inv-ok", "Invitee Ok", "inv-ok@test.local")
            _, c_inv_wrong = make_user(db, "inv-wrong", "Wrong User", "wrong@test.local")
            _, c_inv_race = make_user(db, "inv-race", "Race User", "race@test.local")

            db.add_all(
                [
                    Membership(user_id=a_owner_id, organization_id=org_a.id, role="owner"),
                    Membership(user_id=a_admin_id, organization_id=org_a.id, role="admin"),
                    Membership(user_id=a_admin2_id, organization_id=org_a.id, role="admin"),
                    Membership(user_id=a_dev_id, organization_id=org_a.id, role="developer"),
                    Membership(user_id=a_view_id, organization_id=org_a.id, role="viewer"),
                    Membership(user_id=a_owner_id, organization_id=org_free.id, role="owner"),
                    Membership(user_id=b_owner_id, organization_id=org_b.id, role="owner"),
                    Membership(user_id=del_owner_id, organization_id=org_del.id, role="owner"),
                    Membership(user_id=del_owner2_id, organization_id=org_del.id, role="owner"),
                    Membership(user_id=del_owner_id, organization_id=org_del_ui.id, role="owner"),
                ]
            )
            org_a_id, org_b_id, org_free_id = org_a.id, org_b.id, org_free.id
            org_del_id, org_del_ui_id = org_del.id, org_del_ui.id
            proj_a_id, proj_b_id, proj_del_id = proj_a.id, proj_b.id, proj_del.id

        h_a_owner = client_for(c_a_owner)
        h_a_admin = client_for(c_a_admin)
        h_a_admin2 = client_for(c_a_admin2)
        h_a_dev = client_for(c_a_dev)
        h_a_view = client_for(c_a_view)
        h_b_owner = client_for(c_b_owner)
        h_del_owner = client_for(c_del_owner)
        h_inv_ok = client_for(c_inv_ok)
        h_inv_wrong = client_for(c_inv_wrong)

        safe_tf = (repo / "examples" / "safe" / "main.tf").read_text()
        vuln_tf = (repo / "examples" / "vulnerable" / "main.tf").read_text()

        def run_analysis(client: httpx.Client, pid: str, after_tf: str) -> str:
            r = client.post(
                "/api/analyses",
                json={
                    "project_id": pid,
                    "before_files": {"main.tf": safe_tf},
                    "after_files": {"main.tf": after_tf},
                    "base_label": "main",
                    "candidate_label": "pr",
                },
            )
            assert r.status_code in (200, 201, 202), r.text
            aid = str(r.json()["id"])
            for _ in range(80):
                data: dict[str, Any] = client.get(f"/api/analyses/{aid}").json()
                st = data.get("status")
                if st == "succeeded":
                    return aid
                if st == "failed":
                    raise RuntimeError(
                        f"Analysis {aid} failed (error={data.get('error')!r}). "
                        "BlastRadius must be installed in the active Python environment "
                        "(e.g. `pip install -e .`); PYTHONPATH alone is not enough because "
                        "analyses run in isolated Python."
                    )
                time.sleep(0.15)
            raise RuntimeError(f"Analysis {aid} did not finish within timeout")

        ana_a1 = run_analysis(h_a_owner, proj_a_id, vuln_tf)  # BLOCK (approvable)
        ana_a2 = run_analysis(h_a_owner, proj_a_id, safe_tf)  # SAFE
        ana_a_del_race = run_analysis(h_a_owner, proj_a_id, vuln_tf)  # BLOCK (delete race)
        ana_b1 = run_analysis(h_b_owner, proj_b_id, safe_tf)
        ghost = str(uuid.uuid4())

        # 1a. Cross-workspace API isolation (B vs A == ghost 404), incl. approvals & export
        foreign_routes: list[tuple[str, str, str, dict[str, Any] | None]] = [
            (
                "GET",
                f"/api/organizations/{org_a_id}/members",
                f"/api/organizations/{ghost}/members",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/invitations",
                f"/api/organizations/{ghost}/invitations",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/audit",
                f"/api/organizations/{ghost}/audit",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/approvals?format=json",
                f"/api/organizations/{ghost}/approvals?format=json",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/approvals?format=csv",
                f"/api/organizations/{ghost}/approvals?format=csv",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/usage",
                f"/api/organizations/{ghost}/usage",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/billing",
                f"/api/organizations/{ghost}/billing",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/overview",
                f"/api/organizations/{ghost}/overview",
                None,
            ),
            (
                "GET",
                f"/api/organizations/{org_a_id}/policy",
                f"/api/organizations/{ghost}/policy",
                None,
            ),
            ("GET", f"/api/projects/{proj_a_id}/analyses", f"/api/projects/{ghost}/analyses", None),
            ("GET", f"/api/projects/{proj_a_id}/policy", f"/api/projects/{ghost}/policy", None),
            ("GET", f"/api/projects/{proj_a_id}/github", f"/api/projects/{ghost}/github", None),
            (
                "GET",
                f"/api/projects/{proj_a_id}/github/health",
                f"/api/projects/{ghost}/github/health",
                None,
            ),
            ("GET", f"/api/analyses/{ana_a1}", f"/api/analyses/{ghost}", None),
            (
                "GET",
                f"/api/analyses/{ana_a1}/approvals",
                f"/api/analyses/{ghost}/approvals",
                None,
            ),
            (
                "POST",
                f"/api/analyses/{ana_a1}/approvals",
                f"/api/analyses/{ghost}/approvals",
                {"reason": "Cross-workspace approval attempt"},
            ),
            (
                "GET",
                f"/api/analyses/{ana_a1}/report?format=web",
                f"/api/analyses/{ghost}/report?format=web",
                None,
            ),
            (
                "GET",
                f"/api/analyses/{ana_a1}/report?format=json",
                f"/api/analyses/{ghost}/report?format=json",
                None,
            ),
            (
                "GET",
                f"/api/analyses/{ana_a1}/report?format=markdown",
                f"/api/analyses/{ghost}/report?format=markdown",
                None,
            ),
            (
                "GET",
                f"/api/analyses/{ana_a1}/report?format=sarif",
                f"/api/analyses/{ghost}/report?format=sarif",
                None,
            ),
            ("GET", f"/api/analyses/{ana_a1}/findings", f"/api/analyses/{ghost}/findings", None),
            ("GET", f"/api/analyses/{ana_a1}/paths", f"/api/analyses/{ghost}/paths", None),
            (
                "GET",
                f"/api/analyses/compare?left={ana_a1}&right={ana_a2}",
                f"/api/analyses/compare?left={ghost}&right={ana_b1}",
                None,
            ),
            ("DELETE", f"/api/analyses/{ana_a1}", f"/api/analyses/{ghost}", None),
            ("DELETE", f"/api/organizations/{org_a_id}", f"/api/organizations/{ghost}", None),
        ]
        mismatches = []
        for method, f_url, g_url, payload in foreign_routes:
            rf = h_b_owner.request(method, f_url, json=payload)
            rg = h_b_owner.request(method, g_url, json=payload)
            if rf.status_code != 404 or rg.status_code != 404 or rf.text != rg.text:
                mismatches.append((method, f_url, rf.status_code, rg.status_code))
        _add_result(
            results,
            "1a",
            "Cross-workspace API isolation (B vs A == ghost 404, incl. approvals & export)",
            not mismatches,
            str(mismatches[:3]) if mismatches else f"{len(foreign_routes)} routes",
        )

        # 1b. Operator APIs blocked for all workspace roles
        op_fail = []
        for label, cl in [("A-owner", h_a_owner), ("A-admin", h_a_admin), ("B-owner", h_b_owner)]:
            r = cl.get(f"/api/admin/workspaces/{org_a_id}")
            if r.status_code != 403:
                op_fail.append((label, r.status_code))
        _add_result(
            results, "1b", "Operator APIs refused for non-operators", not op_fail, str(op_fail)
        )

        # 2a. Role matrix in A
        role_fail = []
        if (
            h_a_view.post(
                "/api/analyses",
                json={
                    "project_id": proj_a_id,
                    "before_files": {"main.tf": safe_tf},
                    "after_files": {"main.tf": safe_tf},
                },
            ).status_code
            != 403
        ):
            role_fail.append("viewer-post-analysis")
        if (
            h_a_dev.post(
                "/api/projects", json={"organization_id": org_a_id, "name": "Nope"}
            ).status_code
            != 403
        ):
            role_fail.append("dev-post-project")
        if h_a_admin.get(f"/api/organizations/{org_a_id}/billing").status_code != 403:
            role_fail.append("admin-get-billing")
        for label, cl in [("admin", h_a_admin), ("dev", h_a_dev), ("viewer", h_a_view)]:
            if cl.delete(f"/api/organizations/{org_a_id}").status_code != 403:
                role_fail.append(f"{label}-delete-org")
        if (
            h_a_admin.patch(
                f"/api/organizations/{org_a_id}/members/{a_owner_id}", json={"role": "viewer"}
            ).status_code
            != 403
        ):
            role_fail.append("admin-demote-owner")
        if (
            h_a_owner.delete(f"/api/organizations/{org_a_id}/members/{a_owner_id}").status_code
            != 409
        ):
            role_fail.append("last-owner-protection")
        _add_result(
            results,
            "2a",
            "Role matrix in A matches docs/organizations.md",
            not role_fail,
            str(role_fail),
        )

        # 2b. Approvals: roles, concurrent managers, live demotion/removal, delete race
        app_fail = []
        alpha_reason_owner = "ALPHA_SECRET_APPROVAL_OWNER_CHANGE_TICKET_101"
        alpha_reason_admin = "ALPHA_SECRET_APPROVAL_ADMIN_CHANGE_TICKET_102"

        for label, cl in [("dev", h_a_dev), ("viewer", h_a_view)]:
            if cl.get(f"/api/analyses/{ana_a1}/approvals").status_code != 200:
                app_fail.append(f"{label}-list-approvals-not-200")
            if (
                cl.post(
                    f"/api/analyses/{ana_a1}/approvals",
                    json={"reason": f"{label} should not approve"},
                ).status_code
                != 403
            ):
                app_fail.append(f"{label}-post-approval-not-403")

        def post_approval(cred_and_reason: tuple[Cred, str]) -> int:
            cred, reason = cred_and_reason
            with client_for(cred) as cl:
                return cl.post(
                    f"/api/analyses/{ana_a1}/approvals", json={"reason": reason}
                ).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            two_mgr_codes = sorted(
                pool.map(
                    post_approval,
                    [(c_a_owner, alpha_reason_owner), (c_a_admin, alpha_reason_admin)],
                )
            )
        if two_mgr_codes != [201, 201]:
            app_fail.append(f"two-managers-concurrent-{two_mgr_codes}")
        listed = h_a_owner.get(f"/api/analyses/{ana_a1}/approvals").json().get("approvals", [])
        if len(listed) != 2:
            app_fail.append(f"expected-2-approvals-got-{len(listed)}")

        # Role lowered in between (admin2 -> developer) -> immediate 403 on POST
        assert (
            h_a_owner.patch(
                f"/api/organizations/{org_a_id}/members/{a_admin2_id}",
                json={"role": "developer"},
            ).status_code
            == 200
        )
        if (
            h_a_admin2.post(
                f"/api/analyses/{ana_a1}/approvals",
                json={"reason": "Demoted admin should fail"},
            ).status_code
            != 403
        ):
            app_fail.append("demoted-admin-approval-not-403")

        # Removed member -> immediate 404 (identical to ghost) on GET and POST
        assert h_a_owner.delete(
            f"/api/organizations/{org_a_id}/members/{a_admin2_id}"
        ).status_code in (200, 204)
        r_rem_get = h_a_admin2.get(f"/api/analyses/{ana_a1}/approvals")
        r_rem_ghost_get = h_a_admin2.get(f"/api/analyses/{ghost}/approvals")
        if r_rem_get.status_code != 404 or r_rem_get.text != r_rem_ghost_get.text:
            app_fail.append(f"removed-member-get-approval-{r_rem_get.status_code}")
        r_rem_post = h_a_admin2.post(
            f"/api/analyses/{ana_a1}/approvals", json={"reason": "Removed member"}
        )
        r_rem_ghost_post = h_a_admin2.post(
            f"/api/analyses/{ghost}/approvals", json={"reason": "Removed member"}
        )
        if r_rem_post.status_code != 404 or r_rem_post.text != r_rem_ghost_post.text:
            app_fail.append(f"removed-member-post-approval-{r_rem_post.status_code}")

        # Approval at the exact moment when the result is deleted
        barrier = threading.Barrier(2)

        def race_approve() -> int:
            with client_for(c_a_owner) as cl:
                barrier.wait(timeout=5)
                return cl.post(
                    f"/api/analyses/{ana_a_del_race}/approvals",
                    json={"reason": "Race against delete"},
                ).status_code

        def race_delete() -> int:
            with client_for(c_a_admin) as cl:
                barrier.wait(timeout=5)
                return cl.delete(f"/api/analyses/{ana_a_del_race}").status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_app = pool.submit(race_approve)
            f_del = pool.submit(race_delete)
            c_app, c_del = f_app.result(), f_del.result()
        if c_app not in (201, 404) or c_del not in (200, 204):
            app_fail.append(f"approve-vs-delete-race-{(c_app, c_del)}")
        if h_a_owner.get(f"/api/analyses/{ana_a_del_race}/approvals").status_code != 404:
            app_fail.append("deleted-analysis-approvals-still-readable")

        _add_result(
            results,
            "2b",
            "Approvals: roles, concurrent managers, live demotion/removal, delete race",
            not app_fail,
            str(app_fail) if app_fail else f"concurrent={two_mgr_codes}, del_race={(c_app, c_del)}",
        )

        # 2c. Approvals export (JSON & CSV): roles, plan gating, formula behind blanks, org= link
        exp_fail = []
        # Seed a leading-space formula approval event directly to verify CSV formula hardening
        with app.state.db.session(write=True) as db:
            db.add(
                AuditEvent(
                    id=f"formula-{uuid.uuid4().hex[:8]}",
                    organization_id=org_a_id,
                    actor=a_owner_id,
                    action="analysis.approved",
                    target_id=ana_a1,
                    details={
                        "reason": ' =HYPERLINK("https://evil.example","Click")',
                        "decision": "BLOCK CHANGE",
                        "candidate_sha": None,
                        "project_id": proj_a_id,
                    },
                    created_at=time.time(),
                )
            )
        for fmt in ("json", "csv"):
            for label, cl in [("dev", h_a_dev), ("viewer", h_a_view)]:
                if (
                    cl.get(f"/api/organizations/{org_a_id}/approvals?format={fmt}").status_code
                    != 403
                ):
                    exp_fail.append(f"{label}-export-{fmt}-not-403")
            if (
                h_a_owner.get(
                    f"/api/organizations/{org_free_id}/approvals?format={fmt}"
                ).status_code
                != 402
            ):
                exp_fail.append(f"free-export-{fmt}-not-402")
            if (
                httpx.get(
                    f"{base_url}/api/organizations/{org_a_id}/approvals?format={fmt}"
                ).status_code
                != 401
            ):
                exp_fail.append(f"anon-export-{fmt}-not-401")

        r_exp_json = h_a_owner.get(f"/api/organizations/{org_a_id}/approvals?format=json")
        r_exp_csv = h_a_admin.get(f"/api/organizations/{org_a_id}/approvals?format=csv")
        if r_exp_json.status_code != 200 or r_exp_csv.status_code != 200:
            exp_fail.append(f"export-status-{(r_exp_json.status_code, r_exp_csv.status_code)}")
        else:
            rows_json: list[dict[str, Any]] = r_exp_json.json().get("approvals", [])
            live_links = [row.get("link") for row in rows_json if row.get("analysis_id") == ana_a1]
            if not live_links or not all(
                isinstance(lk, str) and f"organization={org_a_id}" in lk for lk in live_links
            ):
                exp_fail.append("export-link-missing-organization")
            if not r_exp_csv.content.startswith(b"\xef\xbb\xbf"):
                exp_fail.append("csv-missing-bom")
            if "no-store" not in r_exp_csv.headers.get("cache-control", ""):
                exp_fail.append("csv-missing-no-store")
            csv_rows = list(csv.reader(io.StringIO(r_exp_csv.content.decode("utf-8-sig"))))
            formula_cells = [r[7] for r in csv_rows[1:] if "HYPERLINK" in r[7]]
            if not formula_cells or not formula_cells[0].startswith("'"):
                exp_fail.append(f"csv-blank-formula-unescaped-{formula_cells}")
        _add_result(
            results,
            "2c",
            "Approvals export (JSON & CSV): roles, plan gating, org= link, formula escaping",
            not exp_fail,
            str(exp_fail),
        )

        # 3. Invitations lifecycle + race + deleted org + two-owner concurrent DELETE
        inv_fail = []
        if (
            h_a_owner.post(
                f"/api/organizations/{org_a_id}/invitations",
                json={"email": "x@test.local", "role": "owner"},
            ).status_code
            != 422
        ):
            inv_fail.append("owner-invite-not-422")
        r_inv = h_a_owner.post(
            f"/api/organizations/{org_a_id}/invitations",
            json={"email": "inv-ok@test.local", "role": "viewer"},
        )
        assert r_inv.status_code == 201, r_inv.text
        tok_ok = str(r_inv.json()["invitation_url"]).split("#token=", 1)[1]
        if h_inv_wrong.post("/api/invitations/accept", json={"token": tok_ok}).status_code != 404:
            inv_fail.append("wrong-account-not-404")
        r_so = httpx.post(
            f"{base_url}/api/invitations/accept",
            json={"token": tok_ok},
            headers={"Origin": base_url},
        )
        if r_so.status_code not in (401, 403):
            inv_fail.append(f"signed-out-{r_so.status_code}")
        if h_inv_ok.post("/api/invitations/accept", json={"token": tok_ok}).status_code != 200:
            inv_fail.append("first-accept-not-200")
        if h_inv_ok.post("/api/invitations/accept", json={"token": tok_ok}).status_code != 404:
            inv_fail.append("second-accept-not-404")

        r_race = h_a_owner.post(
            f"/api/organizations/{org_a_id}/invitations",
            json={"email": "race@test.local", "role": "viewer"},
        )
        tok_race = str(r_race.json()["invitation_url"]).split("#token=", 1)[1]

        def accept_once(_: int) -> int:
            with client_for(c_inv_race) as cl:
                return cl.post("/api/invitations/accept", json={"token": tok_race}).status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            race_codes = list(pool.map(accept_once, range(8)))
        if race_codes.count(200) != 1 or race_codes.count(404) != 7:
            inv_fail.append(f"race-{race_codes}")

        # Pending invite + every workspace data type promised deleted + two-owner concurrent DELETE
        r_del_inv = h_del_owner.post(
            f"/api/organizations/{org_del_id}/invitations",
            json={"email": "wrong@test.local", "role": "viewer"},
        )
        tok_del = str(r_del_inv.json()["invitation_url"]).split("#token=", 1)[1]

        ana_del = run_analysis(h_del_owner, proj_del_id, vuln_tf)
        r_del_app = h_del_owner.post(
            f"/api/analyses/{ana_del}/approvals",
            json={"reason": "DEL_WORKSPACE_SECRET_REASON_MUST_BE_SCRUBBED"},
        )
        assert r_del_app.status_code == 201, r_del_app.text
        del_approval_id = str(r_del_app.json()["approval"]["id"])

        del_inst_id = int(uuid.uuid4().int % 900_000_000) + 100_000_000
        del_repo_id = int(uuid.uuid4().int % 900_000_000) + 100_000_000
        del_conn_id = str(uuid.uuid4())
        del_run_id = f"run-{uuid.uuid4().hex[:12]}"
        with app.state.db.session(write=True) as db:
            db.add(
                AnalysisFeedback(
                    analysis_id=ana_del,
                    project_id=proj_del_id,
                    organization_id=org_del_id,
                    user_id=del_owner_id,
                    useful=True,
                    message="Workspace feedback to delete",
                )
            )
            db.add(
                ProductEvent(
                    name="analysis_viewed",
                    user_id=del_owner_id,
                    organization_id=org_del_id,
                    project_id=proj_del_id,
                    analysis_id=ana_del,
                )
            )
            db.add(
                GitHubInstallation(
                    id=del_inst_id,
                    organization_id=org_del_id,
                    account_id=del_inst_id,
                    account_login="del-org-gh",
                )
            )
            db.flush()
            db.add(
                RepositoryConnection(
                    id=del_conn_id,
                    installation_id=del_inst_id,
                    project_id=proj_del_id,
                    repository_id=del_repo_id,
                    full_name="del-org-gh/infra",
                    created_by=del_owner_id,
                )
            )
            db.flush()
            db.add(
                GitHubRun(
                    id=del_run_id,
                    connection_id=del_conn_id,
                    analysis_id=ana_del,
                    pull_number=1,
                    base_sha="a" * 40,
                    head_sha="b" * 40,
                    head_repository_id=del_repo_id,
                    base_ref="main",
                    head_ref="pr-1",
                )
            )

        def count_del_rows(db: Session) -> dict[str, int]:
            path_ids = select(AttackPath.id).where(AttackPath.analysis_id == ana_del)
            return {
                "organizations": int(
                    db.scalar(
                        select(func.count())
                        .select_from(Organization)
                        .where(Organization.id == org_del_id)
                    )
                    or 0
                ),
                "memberships": int(
                    db.scalar(
                        select(func.count())
                        .select_from(Membership)
                        .where(Membership.organization_id == org_del_id)
                    )
                    or 0
                ),
                "projects": int(
                    db.scalar(
                        select(func.count())
                        .select_from(Project)
                        .where(Project.organization_id == org_del_id)
                    )
                    or 0
                ),
                "analyses": int(
                    db.scalar(
                        select(func.count())
                        .select_from(Analysis)
                        .where(Analysis.organization_id == org_del_id)
                    )
                    or 0
                ),
                "findings": int(
                    db.scalar(
                        select(func.count())
                        .select_from(Finding)
                        .where(Finding.analysis_id == ana_del)
                    )
                    or 0
                ),
                "attack_paths": int(
                    db.scalar(
                        select(func.count())
                        .select_from(AttackPath)
                        .where(AttackPath.analysis_id == ana_del)
                    )
                    or 0
                ),
                "attack_path_hops": int(
                    db.scalar(
                        select(func.count())
                        .select_from(AttackPathHop)
                        .where(AttackPathHop.path_id.in_(path_ids))
                    )
                    or 0
                ),
                "analysis_artifacts": int(
                    db.scalar(
                        select(func.count())
                        .select_from(AnalysisArtifact)
                        .where(AnalysisArtifact.analysis_id == ana_del)
                    )
                    or 0
                ),
                "usage": int(
                    db.scalar(
                        select(func.count())
                        .select_from(Usage)
                        .where(Usage.organization_id == org_del_id)
                    )
                    or 0
                ),
                "invitations": int(
                    db.scalar(
                        select(func.count())
                        .select_from(Invitation)
                        .where(Invitation.organization_id == org_del_id)
                    )
                    or 0
                ),
                "analysis_feedback": int(
                    db.scalar(
                        select(func.count())
                        .select_from(AnalysisFeedback)
                        .where(AnalysisFeedback.organization_id == org_del_id)
                    )
                    or 0
                ),
                "product_events": int(
                    db.scalar(
                        select(func.count())
                        .select_from(ProductEvent)
                        .where(ProductEvent.organization_id == org_del_id)
                    )
                    or 0
                ),
                "github_installations": int(
                    db.scalar(
                        select(func.count())
                        .select_from(GitHubInstallation)
                        .where(GitHubInstallation.organization_id == org_del_id)
                    )
                    or 0
                ),
                "repository_connections": int(
                    db.scalar(
                        select(func.count())
                        .select_from(RepositoryConnection)
                        .where(RepositoryConnection.id == del_conn_id)
                    )
                    or 0
                ),
                "github_runs": int(
                    db.scalar(
                        select(func.count())
                        .select_from(GitHubRun)
                        .where(GitHubRun.id == del_run_id)
                    )
                    or 0
                ),
            }

        with app.state.db.session(write=False) as db:
            before_del = count_del_rows(db)
        missing_before = [tbl for tbl, cnt in before_del.items() if cnt < 1]
        if missing_before:
            inv_fail.append(f"unseeded-before-delete-{missing_before}")

        def delete_org(cred: Cred) -> int:
            with client_for(cred) as cl:
                return cl.delete(f"/api/organizations/{org_del_id}").status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            del_race = sorted(pool.map(delete_org, [c_del_owner, c_del_owner2]))
        if del_race != [204, 404]:
            inv_fail.append(f"two-owner-delete-race-{del_race}")
        if h_inv_wrong.post("/api/invitations/accept", json={"token": tok_del}).status_code != 404:
            inv_fail.append("deleted-org-invite-not-404")

        with app.state.db.session(write=False) as db:
            after_del = count_del_rows(db)
            leftover = {tbl: cnt for tbl, cnt in after_del.items() if cnt != 0}
            if leftover:
                inv_fail.append(f"leftover-after-delete-{leftover}")
            scrubbed = db.get(AuditEvent, del_approval_id)
            if (
                scrubbed is None
                or scrubbed.organization_id is not None
                or "reason" in scrubbed.details
            ):
                inv_fail.append("approval-reason-not-scrubbed-on-delete")
            if db.get(User, del_owner_id) is None:
                inv_fail.append("owner-user-deleted")
        _add_result(
            results,
            "3",
            "Invitation lifecycle, race, and full 15-table workspace deletion + reason scrubbing",
            not inv_fail,
            str(inv_fail) if inv_fail else f"15 tables -> 0 rows, race={del_race}",
        )

        # 4. Live demotion & removal
        rev_fail = []
        assert (
            h_a_owner.patch(
                f"/api/organizations/{org_a_id}/members/{a_dev_id}", json={"role": "viewer"}
            ).status_code
            == 200
        )
        if (
            h_a_dev.post(
                "/api/analyses",
                json={
                    "project_id": proj_a_id,
                    "before_files": {"main.tf": safe_tf},
                    "after_files": {"main.tf": safe_tf},
                },
            ).status_code
            != 403
        ):
            rev_fail.append("demoted-dev-not-403")
        assert h_a_owner.delete(
            f"/api/organizations/{org_a_id}/members/{a_dev_id}"
        ).status_code in (200, 204)
        if h_a_dev.get(f"/api/analyses/{ana_a1}").status_code != 404:
            rev_fail.append("removed-dev-not-404")
        _add_result(
            results,
            "4",
            "Live demotion & removal take effect immediately",
            not rev_fail,
            str(rev_fail),
        )

        # 5. Sessions & no-store caching
        sess_fail = []
        r_me = h_a_view.get("/api/me")
        if "no-store" not in r_me.headers.get("cache-control", ""):
            sess_fail.append("missing-no-store")
        assert h_a_view.post("/api/auth/logout").status_code == 200
        if h_a_view.get(f"/api/analyses/{ana_a1}").status_code != 401:
            sess_fail.append("replayed-cookie-not-401")
        _add_result(
            results,
            "5",
            "Sign-out invalidates replayed cookie + Cache-Control: no-store",
            not sess_fail,
            str(sess_fail),
        )

        # 6. Browser checks (Playwright) — isolation, approvals UI, export, delete workspace
        if not skip_browser:
            assert node_bin is not None
            chromium_path = _find_chromium()
            launch_opts: dict[str, Any] = {
                "headless": True,
                "args": ["--no-sandbox", "--disable-gpu"],
            }
            if chromium_path:
                launch_opts["executablePath"] = chromium_path
            pw_script = tmp / "browser.mjs"
            pw_script.write_text(
                f"""
import {{ chromium }} from {json.dumps(str(repo / "web" / "node_modules" / "playwright" / "index.mjs"))};
import fs from 'node:fs';
const BASE = {json.dumps(base_url)};
const B_COOKIE = {json.dumps(c_b_owner["cookie"])};
const B_CSRF = {json.dumps(c_b_owner["csrf"])};
const A_OWNER_COOKIE = {json.dumps(c_a_owner["cookie"])};
const A_ADMIN_COOKIE = {json.dumps(c_a_admin["cookie"])};
const DEL_OWNER_COOKIE = {json.dumps(c_del_owner["cookie"])};
const ORG_A = {json.dumps(org_a_id)};
const ORG_B = {json.dumps(org_b_id)};
const ORG_FREE = {json.dumps(org_free_id)};
const ORG_DEL_UI = {json.dumps(org_del_ui_id)};
const PROJ_A = {json.dumps(proj_a_id)};
const PROJ_B = {json.dumps(proj_b_id)};
const ANA_A1 = {json.dumps(ana_a1)};
const GHOST = {json.dumps(ghost)};
const SECRET_REASON = {json.dumps(alpha_reason_owner)};

const browser = await chromium.launch({json.dumps(launch_opts)});
const out = [];
const pageErrors = [];
try {{

// 6a. Foreign vs ghost URLs as Workspace B owner
const ctxB = await browser.newContext({{ viewport: {{ width: 1440, height: 900 }} }});
await ctxB.addCookies([{{ name: 'br_session', value: B_COOKIE, url: BASE }}]);
const pageB = await ctxB.newPage();
pageB.on('pageerror', e => pageErrors.push(e.message));

await pageB.goto(`${{BASE}}/dashboard?organization=${{ORG_A}}`, {{ waitUntil: 'networkidle' }});
const foreignText = await pageB.locator('body').innerText();
out.push({{ check: 'foreign_no_alpha_leak', ok: !foreignText.includes('Workspace Alpha') && !foreignText.includes('Alpha Core') }});

// 6b. Workspace B opens A's analysis in browser vs ghost UUID
await pageB.goto(`${{BASE}}/dashboard?organization=${{ORG_B}}&project=${{PROJ_B}}&analysis=${{ANA_A1}}`, {{ waitUntil: 'networkidle' }});
const foreignAnaText = await pageB.locator('body').innerText();
await pageB.goto(`${{BASE}}/dashboard?organization=${{ORG_B}}&project=${{PROJ_B}}&analysis=${{GHOST}}`, {{ waitUntil: 'networkidle' }});
const ghostAnaText = await pageB.locator('body').innerText();
const stripRef = s => s.replace(/Reference:\\s*[0-9a-f-]+/gi, 'Reference: <id>');
out.push({{
  check: 'foreign_analysis_approvals_web_identical_to_ghost',
  ok: !foreignAnaText.includes(SECRET_REASON) && !foreignAnaText.includes('Who approved this change') && stripRef(foreignAnaText) === stripRef(ghostAnaText),
}});

const browserApi = await pageB.evaluate(async ({{ anaA, ghost, csrf }}) => {{
  const req = async (url, method = 'GET', body = undefined) => {{
    const r = await fetch(url, {{
      method,
      headers: body ? {{ 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }} : {{}},
      body: body ? JSON.stringify(body) : undefined,
    }});
    return {{ status: r.status, text: await r.text() }};
  }};
  return {{
    getA: await req(`/api/analyses/${{anaA}}/approvals`),
    getG: await req(`/api/analyses/${{ghost}}/approvals`),
    postA: await req(`/api/analyses/${{anaA}}/approvals`, 'POST', {{ reason: 'browser B attempt' }}),
    postG: await req(`/api/analyses/${{ghost}}/approvals`, 'POST', {{ reason: 'browser B attempt' }}),
  }};
}}, {{ anaA: ANA_A1, ghost: GHOST, csrf: B_CSRF }});
out.push({{
  check: 'browser_fetch_approvals_b_vs_ghost_identical',
  ok: browserApi.getA.status === 404 && browserApi.getA.text === browserApi.getG.text
      && browserApi.postA.status === 404 && browserApi.postA.text === browserApi.postG.text,
  browserApi,
}});

// 6c. Operator page refusal
await pageB.goto(`${{BASE}}/operator`, {{ waitUntil: 'networkidle' }});
const opText = await pageB.locator('body').innerText();
out.push({{ check: 'operator_refusal', ok: opText.includes('Platform operator access is required') }});

// 6d. Workspace A owner: saved approvals + Team page download buttons (CSV & JSON) + Free hides them
const ctxA = await browser.newContext({{ viewport: {{ width: 1440, height: 900 }}, acceptDownloads: true }});
await ctxA.addCookies([{{ name: 'br_session', value: A_OWNER_COOKIE, url: BASE }}]);
const pageA = await ctxA.newPage();
pageA.on('pageerror', e => pageErrors.push(e.message));
await pageA.goto(`${{BASE}}/dashboard?organization=${{ORG_A}}&project=${{PROJ_A}}&analysis=${{ANA_A1}}`, {{ waitUntil: 'networkidle' }});
const aText = await pageA.locator('body').innerText();
out.push({{ check: 'owner_a_sees_saved_approvals', ok: aText.includes('Who approved this change') && aText.includes(SECRET_REASON) }});

await pageA.goto(`${{BASE}}/team?organization=${{ORG_A}}`, {{ waitUntil: 'networkidle' }});
const [csvDl] = await Promise.all([
  pageA.waitForEvent('download'),
  pageA.getByRole('button', {{ name: 'Download approvals (CSV)' }}).click(),
]);
const csvBuf = fs.readFileSync(await csvDl.path());
out.push({{ check: 'team_approvals_csv_download', ok: csvDl.suggestedFilename() === 'approvals.csv' && csvBuf[0] === 0xef && csvBuf[1] === 0xbb && csvBuf[2] === 0xbf }});

await pageA.goto(`${{BASE}}/team?organization=${{ORG_FREE}}`, {{ waitUntil: 'networkidle' }});
out.push({{ check: 'free_team_hides_approvals_download', ok: (await pageA.getByRole('button', {{ name: /Download approvals/i }}).count()) === 0 }});

// 6e. Non-owner (admin) does not see Delete workspace on /settings
const ctxAdmin = await browser.newContext({{ viewport: {{ width: 1440, height: 900 }} }});
await ctxAdmin.addCookies([{{ name: 'br_session', value: A_ADMIN_COOKIE, url: BASE }}]);
const pageAdmin = await ctxAdmin.newPage();
await pageAdmin.goto(`${{BASE}}/settings?organization=${{ORG_A}}`, {{ waitUntil: 'networkidle' }});
out.push({{ check: 'admin_hides_delete_workspace', ok: (await pageAdmin.locator('#delete-workspace-heading').count()) === 0 }});

// 6f. Owner deletes disposable workspace via /settings UI with normalized whitespace confirmation
const ctxDel = await browser.newContext({{ viewport: {{ width: 1440, height: 900 }} }});
await ctxDel.addCookies([{{ name: 'br_session', value: DEL_OWNER_COOKIE, url: BASE }}]);
const pageDel = await ctxDel.newPage();
pageDel.on('pageerror', e => pageErrors.push(e.message));
await pageDel.goto(`${{BASE}}/settings?organization=${{ORG_DEL_UI}}`, {{ waitUntil: 'networkidle' }});
const delSec = pageDel.locator('section[aria-labelledby="delete-workspace-heading"]');
await delSec.locator('input').fill('  Workspace   Remove   UI  ');
const delBtn = delSec.getByRole('button', {{ name: 'Delete workspace' }});
const enabledWithSpaces = !(await delBtn.isDisabled());
await delBtn.click();
await pageDel.waitForURL(url => url.pathname === '/dashboard' && !url.searchParams.get('organization'), {{ timeout: 10000 }});
out.push({{ check: 'owner_deletes_workspace_with_whitespace_norm', ok: enabledWithSpaces && pageDel.url().endsWith('/dashboard') }});

// 6g. Signed-out invitation strips #token= from URL
const ctxAnon = await browser.newContext();
const pageAnon = await ctxAnon.newPage();
await pageAnon.goto(`${{BASE}}/invitations/accept#token=${{'a'.repeat(43)}}`, {{ waitUntil: 'networkidle' }});
out.push({{ check: 'signed_out_strips_hash', ok: !pageAnon.url().includes('#token=') }});

out.push({{ check: 'zero_page_errors', ok: pageErrors.length === 0, pageErrors }});
console.log(JSON.stringify(out));
}} finally {{
  await browser.close();
}}
"""
            )
            proc = subprocess.run(
                [node_bin, str(pw_script)], capture_output=True, text=True, timeout=120
            )
            browser_ok = proc.returncode == 0
            detail = proc.stderr[:300] if not browser_ok else ""
            if browser_ok:
                items: list[dict[str, Any]] = json.loads(proc.stdout.strip())
                failed_items = [i for i in items if not i.get("ok")]
                browser_ok = not failed_items
                detail = str(failed_items) if failed_items else f"{len(items)} browser checks"
            _add_result(
                results,
                "6",
                "Real browser isolation, approvals UI/export, delete workspace, and hash stripping",
                browser_ok,
                detail,
            )

    finally:
        server.should_exit = True
        thread.join(timeout=5)
        shutil.rmtree(tmp, ignore_errors=True)

    failed = [r for r in results if not r["ok"]]
    print(f"\nSUMMARY: {len(results) - len(failed)}/{len(results)} passed, {len(failed)} failed")
    return 0 if not failed else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Local-only repeatable two-workspace security, approvals, and delete suite.",
        epilog=(
            "Note: Analyses run in isolated Python, so BlastRadius must be installed in the "
            "active Python environment (e.g. `pip install -e .`); PYTHONPATH alone is not enough."
        ),
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Path to local BlastRadius checkout (default: this repository)",
    )
    parser.add_argument("--port", type=int, default=8190, help="Loopback port on 127.0.0.1")
    parser.add_argument(
        "--database-url",
        default=None,
        help="Optional disposable local database URL (default: temporary SQLite)",
    )
    parser.add_argument(
        "--skip-browser", action="store_true", help="Skip Playwright browser checks"
    )
    parser.add_argument(
        "--build-web", action="store_true", help="Rebuild web/dist before starting the local server"
    )
    parser.add_argument(
        "--verbose", action="store_true", help="Show server and HTTP request logs during the run"
    )
    args = parser.parse_args()
    return run_suite(
        args.repo, args.port, args.database_url, args.skip_browser, args.build_web, args.verbose
    )


if __name__ == "__main__":
    raise SystemExit(main())
