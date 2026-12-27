from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
import logging
import posixpath
import threading
import time
from contextlib import contextmanager
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

pytest.importorskip("fastapi", reason="install .[server,dev] for GitHub App tests")
pytest.importorskip("sqlalchemy", reason="install .[server,dev] for GitHub App tests")

from authlib.jose import JsonWebKey, jwt
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError, OperationalError

from blastradius.brand import NAME
from blastradius.server.app import create_app
from blastradius.server.admin import assign_plan
from blastradius.server.config import Settings
from blastradius.server.events import event_summary
from blastradius.server.github_api import (
    GitHubAPI,
    GitHubError,
    READ_PERMISSIONS,
    WRITE_PERMISSIONS,
)
from blastradius.server.github_redelivery import (
    MAX_PAGES,
    MAX_PER_ROUND,
    MAX_REDELIVERIES,
    MissedDeliveries,
)
from blastradius.server.github_service import MAX_ATTEMPTS
from blastradius.server.github_failures import FAILURE_DETAILS, failure_details
from blastradius.server.github_publish import MARKER, publish, summary
from blastradius.server.github_routes import register_installation
from blastradius.server.github_types import PullEvent, Repository
from blastradius.server.models import (
    Analysis,
    GitHubDelivery,
    GitHubInstallation,
    GitHubRun,
    Membership,
    Organization,
    Project,
    RepositoryConnection,
    Usage,
)
from blastradius.server.persistence import cleanup
from blastradius.server.plans import PLANS
from blastradius.server.quotas import period
from tests.log_capture import capture_once

BASE = "a" * 40
HEAD = "b" * 40
ROOT = Path(__file__).resolve().parents[1]
TOKEN = "test-installation-secret-not-for-logs"


def git_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


class Provider:
    def __init__(self):
        self.permissions = dict(WRITE_PERMISSIONS)
        self.groups, self.single = [], []
        self.repository = {
            "id": 20,
            "full_name": "acme/infra",
            "owner": {"id": 30, "login": "acme"},
            "default_branch": "main",
        }
        self.pull = {
            "number": 1,
            "state": "open",
            "base": {"sha": BASE, "ref": "main", "repo": {"id": 20}},
            "head": {"sha": HEAD, "ref": "feature/network", "repo": {"id": 20}},
        }
        self.files = {
            BASE: (ROOT / "examples/safe/main.tf").read_bytes(),
            HEAD: (ROOT / "examples/vulnerable/main.tf").read_bytes(),
        }
        self.closed = []
        self.commits = {}
        self.details = {}
        self.checks = []
        self.comments = []
        self.requests = []
        self.writes = []
        self.truncated = False
        self.without_files = set()
        self.more = {}   # commit -> further files, as path and text
        self.elsewhere = {}   # commit -> path of its only file, in place of `entry_path`
        self.entry_path = "main.tf"
        self.entry_mode = "100644"
        self.modes = {}   # commit -> mode of its only file, in place of `entry_mode`
        self.transient_reads = 0
        self.uncertain_check = False
        self.uncertain_comment = False
        self.hidden_comment = False
        self.stale_at_pull = 0
        self.pull_reads = 0
        self.expiry = 3600
        self.denied_prefix = ""
        self.delivery_pages = [[]]
        self.listings = 0
        self.redelivery_status = 202
        self.redelivery_headers = {}

    def attempt(self, guid, status_code=502, minutes=5, redelivery=False, **changes):
        """One line of GitHub's delivery list; the test puts the newest first."""
        at = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        self.next_attempt = getattr(self, "next_attempt", 1000) + 1
        return {
            "id": self.next_attempt,
            "guid": guid,
            "delivered_at": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "redelivery": redelivery,
            "duration": 0.3,
            "status": "OK" if status_code < 400 else "Bad Gateway",
            "status_code": status_code,
            "event": "pull_request",
            "action": "opened",
            "installation_id": 10,
            "repository_id": 20,
            **changes,
        }

    def event(self, action="opened"):
        return {
            "action": action,
            "number": self.pull["number"],
            "installation": {"id": 10},
            "repository": {"id": 20},
            "pull_request": copy.deepcopy(self.pull),
        }

    def __call__(self, request):
        assert request.url.host == "api.github.com"
        path = request.url.path
        method = request.method
        self.requests.append((method, path))
        body = json.loads(request.content) if request.content else None
        if method != "GET" and not path.endswith("access_tokens"):
            self.writes.append((method, path, body))
        if self.denied_prefix and path.startswith(self.denied_prefix):
            return httpx.Response(403, json={"message": TOKEN})
        if method == "GET" and self.transient_reads:
            self.transient_reads -= 1
            return httpx.Response(503, json={"message": TOKEN})
        if path == "/app/hook/deliveries":
            assert request.url.params["per_page"] == "100"
            self.listings += 1
            page = int(request.url.params.get("cursor", "v1_0")[3:])
            following = (
                {"link": f'<https://api.github.com{path}?per_page=100&cursor=v1_{page + 1}>; rel="next"'}
                if page + 1 < len(self.delivery_pages)
                else {}
            )
            return httpx.Response(200, json=self.delivery_pages[page], headers=following)
        if path.startswith("/app/hook/deliveries/"):
            assert method == "POST" and path.endswith("/attempts")
            return httpx.Response(
                self.redelivery_status, json={}, headers=self.redelivery_headers
            )
        if path == "/app/installations/10":
            return httpx.Response(
                200,
                json={
                    "id": 10,
                    "app_id": 40,
                    "account": {"id": 30, "login": "acme"},
                    "permissions": self.permissions,
                    "suspended_at": None,
                },
            )
        if path == "/app/installations/10/access_tokens":
            assert body["repository_ids"] == [20]
            assert body["permissions"] in [READ_PERMISSIONS, WRITE_PERMISSIONS]
            expires = datetime.now(timezone.utc) + timedelta(seconds=self.expiry)
            return httpx.Response(
                201,
                json={
                    "token": TOKEN,
                    "expires_at": expires.isoformat(),
                    "permissions": body["permissions"],
                },
            )
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        if path == "/installation/repositories":
            return httpx.Response(200, json={"total_count": 1, "repositories": [self.repository]})
        prefix = f"/repos/{self.repository['full_name']}"
        if path == f"{prefix}/pulls":
            assert request.url.params["base"] == self.repository["default_branch"]
            assert request.url.params["state"] == "closed"
            assert request.url.params["per_page"] == "20"
            page = int(request.url.params["page"])
            headers = {"link": '<https://api.github.com/next>; rel="next"'} if len(self.closed) > page else {}
            return httpx.Response(200, json=self.closed[page - 1], headers=headers)
        if path.startswith(f"{prefix}/pulls/") and path in self.details:
            return httpx.Response(200, json=self.details[path])
        if path == f"{prefix}/pulls/{self.pull['number']}":
            self.pull_reads += 1
            pull = copy.deepcopy(self.pull)
            if self.stale_at_pull and self.pull_reads >= self.stale_at_pull:
                pull["head"]["sha"] = "c" * 40
            return httpx.Response(200, json=pull)
        if "/git/commits/" in path:
            sha = path.rsplit("/", 1)[1]
            return httpx.Response(200, json={"sha": sha, "tree": {"sha": sha}, **self.commits.get(sha, {})})
        if "/git/trees/" in path:
            sha = path.rsplit("/", 1)[1]
            data = self.files[sha]
            return httpx.Response(
                200,
                json={
                    "sha": sha,
                    "truncated": self.truncated,
                    "tree": [
                        {
                            "path": self.elsewhere.get(sha, self.entry_path),
                            "mode": self.modes.get(sha, self.entry_mode),
                            "type": "blob",
                            "sha": git_blob(data),
                            "size": len(data),
                        }
                    ] + [
                        {"path": path, "mode": "100644", "type": "blob", "sha": git_blob(text), "size": len(text)}
                        for path, text in self.more.get(sha, [])
                    ] if sha not in self.without_files else [],
                },
            )
        if "/git/blobs/" in path:
            sha = path.rsplit("/", 1)[1]
            data = next(data for data in self.files.values() if git_blob(data) == sha)
            return httpx.Response(
                200,
                json={
                    "sha": sha,
                    "size": len(data),
                    "encoding": "base64",
                    "content": base64.b64encode(data).decode(),
                },
            )
        if path.endswith("/check-runs") and method == "GET":
            return httpx.Response(
                200, json={"total_count": len(self.checks), "check_runs": self.checks}
            )
        if path == f"{prefix}/check-runs" and method == "POST":
            check = {**body, "id": 100 + len(self.checks), "app": {"id": 40}}
            self.checks.append(check)
            if self.uncertain_check:
                self.uncertain_check = False
                raise httpx.ReadTimeout(TOKEN)
            return httpx.Response(201, json=check)
        if "/check-runs/" in path and method == "PATCH":
            check = next(c for c in self.checks if str(c["id"]) == path.rsplit("/", 1)[1])
            check.update(body)
            return httpx.Response(200, json=check)
        if path == f"{prefix}/issues/{self.pull['number']}/comments":
            if method == "GET":
                return httpx.Response(200, json=[] if self.hidden_comment else self.comments)
            comment = {
                **body,
                "id": 200 + len(self.comments),
                "user": {"id": 60, "type": "Bot"},
                "performed_via_github_app": {"id": 40},
            }
            self.comments.append(comment)
            if self.uncertain_comment:
                self.uncertain_comment = False
                raise httpx.ReadTimeout(TOKEN)
            return httpx.Response(201, json=comment)
        if "/issues/comments/" in path and method == "PATCH":
            comment = next(c for c in self.comments if str(c["id"]) == path.rsplit("/", 1)[1])
            comment.update(body)
            return httpx.Response(200, json=comment)
        raise AssertionError(f"unexpected mocked request {method} {path}")


@pytest.fixture
def settings(tmp_path, request):
    key = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    pem = tmp_path / "github.pem"
    pem.write_bytes(key.as_pem(is_private=True))
    pem.chmod(0o600)
    values: dict = dict(
        environment="test",
        database_url=f"sqlite:///{tmp_path / 'db.sqlite'}",
        data_dir=tmp_path / "data",
        static_dir=tmp_path / "static",
        auth_mode="demo",
        public_url="http://testserver",
        rate_limit=1000,
        admin_enabled=True,
        github_app_id=40,
        github_app_slug="blastradius-test",
        github_private_key_file=pem,
        github_webhook_secret="test-secret-" * 4,
    )
    return Settings(**{**values, **getattr(request, "param", {})})


@pytest.fixture
def harness(settings, monkeypatch):
    provider = Provider()

    def factory():
        return GitHubAPI(settings, transport=httpx.MockTransport(provider))

    monkeypatch.setattr("blastradius.server.app.build_demos", lambda _: {})
    monkeypatch.setattr("blastradius.server.github_routes.GitHubAPI", lambda _: factory())
    app = create_app(settings)
    app.state.github.api_factory = factory
    with TestClient(app) as client:
        csrf = client.get("/api/me").json()["csrf_token"]
        assert client.post("/api/auth/demo", headers={"X-CSRF-Token": csrf}).status_code == 200
        me = client.get("/api/me").json()
        client.headers["X-CSRF-Token"] = me["csrf_token"]
        org_id = me["organizations"][0]["id"]
        project = client.post(
            "/api/projects", json={"name": "Infra", "organization_id": org_id}
        ).json()
        register_installation(app.state.db, settings, org_id, 10, 30, "verified-ticket-1")
        assert (
            client.put(
                f"/api/projects/{project['id']}/github",
                json={"installation_id": 10, "repository_id": 20},
            ).status_code
            == 200
        )
        provider.requests.clear()
        yield app, client, provider, project, me


@pytest.fixture
def foreground_dispatch(harness, monkeypatch):
    """Only the test dispatches due deliveries.

    The background dispatcher wakes after every finished delivery and every two
    seconds. Without this it can take a delivery the test has just made due, and
    the test's own dispatch_pending() then finds nothing.
    """
    github = harness[0].state.github
    dispatch = github.dispatch_pending
    monkeypatch.setattr(
        github,
        "dispatch_pending",
        lambda: 0 if threading.current_thread() is github.dispatcher else dispatch(),
    )


def send(harness, event=None, delivery="delivery-1", name="pull_request", raw=None, signature=None):
    app, client, provider, _, _ = harness
    body = raw if raw is not None else json.dumps(event or provider.event()).encode()
    signature = (
        signature
        or "sha256="
        + hmac.new(
            app.state.settings.github_webhook_secret.encode(), body, hashlib.sha256
        ).hexdigest()
    )
    return client.post(
        "/api/github/webhook",
        content=body,
        headers={
            "X-Hub-Signature-256": signature,
            "X-GitHub-Delivery": delivery,
            "X-GitHub-Event": name,
            "Content-Type": "application/json",
        },
    )


def drain(app):
    app.state.github.executor.submit(lambda: None).result(timeout=30)


def run_record(app):
    with app.state.db.session() as session:
        return session.scalar(select(GitHubRun))


def test_product_milestones_and_replay_are_exactly_once(harness):
    app, client, _, project, _ = harness
    with app.state.db.session() as session:
        assert event_summary(session)["counts"]["github_connected"] == 1
    assert client.put(
        f"/api/projects/{project['id']}/github",
        json={"installation_id": 10, "repository_id": 20},
    ).status_code == 200
    with app.state.db.session() as session:
        assert event_summary(session)["counts"]["github_connected"] == 1
    assert send(harness).status_code == 202
    drain(app)
    with app.state.db.session() as session:
        before = event_summary(session)["counts"]
    assert before["analysis_started"] == before["analysis_completed"] == before["block_result"] == 1
    assert send(harness, delivery="commercial-replay").json()["status"] == "duplicate"
    drain(app)
    with app.state.db.session() as session:
        assert event_summary(session)["counts"] == before


@pytest.mark.parametrize("response", [{"result": {}}, [], None])
def test_malformed_worker_response_finishes_run(harness, monkeypatch, response):
    app, client, provider, _, _ = harness
    monkeypatch.setattr("blastradius.server.github_service.execute", lambda *_: response)
    assert send(harness).status_code == 202
    drain(app)
    run = run_record(app)
    job = client.get(f"/api/analyses/{run.analysis_id}").json()
    assert job["status"] == "failed" and job["result"] is None and job["decision"] is None
    assert job["error"] == "invalid_worker_result"
    assert run.status == "published"
    assert provider.checks[0]["conclusion"] == "failure"
    assert "SAFE TO MERGE" not in provider.comments[0]["body"]
    assert client.get(f"/api/analyses/{run.analysis_id}/report").status_code == 409
    assert client.get(f"/api/analyses/{run.analysis_id}/artifacts").json()["artifacts"] == []
    with app.state.db.session() as session:
        assert session.get(GitHubDelivery, "delivery-1").status == "handled"


def test_base_retarget_with_unchanged_head_recomputes_result(harness):
    app, _, provider, _, _ = harness
    provider.files[BASE] = provider.files[HEAD]
    assert send(harness).json() == {"status": "queued"}
    drain(app)
    assert provider.checks[-1]["conclusion"] == "success"
    new_base = "c" * 40
    provider.pull["base"].update(sha=new_base, ref="release")
    provider.files[new_base] = (ROOT / "examples/safe/main.tf").read_bytes()
    event = provider.event("edited")
    event["changes"] = {"base": {"ref": {"from": "main"}, "sha": {"from": BASE}}}
    assert send(harness, event, delivery="retarget").json() == {"status": "queued"}
    drain(app)
    assert provider.checks[-1]["head_sha"] == HEAD
    assert provider.checks[-1]["conclusion"] == "failure"
    assert "BLOCK CHANGE" in provider.comments[0]["body"]
    with app.state.db.session() as session:
        assert session.scalar(select(func.count()).select_from(Analysis)) == 2
        assert session.scalar(select(func.count()).select_from(GitHubRun)) == 2
    requests = len(provider.requests)
    assert send(harness, event, delivery="retarget-replay").json() == {"status": "duplicate"}
    assert len(provider.requests) == requests


def test_pr_to_real_isolated_analysis_check_comment_and_replay(harness, caplog):
    app, client, provider, project, _ = harness
    assert send(harness).json() == {"status": "queued"}
    drain(app)
    run = run_record(app)
    assert run.status == "published", run.error
    job = client.get(f"/api/analyses/{run.analysis_id}").json()
    assert job["decision"] == "BLOCK CHANGE"
    assert job["input_type"] == "github" and job["candidate_sha"] == HEAD
    assert job["policy_snapshot"]["source"] == "default"
    assert len(provider.checks) == len(provider.comments) == 1
    assert provider.checks[0]["status"] == "completed"
    assert provider.checks[0]["conclusion"] == "failure"
    body = provider.comments[0]["body"]
    assert "New critical paths: 1" in body and "**New path to sensitive data**" in body
    assert "- Internet → " in body and "→ **data marked sensitive**" in body
    assert "**Changed:** `" in body and "```diff\n- " in body
    assert (
        f"/dashboard?project={project['id']}&analysis={run.analysis_id}"
        in provider.comments[0]["body"]
    )
    assert send(harness).json() == {"status": "duplicate"}
    assert send(harness, delivery="other-id").json() == {"status": "duplicate"}
    assert send(harness, provider.event("reopened"), delivery="delivery-2").json() == {
        "status": "queued"
    }
    drain(app)
    assert len(provider.checks) == len(provider.comments) == 1
    with app.state.db.session() as session:
        assert session.scalar(select(func.count()).select_from(Analysis)) == 1
        assert session.get(Usage, (project["organization_id"], period())).analyses == 1
    assert TOKEN not in caplog.text and "PRIVATE KEY" not in caplog.text


@pytest.mark.parametrize("plan", ["free", "pro", "team"])
def test_github_policy_entitlements_reach_real_worker_and_filtered_history(harness, plan):
    app, client, _, project, _ = harness
    org_id = project["organization_id"]
    assign_plan(app.state.db, org_id, "team")
    policy = {
        "gate": {
            "block_new_critical_paths": False,
            "block_new_sensitive_exposure": False,
            "block_public_admin_ports": False,
        },
    }
    assert client.put(f"/api/organizations/{org_id}/policy", json=policy).status_code == 200
    assign_plan(app.state.db, org_id, plan)
    assert send(harness).status_code == 202
    drain(app)
    run = run_record(app)
    job = client.get(f"/api/analyses/{run.analysis_id}").json()
    assert job["status"] == "succeeded"
    assert job["policy_snapshot"]["source"] == ("organization" if plan == "team" else "default")
    assert (job["decision"] == "BLOCK CHANGE") is (plan != "team")
    assert job["result"]["after"]["attack_paths"]
    history = client.get(
        f"/api/projects/{project['id']}/analyses",
        params={"input_type": "github", "branch": "feature/network", "status": "succeeded"},
    )
    assert history.status_code == 200
    assert history.json()["total"] == 1
    assert history.json()["analyses"][0]["id"] == job["id"]
    assert (
        client.get(f"/api/projects/{project['id']}/analyses", params={"input_type": "hcl"}).json()[
            "total"
        ]
        == 0
    )
    assert client.get(f"/api/organizations/{org_id}/usage").json()["analyses"] == 1


@pytest.mark.parametrize(("services", "strict", "decision", "conclusion"), [
    (["fastly"], False, "SAFE TO MERGE", "success"),
    (["fastly"], True, "REVIEW REQUIRED", "failure"),
    (["datadog"], False, "REVIEW REQUIRED", "failure"),
    ([], False, "REVIEW REQUIRED", "failure"),
])
def test_a_service_reviewed_elsewhere_passes_the_whole_way(harness, services, strict, decision, conclusion):
    app, client, provider, project, _ = harness
    org_id = project["organization_id"]
    assign_plan(app.state.db, org_id, "team")
    assert client.put(f"/api/organizations/{org_id}/policy", json={
        "gate": {"strict_coverage": strict}, "reviewed_elsewhere": {"services": services}}).status_code == 200
    safe = (ROOT / "examples/safe/main.tf").read_bytes()
    for commit, name in ((BASE, b"old"), (HEAD, b"new")):
        provider.files[commit] = safe + b'\nresource "aws_lb" "x" { name = "x" }\nresource "fastly_service_vcl" "cdn" { name = "%s" }\n' % name
    assert send(harness).status_code == 202
    drain(app)
    run = run_record(app)
    job = client.get(f"/api/analyses/{run.analysis_id}").json()
    assert (job["status"], job["decision"]) == ("succeeded", decision)
    title, result, text, _ = summary(app.state.db, run, app.state.settings)
    assert (title, result) == (decision, conclusion)
    assert "fastly_service_vcl.cdn" in text.replace("\\", "")


@pytest.mark.parametrize(("lets_pass", "head", "decision", "conclusion"), [
    (True, "review", "REVIEW REQUIRED", "neutral"),
    (False, "review", "REVIEW REQUIRED", "failure"),
    (None, "review", "REVIEW REQUIRED", "failure"),
    (True, "vulnerable", "BLOCK CHANGE", "failure"),
    (True, "nothing", "REVIEW REQUIRED", "failure"),
    (True, "safe", "SAFE TO MERGE", "success"),
])
def test_only_a_finished_review_can_pass_the_check(harness, lets_pass, head, decision, conclusion):
    app, client, provider, project, _ = harness
    org_id = project["organization_id"]
    assign_plan(app.state.db, org_id, "team")
    policy = {"gate": {} if lets_pass is None else {"review_passes_check": lets_pass}}
    assert client.put(f"/api/organizations/{org_id}/policy", json=policy).status_code == 200
    safe = (ROOT / "examples/safe/main.tf").read_bytes()
    provider.files[HEAD] = {"safe": safe + b"\n", "vulnerable": provider.files[HEAD], "nothing": b"# empty\n",
                            "review": safe + b'\nmodule "network" {\n  source = "./network"\n}\n'}[head]
    if head == "nothing":
        provider.files[BASE] = b"# still empty\n"
    # A rule that is off is not stored: the version before it does not know it.
    saved = client.get(f"/api/organizations/{org_id}/policy").json()["policy"]["gate"]
    assert ("review_passes_check" in saved) is (lets_pass is True)
    assert send(harness).status_code == 202
    drain(app)
    assert provider.checks[-1]["conclusion"] == conclusion
    assert provider.checks[-1]["output"]["title"] == decision
    body = provider.comments[-1]["body"]
    assert f"## {decision}" in body
    assert ("let a REVIEW pass this check" in body) is (conclusion == "neutral")


def test_an_analysis_that_could_not_run_never_passes_the_check(harness):
    app, client, provider, project, _ = harness
    org_id = project["organization_id"]
    assign_plan(app.state.db, org_id, "team")
    assert client.put(f"/api/organizations/{org_id}/policy", json={"gate": {"review_passes_check": True}}).status_code == 200
    provider.entry_path = "main.tf.json"   # a file that the App does not read
    assert send(harness).status_code == 202
    drain(app)
    assert provider.checks[-1]["conclusion"] == "failure"
    assert "let a REVIEW pass" not in provider.comments[-1]["body"]


@pytest.mark.parametrize("bad", ["sha1=abc", "sha256=" + "0" * 64, "not-a-signature"])
def test_forged_signatures_do_not_queue(harness, bad):
    assert send(harness, signature=bad).status_code == 401
    assert not harness[2].requests and run_record(harness[0]) is None


def test_raw_body_changes_conflicts_oversize_and_unsupported(harness):
    app, _, provider, _, _ = harness
    raw = json.dumps(provider.event()).encode()
    sig = (
        "sha256="
        + hmac.new(
            app.state.settings.github_webhook_secret.encode(), raw, hashlib.sha256
        ).hexdigest()
    )
    assert send(harness, raw=raw + b" ", signature=sig).status_code == 401
    assert send(harness, raw=b"x" * (app.state.settings.max_body_bytes + 1)).status_code == 413
    assert send(harness, raw=b"{}", name="push").json() == {"status": "ignored"}
    assert send(harness, raw=b'{"x": 1}', name="push").json() == {"status": "ignored"}
    assert send(harness, {"action": "closed"}, delivery="closed").json() == {"status": "ignored"}
    with app.state.db.session() as session:
        assert session.scalar(select(func.count()).select_from(GitHubDelivery)) == 0
    assert send(harness, raw=b"[[]]", delivery="bad").status_code == 400
    assert not provider.requests


def test_unsupported_event_conflicts_with_existing_delivery_id(harness):
    app, _, _, _, _ = harness
    assert send(harness).status_code == 202
    response = send(harness, raw=b"{}", delivery="delivery-1", name="push")
    assert response.status_code == 409
    assert response.json()["detail"] == "github_delivery_conflict"


def test_integrity_error_rechecks_delivery_conflict(harness, monkeypatch):
    app, _, provider, _, _ = harness
    payload = PullEvent.model_validate(provider.event())
    original_intake = app.state.db.intake
    calls = 0

    @contextmanager
    def raced_intake():
        nonlocal calls
        if calls == 0:
            calls += 1
            with original_intake() as session:
                session.add(
                    GitHubDelivery(
                        id="delivery-7",
                        body_hash="aaa",
                        event="pull_request",
                        status="pending",
                        attempts=0,
                        payload=payload.model_dump_json(),
                    )
                )
            raise IntegrityError("delivery race", {}, RuntimeError("duplicate"))
        with original_intake() as session:
            yield session

    monkeypatch.setattr(app.state.db, "intake", raced_intake)
    response = send(harness, delivery="delivery-7")
    assert response.status_code == 409
    assert response.json()["detail"] == "github_delivery_conflict"


@pytest.mark.parametrize(
    "field",
    [
        "installation",
        "repository",
        "number",
        "base_sha",
        "head_sha",
        "base_repo",
        "head_repo",
        "ref",
    ],
)
def test_payload_identity_mismatches_cannot_analyze_or_publish(harness, field):
    app, _, provider, _, _ = harness
    event = provider.event()
    if field in ("installation", "repository"):
        event[field]["id"] = 999
    elif field == "number":
        event["pull_request"]["number"] = 2
    elif field in ("base_sha", "head_sha"):
        event["pull_request"][field.split("_")[0]]["sha"] = "d" * 40
    elif field in ("base_repo", "head_repo"):
        event["pull_request"][field.split("_")[0]]["repo"]["id"] = 999
    else:
        event["pull_request"]["head"]["ref"] = "other-branch"
    assert send(harness, event).status_code == 202
    drain(app)
    assert run_record(app) is None and not provider.writes


@pytest.mark.parametrize("stale_at", [1, 2, 3, 4, 5])
def test_head_is_rechecked_before_every_publishing_mutation(harness, stale_at):
    app, _, provider, _, _ = harness
    provider.stale_at_pull = stale_at
    send(harness)
    drain(app)
    assert not provider.comments
    if stale_at <= 3:
        assert not provider.writes
    if provider.checks:
        assert provider.checks[0].get("conclusion") != "success"


def test_forks_are_read_through_base_repo_and_never_executed(harness):
    app, _, provider, _, _ = harness
    provider.pull["head"]["repo"]["id"] = 999
    send(harness)
    drain(app)
    assert run_record(app).head_repository_id == 999
    assert run_record(app).status == "published"
    assert ("GET", f"/repos/acme/infra/git/commits/{HEAD}") in provider.requests
    assert all("fork" not in path for _, path in provider.requests)


def test_fork_unreadable_fails_closed_with_review(harness):
    app, _, provider, _, _ = harness
    provider.pull["head"]["repo"]["id"] = 999
    provider.denied_prefix = f"/repos/acme/infra/git/commits/{HEAD}"
    send(harness)
    drain(app)
    assert provider.checks[0]["conclusion"] == "failure"
    assert "REVIEW REQUIRED" in provider.comments[0]["body"]


@pytest.mark.parametrize("action", ["suspend", "deleted", "removed"])
def test_lifecycle_revocation_stops_future_work(harness, action):
    app, client, provider, project, _ = harness
    event = {"action": action, "installation": {"id": 10}, "repositories_removed": [{"id": 20}]}
    name = "installation_repositories" if action == "removed" else "installation"
    assert send(harness, event, name=name).json() == {"status": "handled"}
    assert send(harness, delivery="pr-after-revoked").json() == {"status": "ignored"}
    status = client.get(f"/api/projects/{project['id']}/github").json()
    assert status["connection"]["status"] == "revoked" and not provider.requests
    send(
        harness,
        {"action": "unsuspend", "installation": {"id": 10}},
        name="installation",
        delivery="unsuspend",
    )
    assert send(harness, delivery="still-revoked").json() == {"status": "duplicate"}
    assert not provider.requests


def test_removed_provider_permissions_reject_without_work(harness):
    app, _, provider, _, _ = harness
    provider.permissions["checks"] = "read"
    send(harness)
    drain(app)
    assert run_record(app) is None and not provider.writes
    with app.state.db.session() as session:
        assert session.scalar(select(RepositoryConnection)).status == "revoked"


def test_repository_mismatch_rejects_without_work(harness):
    app, _, provider, _, _ = harness
    provider.repository["id"] = 999
    send(harness)
    drain(app)
    assert run_record(app) is None and not provider.writes


def test_quota_failure_publishes_review_and_does_not_charge(harness):
    app, _, provider, project, _ = harness
    with app.state.db.session(write=True) as session:
        session.add(Usage(organization_id=project["organization_id"], period=period(), analyses=PLANS["free"].analyses_per_month))
    send(harness)
    drain(app)
    assert run_record(app).analysis_id is None
    assert run_record(app).error == "analysis_quota_exceeded"
    assert provider.checks[0]["conclusion"] == "failure"
    assert "REVIEW REQUIRED" in provider.comments[0]["body"]
    assert not any("/git/" in path for _, path in provider.requests)


def push(harness, number, commit):
    """A new commit on pull request `number`, checked and published."""
    app, _, provider, _, _ = harness
    sha = f"{commit:040x}"
    provider.pull["number"], provider.pull["head"]["sha"] = number, sha
    provider.files[sha] = provider.files[HEAD]
    send(harness, delivery=f"delivery-{number}-{commit}")
    drain(app)


def counted(harness, value=None):
    app, _, _, project, _ = harness
    with app.state.db.session(write=True) as session:
        row = session.get(Usage, (project["organization_id"], period()))
        if value is not None:
            row.analyses = value
        return row.analyses


def runs(harness):
    with harness[0].state.db.session() as session:
        return [
            (run.pull_number, run.analysis_id is not None, run.error)
            for run in session.scalars(select(GitHubRun).order_by(GitHubRun.created_at))
        ]


def test_a_pull_request_counts_once_a_month_however_often_it_is_updated(harness):
    for commit in (1, 2, 3):
        push(harness, 1, commit)
    assert counted(harness) == 1 and runs(harness) == [(1, True, None)] * 3
    push(harness, 2, 4)
    assert counted(harness) == 2
    push(harness, 1, 5)
    assert counted(harness) == 2 and len(runs(harness)) == 5


def test_at_the_limit_only_new_pull_requests_are_refused(harness):
    push(harness, 1, 1)
    counted(harness, PLANS["free"].analyses_per_month)
    push(harness, 2, 2)
    push(harness, 1, 3)
    push(harness, 2, 4)   # a refused run did not count, so the next one is refused too
    assert runs(harness) == [
        (1, True, None), (2, False, "analysis_quota_exceeded"),
        (1, True, None), (2, False, "analysis_quota_exceeded"),
    ]
    assert counted(harness) == PLANS["free"].analyses_per_month


def test_a_refused_run_stays_refused_when_github_does_not_take_its_result(harness):
    push(harness, 1, 1)
    counted(harness, PLANS["free"].analyses_per_month)
    harness[2].denied_prefix = "/repos/acme/infra/commits"
    push(harness, 2, 2)
    harness[2].denied_prefix = ""
    push(harness, 2, 3)
    assert [run for run in runs(harness) if run[0] == 2] == [(2, False, "analysis_quota_exceeded")] * 2


def test_a_pull_request_counts_again_in_a_new_month(harness):
    # The time of the reservation counts. The analysis can be a moment later, in the next month.
    push(harness, 1, 1)
    with harness[0].state.db.session(write=True) as session:
        session.scalar(select(GitHubRun)).created_at -= 40 * 86400
    push(harness, 1, 2)
    assert counted(harness) == 2
    push(harness, 1, 3)
    assert counted(harness) == 2


def test_a_deleted_result_does_not_count_its_pull_request_again(harness):
    push(harness, 1, 1)
    app, client, _, _, _ = harness
    with app.state.db.session() as session:
        analysis_id = session.scalar(select(GitHubRun.analysis_id))
    assert client.delete(f"/api/analyses/{analysis_id}").status_code == 204
    assert runs(harness) == [(1, False, None)]
    push(harness, 1, 2)
    assert counted(harness) == 1


def test_a_very_long_pull_request_counts_once_more_for_each_further_twenty_checks(harness):
    def earlier(first, last):   # checks that were published before
        with harness[0].state.db.session(write=True) as session:
            run = session.scalar(select(GitHubRun))
            values = {name: getattr(run, name) for name in (
                "connection_id", "pull_number", "base_sha", "head_repository_id", "base_ref", "head_ref", "status")}
            session.add_all(GitHubRun(id=f"earlier-{n}", head_sha=f"{n:040x}", **values) for n in range(first, last + 1))

    push(harness, 1, 1)
    earlier(2, 19)
    push(harness, 1, 20)
    assert counted(harness) == 1
    push(harness, 1, 21)
    assert counted(harness) == 2
    earlier(22, 40)
    counted(harness, PLANS["free"].analyses_per_month)
    push(harness, 1, 41)
    assert runs(harness)[-1] == (1, False, "analysis_quota_exceeded")
    counted(harness, 2)
    push(harness, 1, 42)
    assert runs(harness)[-1] == (1, True, None) and counted(harness) == 3


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        ("analysis_quota_exceeded", "the first day of next month (UTC) to check this pull request. See [Usage and plans]("),
        ("github_no_terraform", "This change has no `.tf` file in the top folder of the repository. If your"),
        ("unknown_failure", "The check could not be finished. Push a new commit to try again."),
        ("github_source_limit", "There are too many files in the top folder of the repository, or they are too large,"),
        ("github_budget_exceeded", "took too long or needed too many requests. Push a new commit to try again."),
        ("github_unsupported_terraform", "a `.tf.json` file, a `.tf` file with an unusual name, or one that is stored with Git LFS"),
        ("github_unsupported_tree", f"is a symbolic link or a Git submodule, which {NAME} does not follow"),
        ("github_rate_limited", "GitHub limits how many requests it answers, and that limit is reached."),
        ("github_installation_unavailable", "check that the App is installed, not suspended, and that this repository is selected"),
    ],
)
def test_publisher_failure_details(harness, error, expected):
    app, _, _, _, _ = harness
    send(harness)
    drain(app)
    with app.state.db.session(write=True) as session:
        run = session.scalar(select(GitHubRun))
        job = session.get(Analysis, run.analysis_id)
        job.status, job.error, job.result, job.decision = "failed", error, None, None
        run.error = "github_unavailable"   # an earlier attempt to publish; not the reason of the check
    title, conclusion, text, _ = summary(app.state.db, run_record(app), app.state.settings)
    assert title == "REVIEW REQUIRED"
    assert conclusion == "failure"
    assert expected in text and "This change was not checked" in text


@pytest.mark.parametrize("error,expected", [
    ("invalid_analysis_input|candidate|7|main.tf|end",
     "This change has a syntax error in `infra/main.tf`, line 7: the file ends too early, a closing `}` or a quote is missing. "
     "Correct it and push again."),
    ("invalid_analysis_input|candidate|3|../modules/web/main.tf|open",
     "in `modules/web/main.tf`, line 3: this block has no opening `{`."),
    ("invalid_analysis_input|baseline|2|main.tf|",
     "The target branch has a syntax error in `infra/main.tf`, near line 2: look for a missing bracket, quote or value."),
    ("invalid_analysis_input|candidate|2|a`b{url}.tf|", "`infra/aˋb{url}.tf`"),
    ("invalid_analysis_input", "The Terraform files in the folder `infra` could not be analyzed. Run `terraform validate`"),
    (None, "The check could not be finished."),
])
def test_a_broken_file_is_named_with_its_line(error, expected):
    text = failure_details(error, "infra", "https://blast.example")
    assert expected in text


def test_every_failure_text_can_be_filled_in():
    for code in [*FAILURE_DETAILS, "something_new"]:
        text = failure_details(code, "infra", "https://blast.example/")
        assert "{" not in text and "https://blast.example//" not in text


def test_the_first_terraform_files_of_a_repository_get_a_real_answer(harness):
    app, _, provider, _, _ = harness
    provider.without_files = {BASE}
    send(harness)
    drain(app)
    assert run_record(app).error is None
    body = provider.comments[0]["body"]
    assert "BLOCK CHANGE" in body and provider.checks[0]["conclusion"] == "failure"
    assert "so everything counts as new" in body


@pytest.mark.parametrize("after", ["infra/main.tf", "old/main.tf"])
def test_moved_terraform_files_say_what_cannot_be_seen(harness, after):
    """The parts came from another folder, so what they lost on the way must not stay hidden."""
    app, _, provider, _, _ = harness
    with app.state.db.session(write=True) as session:
        session.scalar(select(Project)).terraform_root = "infra"
    provider.elsewhere = {BASE: "old/main.tf", HEAD: "infra/main.tf"}
    if after == "old/main.tf":   # the old file stays and only loses a part
        provider.more = {HEAD: [("old/main.tf", b"# moved")]}
    send(harness)
    drain(app)
    assert run_record(app).error is None
    body = provider.comments[0]["body"]
    assert "Parts may have moved from there" in body and "so everything counts as new" in body


def test_removing_the_whole_folder_gets_an_answer(harness):
    app, _, provider, _, _ = harness
    provider.without_files = {HEAD}
    send(harness)
    drain(app)
    assert run_record(app).error is None
    body = provider.comments[0]["body"]
    assert "REVIEW REQUIRED" in body and "removed" in body


def test_a_github_limit_is_not_called_missing_access(harness, monkeypatch):
    app, _, provider, _, _ = harness

    def limited(*args, **kwargs):
        raise GitHubError("github_access_denied", rate_limited=True, status=403)

    monkeypatch.setattr(GitHubAPI, "snapshot", limited)
    send(harness)
    drain(app)
    body = provider.comments[0]["body"]
    assert "can no longer read" not in body and "GitHub limits how many requests" in body


def test_an_empty_folder_is_not_called_moved_when_other_terraform_changes(harness):
    app, _, provider, _, _ = harness
    with app.state.db.session(write=True) as session:
        session.scalar(select(Project)).terraform_root = "infra"
    provider.entry_path = "other/main.tf"   # another text in each commit, and `infra` has no file in either
    send(harness)
    drain(app)
    assert run_record(app).error == "github_no_terraform"


@pytest.mark.parametrize("path,mode", [("infra", "160000"), ("infra", "120000"), ("infra/live", "160000")])
def test_a_folder_that_was_a_link_is_not_an_empty_start(harness, path, mode):
    """What was behind the link existed before, so it does not count as new."""
    app, client, provider, _, _ = harness
    with app.state.db.session(write=True) as session:
        session.scalar(select(Project)).terraform_root = "infra/live"
    provider.elsewhere, provider.modes = {BASE: path, HEAD: "infra/live/main.tf"}, {BASE: mode}
    send(harness)
    drain(app)
    record = run_record(app)
    assert record.status == "published" and record.error is None
    job = client.get(f"/api/analyses/{record.analysis_id}").json()
    assert job["decision"] in ("REVIEW REQUIRED", "BLOCK CHANGE")
    before = [d for d in job["result"]["diagnostics"] if d.get("phase") == "before"]
    assert ("UNFOLLOWED_LINK", path, True) in [(d["code"], d["source_file"], d["blocks_analysis"]) for d in before]
    assert provider.checks[0]["conclusion"] == "failure"


def test_no_terraform_on_both_sides_names_the_folder(harness):
    app, _, provider, _, _ = harness
    provider.without_files = {BASE, HEAD}
    send(harness)
    drain(app)
    assert run_record(app).error == "github_no_terraform"
    assert "This change has no `.tf` file in the top folder of the repository." in provider.comments[0]["body"]


def test_a_pull_request_with_a_syntax_error_says_where_it_is(harness):
    app, _, provider, _, _ = harness
    provider.files[HEAD] = b'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n'
    send(harness)
    drain(app)
    body = provider.comments[0]["body"]
    assert run_record(app).error == "invalid_analysis_input"
    assert "REVIEW REQUIRED" in body and "This change has a syntax error in `main.tf`" in body
    assert provider.checks[0]["conclusion"] == "failure"


@pytest.mark.parametrize(
    "fault",
    [
        "truncated",
        "symlink",
        "submodule",
        "traversal",
        "nested",
        "json",
        "vars",
        "binary",
        "lfs",
        "empty",
        "oversize",
        "module",
    ],
)
def test_unsupported_sources_never_report_safe(harness, fault):
    app, _, provider, _, _ = harness
    if fault == "truncated":
        provider.truncated = True
    elif fault in ("symlink", "submodule"):
        provider.entry_mode = "120000" if fault == "symlink" else "160000"
    elif fault in ("traversal", "nested", "json", "vars", "empty"):
        provider.entry_path = {
            "traversal": "../main.tf",
            "nested": "nested/main.tf",
            "json": "main.tf.json",
            "vars": "settings.tfvars",
            "empty": "README.md",
        }[fault]
    else:
        provider.files[HEAD] = {
            "binary": b"\0",
            "lfs": b"version https://git-lfs.github.com/spec/v1\n",
            "oversize": b"x" * (app.state.settings.max_body_bytes // 2 + 1),
            "module": b'module "hidden" { source = "./hidden" }\n',
        }[fault]
    send(harness)
    drain(app)
    assert provider.checks and provider.checks[0]["conclusion"] == "failure"
    assert "SAFE TO MERGE" not in provider.comments[0]["body"]


@pytest.mark.parametrize("uncertain", ["check", "comment"])
def test_uncertain_mutations_reconcile_without_duplicates(harness, uncertain):
    app, _, provider, _, _ = harness
    provider.uncertain_check = uncertain == "check"
    provider.uncertain_comment = uncertain == "comment"
    provider.transient_reads = 1
    send(harness)
    drain(app)
    assert run_record(app).status == "published", run_record(app).error
    assert len(provider.checks) == len(provider.comments) == 1
    assert (
        len(
            [
                1
                for method, path, _ in provider.writes
                if method == "POST" and path.endswith("check-runs")
            ]
        )
        == 1
    )
    assert (
        len(
            [
                1
                for method, path, _ in provider.writes
                if method == "POST" and path.endswith("comments")
            ]
        )
        == 1
    )


def test_uncertain_invisible_comment_is_not_reposted(harness):
    app, _, provider, _, _ = harness
    provider.uncertain_comment = provider.hidden_comment = True
    send(harness)
    drain(app)
    assert run_record(app).error == "github_comment_reconciliation_required"
    assert len(provider.comments) == 1


def test_human_marker_not_modified_and_bot_comment_updated_on_new_head(harness):
    app, _, provider, _, _ = harness
    human = {"id": 80, "body": MARKER, "user": {"id": 90, "type": "User"}}
    provider.comments.append(human)
    send(harness)
    drain(app)
    provider.pull["head"]["sha"] = "c" * 40
    provider.files["c" * 40] = provider.files[BASE]
    send(harness, delivery="second-head")
    drain(app)
    assert len(provider.comments) == 2 and human["body"] == MARKER
    assert "SAFE TO MERGE" in provider.comments[1]["body"]
    assert provider.checks[-1]["conclusion"] == "success"


def test_status_config_csrf_and_tenant_registration_boundary(harness):
    app, client, _, project, me = harness
    configuration = client.get("/api/github/config").json()
    assert configuration["available"] and configuration["self_service"] is False
    assert "secret" not in json.dumps(configuration) and "private" not in json.dumps(configuration)
    assert (
        client.put(
            f"/api/projects/{project['id']}/github",
            json={
                "installation_id": 10,
                "repository_id": 20,
            },
            headers={"X-CSRF-Token": "bad"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"/api/projects/{project['id']}/github",
            json={
                "installation_id": 10,
                "repository_id": 20,
            },
            headers={"Origin": "https://untrusted.test"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"/api/projects/{project['id']}/github",
            json={
                "installation_id": 999,
                "repository_id": 20,
            },
        ).status_code
        == 404
    )
    with app.state.db.session(write=True) as session:
        org = Organization(name="Other")
        session.add(org)
        session.flush()
        other_org_id = org.id
        installation = session.get(GitHubInstallation, 10)
        installation.organization_id = org.id
    assert (
        client.put(
            f"/api/projects/{project['id']}/github",
            json={
                "installation_id": 10,
                "repository_id": 20,
            },
        ).status_code
        == 404
    )
    assert client.get(f"/api/organizations/{other_org_id}/github/installations").status_code == 404
    with pytest.raises(ValueError, match="already registered"):
        register_installation(
            app.state.db, app.state.settings, project["organization_id"], 10, 30, "ticket"
        )
    with app.state.db.session(write=True) as session:
        session.get(GitHubInstallation, 10).organization_id = project["organization_id"]
        session.get(Membership, (me["user"]["id"], project["organization_id"])).role = "viewer"
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 403


def test_disabled_and_invalid_key_configuration_is_unavailable(settings, monkeypatch):
    monkeypatch.setattr("blastradius.server.app.build_demos", lambda _: {})
    for changed in (
        replace(settings, github_app_id=0),
        replace(settings, github_private_key_file=Path("/missing")),
    ):
        app = create_app(changed)
        with TestClient(app) as client:
            configuration = client.get("/api/github/config").json()
            assert not configuration["available"] and configuration["installation_url"] is None
            if not changed.github_enabled:
                assert client.post("/api/github/webhook").status_code == 503


@pytest.mark.parametrize("expiry", [-1, 10, 7200])
def test_expired_or_overlong_tokens_rejected(settings, expiry):
    provider = Provider()
    provider.expiry = expiry
    with GitHubAPI(settings, httpx.MockTransport(provider)) as api:
        with pytest.raises(GitHubError, match="github_token_invalid"):
            api.installation_token(10, 20)


def test_jwt_is_short_lived_and_private_key_permissions_fail_closed(settings):
    with GitHubAPI(settings) as api:
        token = api.app_token()
        key = JsonWebKey.import_key(settings.github_private_key_file.read_bytes())
        claims = jwt.decode(token, key)
        claims.validate()
        assert claims["iss"] == "40"
        assert claims["exp"] - claims["iat"] <= 600
        settings.github_private_key_file.chmod(0o644)
        with pytest.raises(GitHubError, match="github_key_unavailable"):
            api.app_token()
    assert "test-secret" not in repr(settings)


def test_api_response_size_redirect_and_request_budget(settings):
    for response, error in [
        (
            httpx.Response(302, headers={"Location": "https://untrusted.test"}),
            "github_response_invalid",
        ),
        (httpx.Response(200, content=b"x" * (2 * 1024 * 1024 + 1)), "github_response_limit"),
        (httpx.Response(200, content=b"{}"), "github_budget_exceeded"),
    ]:
        with GitHubAPI(settings, httpx.MockTransport(lambda _: response)) as api:
            if error == "github_budget_exceeded":
                api.remaining = 0
            with pytest.raises(GitHubError, match=error):
                api.request("GET", "/test", TOKEN)
    with GitHubAPI(settings) as api:
        with pytest.raises(GitHubError, match="invalid_api_path"):
            api.request("GET", "//evil.test/token", TOKEN)


def test_api_request_stops_when_stop_callable_changes_during_response(settings):
    calls = 0

    def stop():
        nonlocal calls
        calls += 1
        return calls > 1

    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=b"{}"))
    with GitHubAPI(settings, transport, stop=stop) as api:
        with pytest.raises(GitHubError, match="service_stopping"):
            api.request("GET", "/resource", TOKEN)
    assert calls >= 2


def test_retention_prevents_late_publication_and_run_visibility(harness):
    app, client, provider, project, _ = harness
    send(harness)
    drain(app)
    run = run_record(app)
    writes = len(provider.writes)
    with app.state.db.session(write=True) as session:
        session.get(Analysis, run.analysis_id).created_at = time.time() - 31 * 86400
        session.get(GitHubRun, run.id).created_at = time.time() - 31 * 86400
    with app.state.github.api_factory() as api:
        with pytest.raises(GitHubError, match="github_analysis_expired"):
            publish(api, app.state.db, run.id, app.state.settings)
    assert len(provider.writes) == writes
    assert client.get(f"/api/projects/{project['id']}/github").json()["latest_run"] is None
    assert cleanup(app.state.db) == 1
    assert run_record(app).analysis_id is None


def test_repository_connection_disconnect_blocks_replays(harness):
    app, client, provider, project, _ = harness
    assert client.delete(f"/api/projects/{project['id']}/github").status_code == 204
    assert send(harness).json() == {"status": "ignored"}
    assert not provider.requests
    with app.state.db.session() as session:
        assert session.scalar(select(RepositoryConnection)).status == "disconnected"


def test_blob_integrity_and_truncated_tree_validation(settings):
    provider = Provider()
    repository = Repository.model_validate(provider.repository)

    def corrupt(request):
        response = provider(request)
        if "/git/blobs/" in request.url.path:
            body = response.json()
            body["content"] = base64.b64encode(b"forged").decode()
            return httpx.Response(200, json=body)
        return response

    with GitHubAPI(settings, httpx.MockTransport(corrupt)) as api:
        with pytest.raises(GitHubError, match="github_blob_mismatch"):
            api.snapshot(TOKEN, repository, HEAD, ".")


def test_queue_backpressure_persists_the_delivery_for_later_dispatch(harness):
    app, _, provider, _, _ = harness
    for _ in range(app.state.settings.max_jobs):
        assert app.state.jobs.reserve()
    try:
        response = send(harness)
        assert response.status_code == 202 and response.json() == {"status": "deferred"}
        with app.state.db.session() as session:
            delivery = session.get(GitHubDelivery, "delivery-1")
            assert delivery.status == "pending" and delivery.payload
        assert send(harness).json() == {"status": "duplicate"}
    finally:
        for _ in range(app.state.settings.max_jobs):
            app.state.jobs.slots.release()
    app.state.github.dispatch_pending()
    drain(app)
    assert run_record(app).status == "published"
    assert len(provider.checks) == len(provider.comments) == 1


def test_webhook_backlog_limit_rejects_new_deliveries_but_accepts_duplicates(
    harness, monkeypatch
):
    app, _, provider, _, _ = harness
    monkeypatch.setattr("blastradius.server.github_service.MAX_PENDING_DELIVERIES", 1)
    for _ in range(app.state.settings.max_jobs):
        assert app.state.jobs.reserve()
    try:
        assert send(harness, delivery="first").json() == {"status": "deferred"}
        second = send(harness, delivery="second", event=provider.event("synchronize"))
        assert second.status_code == 503
        assert second.json()["detail"] == "github_backlog_full"
        assert send(harness, delivery="first").json() == {"status": "duplicate"}
        with app.state.db.session() as session:
            assert session.scalar(select(func.count()).select_from(GitHubDelivery)) == 1
    finally:
        for _ in range(app.state.settings.max_jobs):
            app.state.jobs.slots.release()


def test_intake_failure_returns_503_and_stores_nothing(harness, monkeypatch, caplog):
    app, client, _, _, _ = harness

    def broken_intake():
        raise OperationalError("intake unavailable", {}, RuntimeError("database down"))

    monkeypatch.setattr(app.state.db, "intake", broken_intake)
    caplog.set_level(logging.INFO, logger="blastradius.server.github_service")
    logger = logging.getLogger("blastradius.server.github_service")
    capture_once(logger, caplog.handler)
    try:
        response = send(harness)
        assert response.status_code == 503
        assert response.json()["detail"] == "github_intake_unavailable"
        with app.state.db.session() as session:
            assert session.scalar(select(func.count()).select_from(GitHubDelivery)) == 0
        events = [json.loads(record.getMessage()) for record in caplog.records]
        assert {
            "event": "github.webhook_failed",
            "delivery_id": "delivery-1",
            "error": "intake_unavailable",
        } in events
    finally:
        logger.removeHandler(caplog.handler)


def test_retryable_delivery_becomes_rejected_after_max_attempts(harness, monkeypatch, caplog, foreground_dispatch):
    app, _, _, _, _ = harness
    original_process = app.state.github.process

    def unavailable(*_args):
        raise GitHubError("github_unavailable", retryable=True)

    monkeypatch.setattr(app.state.github, "process", unavailable)
    caplog.set_level(logging.INFO, logger="blastradius.server.github_service")
    logger = logging.getLogger("blastradius.server.github_service")
    capture_once(logger, caplog.handler)
    try:
        assert send(harness).json() == {"status": "queued"}
        drain(app)
        with app.state.db.session() as session:
            delivery = session.get(GitHubDelivery, "delivery-1")
            assert delivery.attempts == 1
        for expected_attempts in (2, 3):
            with app.state.db.session(write=True) as session:
                delivery = session.get(GitHubDelivery, "delivery-1")
                delivery.next_attempt_at = time.time() - 1
            assert app.state.github.dispatch_pending() == 1
            drain(app)
            with app.state.db.session() as session:
                delivery = session.get(GitHubDelivery, "delivery-1")
                assert delivery.attempts == expected_attempts
                if expected_attempts == 3:
                    assert (delivery.status, delivery.payload, delivery.error) == (
                        "rejected",
                        None,
                        "github_unavailable",
                    )
        with app.state.db.session() as session:
            delivery = session.get(GitHubDelivery, "delivery-1")
            assert delivery.attempts == 3
        assert app.state.github.dispatch_pending() == 0
        events = [json.loads(record.getMessage()) for record in caplog.records]
        assert {
            "event": "github.webhook_failed",
            "delivery_id": "delivery-1",
            "status": "rejected",
            "error": "github_unavailable",
        } in events
        monkeypatch.setattr(app.state.github, "process", original_process)
        assert send(harness, delivery="redelivery").json() == {"status": "queued"}
        drain(app)
        with app.state.db.session() as session:
            delivery = session.get(GitHubDelivery, "delivery-1")
            assert (delivery.status, delivery.attempts) == ("handled", 1)
    finally:
        logger.removeHandler(caplog.handler)


def test_redelivery_of_retryable_row_preserves_backoff(harness):
    app, _, provider, _, _ = harness
    raw = json.dumps(provider.event()).encode()
    next_attempt_at = time.time() + 300
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubDelivery(
                id="retryable",
                body_hash=hashlib.sha256(b"pull_request\0" + raw).hexdigest(),
                event="pull_request",
                status="retryable",
                attempts=2,
                payload=PullEvent.model_validate(provider.event()).model_dump_json(),
                error="github_unavailable",
                next_attempt_at=next_attempt_at,
            )
        )
    response = send(harness, raw=raw, delivery="redelivery")
    assert response.json() == {"status": "duplicate"}
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "retryable")
        assert (delivery.status, delivery.attempts, delivery.error) == (
            "retryable",
            2,
            "github_unavailable",
        )
        assert delivery.next_attempt_at == pytest.approx(next_attempt_at, abs=0.01)


def test_rejected_redelivery_respects_backlog_cap(harness, monkeypatch):
    app, _, provider, _, _ = harness
    raw = json.dumps(provider.event()).encode()
    digest = hashlib.sha256(b"pull_request\0" + raw).hexdigest()
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubDelivery(
                id="rejected",
                body_hash=digest,
                event="pull_request",
                status="rejected",
                attempts=MAX_ATTEMPTS,
                error="github_attempts_exhausted",
            )
        )
        session.add(
            GitHubDelivery(
                id="pending",
                body_hash="f" * 64,
                event="pull_request",
                status="pending",
                payload=PullEvent.model_validate(provider.event()).model_dump_json(),
            )
        )
    monkeypatch.setattr("blastradius.server.github_service.MAX_PENDING_DELIVERIES", 1)

    response = send(harness, raw=raw, delivery="redelivery")

    assert response.status_code == 503
    assert response.json()["detail"] == "github_backlog_full"
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "rejected")
        assert (delivery.status, delivery.attempts, delivery.error, delivery.payload) == (
            "rejected",
            MAX_ATTEMPTS,
            "github_attempts_exhausted",
            None,
        )


def test_interrupted_third_attempt_resumes_after_restart(harness, monkeypatch, foreground_dispatch):
    app, _, provider, _, _ = harness
    raw = json.dumps(provider.event()).encode()
    payload = PullEvent.model_validate(provider.event())
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubDelivery(
                id="delivery-1",
                body_hash=hashlib.sha256(b"pull_request\0" + raw).hexdigest(),
                event="pull_request",
                status="retryable",
                attempts=2,
                payload=payload.model_dump_json(),
                next_attempt_at=0,
            )
        )
    pending = Future()
    submit = app.state.github.executor.submit
    monkeypatch.setattr(app.state.github.executor, "submit", lambda *_args, **_kwargs: pending)
    assert app.state.github.dispatch_pending() == 1
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts) == ("queued", 3)
    app.state.github.recover()
    pending.cancel()
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts) == ("pending", 2)
    monkeypatch.setattr(app.state.github.executor, "submit", submit)
    monkeypatch.setattr(app.state.github, "process", lambda *_args: None)
    assert app.state.github.dispatch_pending() == 1
    drain(app)
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts) == ("handled", 3)


def test_consecutive_interruptions_consume_attempts(harness, monkeypatch, foreground_dispatch):
    app, _, provider, _, _ = harness
    raw = json.dumps(provider.event()).encode()
    payload = PullEvent.model_validate(provider.event())
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubDelivery(
                id="delivery-1",
                body_hash=hashlib.sha256(b"pull_request\0" + raw).hexdigest(),
                event="pull_request",
                status="retryable",
                attempts=MAX_ATTEMPTS - 1,
                payload=payload.model_dump_json(),
                next_attempt_at=0,
            )
        )
    pending = Future()
    submit = app.state.github.executor.submit
    monkeypatch.setattr(app.state.github.executor, "submit", lambda *_args, **_kwargs: pending)

    assert app.state.github.dispatch_pending() == 1
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts, delivery.error) == ("queued", 3, None)
    app.state.github.recover()
    pending.cancel()
    app.state.jobs.slots.release()
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts, delivery.error) == (
            "pending",
            MAX_ATTEMPTS - 1,
            "server_restarted",
        )

    assert app.state.github.dispatch_pending() == 1
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts, delivery.error) == (
            "queued",
            MAX_ATTEMPTS,
            "server_restarted",
        )
    app.state.github.recover()
    app.state.jobs.slots.release()
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts, delivery.error) == (
            "pending",
            MAX_ATTEMPTS,
            "server_restarted",
        )

    assert app.state.github.dispatch_pending() == 1
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts, delivery.error, delivery.payload) == (
            "rejected",
            MAX_ATTEMPTS + 1,
            "github_attempts_exhausted",
            None,
        )


def test_service_stopping_keeps_inflight_delivery_queued(harness, monkeypatch):
    app, _, _, _, _ = harness

    def stopping(*_args):
        assert app.state.jobs.stopping.is_set()
        raise GitHubError("service_stopping", retryable=True)

    monkeypatch.setattr(app.state.github, "process", stopping)
    app.state.jobs.stopping.set()
    assert send(harness).json() == {"status": "queued"}
    drain(app)
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.error) == ("queued", None)
    app.state.github.recover()
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.error) == ("pending", "server_restarted")


@pytest.mark.parametrize(("previous_period", "restarts"), [(False, 1), (False, 2), (True, 1), (True, 2)])
def test_stopped_snapshot_resumes_with_a_fresh_analysis(
    harness, monkeypatch, previous_period, restarts, foreground_dispatch
):
    app, app_client, provider, project, _ = harness
    factory = app.state.github.api_factory
    with app.state.db.session(write=True) as session:
        org = session.scalar(select(Organization))
        org.plan = "enterprise"
        org.plan_limits = {"analyses_per_month": 2 if previous_period else 1}

    class StoppingAPI:
        def __init__(self):
            self.inner = factory()

        def __enter__(self):
            self.inner.__enter__()
            return self

        def __exit__(self, *args):
            return self.inner.__exit__(*args)

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def snapshot(self, *_args, **_kwargs):
            app.state.jobs.stopping.set()
            raise GitHubError("service_stopping", retryable=True)

    monkeypatch.setattr(app.state.github, "api_factory", StoppingAPI)
    assert send(harness).json() == {"status": "queued"}
    drain(app)
    with app.state.db.session() as session:
        run = session.scalar(select(GitHubRun))
        analysis = session.get(Analysis, run.analysis_id)
        delivery = session.get(GitHubDelivery, "delivery-1")
        usage = session.get(Usage, (project["organization_id"], period()))
        if previous_period:
            run.created_at = analysis.created_at = (
                datetime.now(timezone.utc).replace(day=1) - timedelta(days=1)
            ).timestamp()
        assert (delivery.status, analysis.status, run.status) == ("queued", "running", "pending")
        assert usage.analyses == 1
        assert not provider.writes

    for _ in range(restarts):   # the second one comes before the check could run again
        app.state.jobs.recover()
        app.state.github.recover()
    app.state.jobs.stopping.clear()
    monkeypatch.setattr(app.state.github, "api_factory", factory)
    assert app.state.github.dispatch_pending() == 1
    drain(app)
    with app.state.db.session() as session:
        run = session.scalar(select(GitHubRun))
        analysis = session.get(Analysis, run.analysis_id)
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, analysis.status, run.status) == ("handled", "succeeded", "published")
        assert session.scalar(select(func.count()).select_from(Analysis)) == 2
        assert session.get(Usage, (project["organization_id"], period())).analyses == (
            2 if previous_period else 1
        )
        analysis_id = analysis.id
    assert len(provider.checks) == len(provider.comments) == 1

    # The plan is used up now. The pull request counted this month, also without its result.
    assert app_client.delete(f"/api/analyses/{analysis_id}").status_code == 204
    provider.pull["head"]["sha"] = "c" * 40
    provider.files["c" * 40] = provider.files[HEAD]
    send(harness, delivery="delivery-2")
    drain(app)
    assert runs(harness)[-1] == (1, True, None)
    assert counted(harness) == (2 if previous_period else 1)


def test_failed_submission_requeues_delivery(harness, monkeypatch):
    app, _, _, _, _ = harness
    monkeypatch.setattr(app.state.github, "dispatch_pending", lambda: 0)
    app.state.github.executor.shutdown()
    response = send(harness)
    assert response.status_code == 202
    assert response.json() == {"status": "deferred"}
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts) == ("pending", 0)


def test_dispatch_releases_active_delivery_on_every_exit(harness, monkeypatch):
    app, _, _, _, _ = harness
    github = app.state.github
    monkeypatch.setattr(github, "dispatch_pending", lambda: 0)
    for _ in range(app.state.settings.max_jobs):
        assert app.state.jobs.reserve()
    try:
        assert send(harness).json() == {"status": "deferred"}
        assert not github.active
    finally:
        for _ in range(app.state.settings.max_jobs):
            app.state.jobs.slots.release()
    assert github.dispatch("missing") == {"status": "queued"}
    assert not github.active
    assert github.dispatch("delivery-1") == {"status": "queued"}
    drain(app)
    assert not github.active
    assert github.dispatch("delivery-1") == {"status": "handled"}
    assert not github.active


def test_finalize_retries_after_a_database_error(harness, monkeypatch):
    app, _, _, _, _ = harness
    original_process = app.state.github.process
    original_session = app.state.db.session
    failed = False

    def flaky_session(write=False):
        nonlocal failed
        if write and not failed:
            failed = True
            raise OperationalError("finalize", {}, RuntimeError("database down"))
        return original_session(write)

    def process(*args):
        result = original_process(*args)
        monkeypatch.setattr(app.state.db, "session", flaky_session)
        return result

    monkeypatch.setattr(app.state.github, "process", process)
    assert send(harness).json() == {"status": "queued"}
    drain(app)
    with app.state.db.session() as session:
        assert session.get(GitHubDelivery, "delivery-1").status == "handled"


def test_orphaned_queued_delivery_is_rearmed_and_dispatched(harness, foreground_dispatch):
    app, _, provider, _, _ = harness
    raw = json.dumps(provider.event()).encode()
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubDelivery(
                id="orphaned",
                body_hash=hashlib.sha256(b"pull_request\0" + raw).hexdigest(),
                event="pull_request",
                status="queued",
                attempts=1,
                payload=PullEvent.model_validate(provider.event()).model_dump_json(),
            )
        )
    assert app.state.github.dispatch_pending() == 1
    drain(app)
    with app.state.db.session() as session:
        assert session.get(GitHubDelivery, "orphaned").status == "handled"


def test_redelivery_rearms_rejected_payload_unavailable_row(harness):
    app, _, provider, _, _ = harness
    raw = json.dumps(provider.event()).encode()
    digest = hashlib.sha256(b"pull_request\0" + raw).hexdigest()
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubDelivery(
                id="legacy",
                body_hash=digest,
                event="pull_request",
                status="queued",
            )
        )
    app.state.github.recover()
    app.state.github.dispatch_pending()
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "legacy")
        assert (delivery.status, delivery.error, delivery.payload) == (
            "rejected",
            "github_payload_unavailable",
            None,
        )
    response = send(harness, raw=raw, delivery="redelivery")
    assert response.status_code == 202
    drain(app)
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "legacy")
        assert (delivery.status, delivery.attempts, delivery.payload) == ("handled", 1, None)
        assert session.scalar(select(func.count()).select_from(Analysis)) == 1
    assert len(provider.checks) == 1


def test_restart_recovery_redispatches_a_queued_delivery_from_its_stored_payload(harness):
    app, _, provider, _, _ = harness
    with app.state.db.session(write=True) as session:
        raw = json.dumps(provider.event()).encode()
        session.add(
            GitHubDelivery(
                id="delivery-1",
                body_hash=hashlib.sha256(b"pull_request\0" + raw).hexdigest(),
                event="pull_request",
                status="queued",
                payload=PullEvent.model_validate(provider.event()).model_dump_json(),
            )
        )
    app.state.github.recover()
    app.state.github.dispatch_pending()
    drain(app)
    assert run_record(app).status == "published"
    assert send(harness).json() == {"status": "duplicate"}
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert (delivery.status, delivery.attempts, delivery.payload) == ("handled", 1, None)


def test_legacy_queued_delivery_without_payload_is_rejected_not_retried_forever(harness):
    app, _, provider, _, _ = harness
    with app.state.db.session(write=True) as session:
        session.add(
            GitHubDelivery(id="legacy", body_hash="0" * 64, event="pull_request", status="queued")
        )
        session.add(
            GitHubDelivery(
                id="exhausted",
                body_hash="1" * 64,
                event="pull_request",
                status="retryable",
                attempts=MAX_ATTEMPTS,
                payload=PullEvent.model_validate(provider.event()).model_dump_json(),
            )
        )
        session.add(
            GitHubDelivery(
                id="missing",
                body_hash="2" * 64,
                event="pull_request",
                status="pending",
            )
        )
    app.state.github.recover()
    with app.state.db.session() as session:
        assert session.get(GitHubDelivery, "legacy").error == "github_payload_unavailable"
        exhausted = session.get(GitHubDelivery, "exhausted")
        assert (
            exhausted.status,
            exhausted.error,
            exhausted.payload,
            exhausted.next_attempt_at,
        ) == ("rejected", "github_attempts_exhausted", None, None)
        missing = session.get(GitHubDelivery, "missing")
        assert (missing.status, missing.error, missing.next_attempt_at) == (
            "rejected",
            "github_payload_unavailable",
            None,
        )
    app.state.github.dispatch_pending()
    assert not provider.writes


def test_concurrent_deliveries_reserve_one_analysis_and_publish_once(harness):
    app, _, provider, _, _ = harness
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda i: send(harness, delivery=f"parallel-{i}").json(), range(4)))
    assert [r["status"] for r in results].count("queued") == 1
    assert [r["status"] for r in results].count("duplicate") == 3
    drain(app)
    assert len(provider.checks) == len(provider.comments) == 1
    with app.state.db.session() as session:
        assert session.scalar(select(func.count()).select_from(Analysis)) == 1


def test_permissions_removed_after_analysis_block_publication(harness, monkeypatch):
    app, _, provider, _, _ = harness

    def removed(*_args):
        provider.permissions["checks"] = "read"
        return {"error": "worker_failed"}

    monkeypatch.setattr("blastradius.server.github_service.execute", removed)
    send(harness)
    drain(app)
    assert not provider.writes
    assert run_record(app).error == "github_installation_unavailable"


def test_revocation_during_analysis_blocks_publication(harness, monkeypatch):
    app, _, provider, _, _ = harness

    def revoked(*_args):
        with app.state.db.session(write=True) as session:
            session.scalar(select(RepositoryConnection)).status = "revoked"
        return {"error": "worker_failed"}

    monkeypatch.setattr("blastradius.server.github_service.execute", revoked)
    send(harness)
    drain(app)
    assert not provider.writes
    assert run_record(app).error == "github_connection_revoked"


def test_operator_registration_checks_account_and_flag(harness):
    app, _, _, project, _ = harness
    with pytest.raises(GitHubError, match="github_installation_unavailable"):
        register_installation(
            app.state.db, app.state.settings, project["organization_id"], 10, 999, "ticket"
        )
    with pytest.raises(ValueError, match="BR_ADMIN_ENABLED"):
        register_installation(
            app.state.db,
            replace(app.state.settings, admin_enabled=False),
            project["organization_id"],
            10,
            30,
            "ticket",
        )


def test_repository_rename_preserves_stable_authorization(harness):
    app, _, provider, _, _ = harness
    provider.repository["full_name"] = "acme/renamed"
    send(harness)
    drain(app)
    assert run_record(app).status == "published"
    assert ("GET", "/repos/acme/renamed/pulls/1") in provider.requests


def test_comment_scan_cap_leaves_failure_instead_of_duplicate(harness):
    app, _, provider, _, _ = harness
    provider.comments = [
        {"id": i + 1, "body": "human", "user": {"id": i + 1, "type": "User"}} for i in range(100)
    ]
    send(harness)
    drain(app)
    assert run_record(app).error == "github_comment_scan_limit"
    assert not any(
        method == "POST" and path.endswith("comments") for method, path, _ in provider.writes
    )


def test_trusted_policy_is_snapshotted_before_worker_and_candidate_cannot_replace_it(
    harness, monkeypatch
):
    app, _, provider, project, _ = harness
    with app.state.db.session(write=True) as session:
        org = session.get(Organization, project["organization_id"])
        org.plan = "team"
        org.policy = {"version": 1, "thresholds": {"minimum_security_score": 90}}
        org.policy_version = 7

    def worker(_payload, _settings, policy):
        assert policy == {
            "source": "organization",
            "version": 7,
            "rules": {"version": 1, "thresholds": {"minimum_security_score": 90}},
        }
        with app.state.db.session(write=True) as session:
            org = session.get(Organization, project["organization_id"])
            org.policy = {"version": 1, "thresholds": {"minimum_security_score": 1}}
            org.policy_version = 8
        return {"error": "worker_failed"}

    monkeypatch.setattr("blastradius.server.github_service.execute", worker)
    send(harness)
    drain(app)
    with app.state.db.session() as session:
        job = session.get(Analysis, run_record(app).analysis_id)
        assert job.policy_snapshot["version"] == 7
        assert job.policy_snapshot["rules"]["thresholds"]["minimum_security_score"] == 90
    assert provider.checks[0]["conclusion"] == "failure"


def test_key_symlinks_and_nonregular_files_are_unavailable(settings):
    link = settings.github_private_key_file.with_name("key-link.pem")
    link.symlink_to(settings.github_private_key_file)
    for path in (link, settings.github_private_key_file.parent):
        with GitHubAPI(replace(settings, github_private_key_file=path)) as api:
            with pytest.raises(GitHubError, match="github_key_unavailable"):
                api.app_token()


def test_identifiers_and_schema_do_not_leak_provider_secrets_on_failure(harness, caplog):
    app, client, provider, project, _ = harness
    provider.denied_prefix = "/app/installations/"
    send(harness)
    drain(app)
    output = client.get(f"/api/projects/{project['id']}/github").text
    with app.state.db.session() as session:
        delivery = session.get(GitHubDelivery, "delivery-1")
        assert delivery.error == "github_access_denied"
        assert delivery.status == "rejected"
    assert TOKEN not in output + caplog.text


def test_delivery_id_conflict_takes_precedence_over_body_deduplication(harness):
    first = {"action": "ignored-one"}
    second = {"action": "ignored-two"}
    assert send(harness, first, name="ping", delivery="one").status_code == 202
    assert send(harness, second, name="ping", delivery="two").status_code == 202
    assert send(harness, first, name="ping", delivery="two").status_code == 202


@pytest.mark.parametrize("complete", [None, False, "true", "false", 1])
def test_publisher_requires_literal_complete_before_safe_check(harness, complete):
    app, _, _, _, _ = harness
    send(harness)
    drain(app)
    run = run_record(app)
    with app.state.db.session(write=True) as session:
        job = session.get(Analysis, run.analysis_id)
        job.decision = "SAFE TO MERGE"
        session.execute(
            update(Analysis)
            .where(Analysis.id == job.id)
            .values(result={**job.result, "analysis_complete": complete})
        )
    title, conclusion, _, _ = summary(app.state.db, run, app.state.settings)
    assert (title, conclusion) == ("REVIEW REQUIRED", "failure")


@pytest.mark.parametrize("diagnostics, expected", [
    ([{"code": "UNSUPPORTED_RESOURCE", "blocks_analysis": True, "inherited": True}], ("SAFE TO MERGE", "success")),
    ([{"code": "UNSUPPORTED_RESOURCE", "blocks_analysis": True, "inherited": False}], ("REVIEW REQUIRED", "failure")),
    ([{"code": "UNSUPPORTED_RESOURCE", "blocks_analysis": True, "inherited": True},
      {"code": "UNEXPANDED_MODULE", "blocks_analysis": True}], ("REVIEW REQUIRED", "failure")),
    ([], ("REVIEW REQUIRED", "failure")),
], ids=["inherited", "not-inherited", "mixed", "no-gap-named"])
def test_publisher_accepts_safe_for_the_change_only_with_inherited_gaps(harness, diagnostics, expected):
    app, _, _, _, _ = harness
    send(harness)
    drain(app)
    run = run_record(app)
    with app.state.db.session(write=True) as session:
        job = session.get(Analysis, run.analysis_id)
        job.decision = "SAFE TO MERGE"
        session.execute(update(Analysis).where(Analysis.id == job.id).values(result={
            **job.result, "analysis_complete": False, "change_analysis_complete": True, "diagnostics": diagnostics}))
    title, conclusion, text, _ = summary(app.state.db, run, app.state.settings)
    assert (title, conclusion) == expected
    assert ("Parts that were already there were not checked." in text) is (conclusion == "success")


@pytest.mark.parametrize("named, services, provider, expected", [
    (["fastly", "datadog"], ["fastly"], "fastly", ("SAFE TO MERGE", "success")),
    (["fastly", "strict"], ["fastly"], "fastly", ("REVIEW REQUIRED", "failure")),
    (["fastly", "truncated"], ["fastly"], "fastly", ("REVIEW REQUIRED", "failure")),
    (["fastly", "complete"], ["fastly"], "fastly", ("REVIEW REQUIRED", "failure")),
    (["fastly", "partly"], ["fastly"], "fastly", ("REVIEW REQUIRED", "failure")),
    (["fastly"], ["fastly"], "", ("REVIEW REQUIRED", "failure")),
    (["fastly"], [], "fastly", ("REVIEW REQUIRED", "failure")),
    (["datadog"], ["fastly"], "fastly", ("REVIEW REQUIRED", "failure")),
    (None, ["fastly"], "fastly", ("REVIEW REQUIRED", "failure")),
], ids=["named", "strict", "truncated", "complete", "partly", "an-aws-part", "no-reason", "another-service", "no-rule"])
def test_publisher_accepts_services_reviewed_elsewhere_only_with_the_rule(harness, named, services, provider, expected):
    app, _, _, _, _ = harness
    send(harness)
    drain(app)
    run = run_record(app)
    with app.state.db.session(write=True) as session:
        job = session.get(Analysis, run.analysis_id)
        job.decision = "SAFE TO MERGE"
        rules = {"reviewed_elsewhere": {"services": named}, "gate": {"strict_coverage": "strict" in named}} if named else {}
        session.execute(update(Analysis).where(Analysis.id == job.id).values(
            policy_snapshot={"source": "project", "version": 1, "rules": rules}, result={
                **job.result, "decision": "SAFE TO MERGE",
                "analysis_complete": "complete" in (named or []), "change_analysis_complete": "partly" in (named or []),
                "diagnostics": [{"code": "UNSUPPORTED_RESOURCE", "blocks_analysis": True, "inherited": True}],
                "headline": "The policy says fastly changes are reviewed elsewhere (fastly_service_vcl.x).",
                "reviewed_elsewhere": services, "places_to_look": [{"address": "fastly_service_vcl.x", "text": "is new", "provider": provider}],
                "new_findings": [], "new_attack_paths": [], "new_critical_paths": [], "newly_exposed": [], "newly_reachable_sensitive": [],
                "after": {**job.result["after"], "paths_truncated": "truncated" in (named or [])},
                "new_public_ingress": [], "score": {"before": 100, "after": 100, "delta": 0}}))
    title, conclusion, text, _ = summary(app.state.db, run, app.state.settings)
    assert (title, conclusion) == expected
    assert ("reviewed elsewhere" in text) is (conclusion == "success")


def test_expired_run_with_deleted_analysis_cannot_publish(harness):
    app, _, provider, _, _ = harness
    send(harness)
    drain(app)
    run = run_record(app)
    with app.state.db.session(write=True) as session:
        session.delete(session.get(Analysis, run.analysis_id))
        session.get(GitHubRun, run.id).created_at = time.time() - 31 * 86400
    provider.writes.clear()
    with app.state.github.api_factory() as api:
        with pytest.raises(GitHubError, match="github_analysis_expired"):
            publish(api, app.state.db, run.id, app.state.settings)
    assert not provider.writes


def test_slow_response_deadline_is_checked_without_waiting_for_full_chunk(settings, monkeypatch):
    clock = [0]

    class SlowResponse(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(100):
                clock[0] += 10
                yield b" "

    monkeypatch.setattr("blastradius.server.github_api.time.monotonic", lambda: clock[0])
    transport = httpx.MockTransport(lambda _: httpx.Response(200, stream=SlowResponse()))
    with GitHubAPI(settings, transport) as api:
        with pytest.raises(GitHubError, match="github_response_limit"):
            api.request("GET", "/resource", TOKEN)
    assert clock[0] == 90


@pytest.mark.parametrize("settings", [{"rate_limit": 6, "webhook_rate_limit": 20}], indirect=True)
def test_webhook_burst_and_api_use_do_not_block_each_other(harness):
    _, client, _, project, _ = harness
    # The harness already used part of the API limit; use up the rest.
    codes = [client.get(f"/api/projects/{project['id']}").status_code for _ in range(8)]
    assert codes[0] == 200 and codes[-1] == 429
    # More deliveries than the whole API limit are still accepted ...
    for index in range(20):
        assert send(harness, delivery=f"burst-{index}").status_code == 202
    # ... up to the webhook limit, which is refused before anything is stored.
    refused = send(harness, delivery="burst-20")
    assert (refused.status_code, refused.json()) == (429, {"detail": "rate_limit_exceeded"})


@pytest.mark.parametrize("settings", [{"rate_limit": 40, "webhook_rate_limit": 3}], indirect=True)
def test_used_up_webhook_limit_does_not_block_the_api(harness):
    _, client, _, project, _ = harness
    assert [send(harness, delivery=f"d-{index}").status_code for index in range(4)] == [
        202,
        202,
        202,
        429,
    ]
    assert client.get(f"/api/projects/{project['id']}").status_code == 200


@pytest.mark.parametrize("settings", [{"webhook_rate_limit": 40}], indirect=True)
def test_wrong_signatures_are_refused_limited_and_do_not_use_the_webhook_limit(harness):
    app, client, _, project, _ = harness
    bad = "sha256=" + "0" * 64
    for index in range(30):
        response = send(harness, delivery=f"bad-{index}", signature=bad)
        assert (response.status_code, response.json()) == (401, {"detail": "github_signature_invalid"})
    # The address is now refused before its body is read, signed or not.
    assert send(harness, delivery="bad-30", signature=bad).status_code == 429
    assert send(harness, delivery="good-while-blocked").status_code == 429
    # Wrong signatures used none of the allowance for real deliveries or of the API limit.
    assert client.get(f"/api/projects/{project['id']}").status_code == 200
    middleware = app.middleware_stack
    while not hasattr(middleware, "webhook_failures"):
        middleware = middleware.app
    assert middleware.webhooks[1] == 0
    middleware.webhook_failures.clear()
    for index in range(40):
        assert send(harness, delivery=f"good-{index}").status_code == 202


def test_failed_webhook_requests_count_against_the_sender_only(harness):
    app, client, _, _, _ = harness
    headers = {"X-Hub-Signature-256": "sha256=" + "0" * 64, "X-GitHub-Delivery": "x"}
    too_large = b"x" * (app.state.settings.max_body_bytes + 1)
    assert client.post("/api/github/webhook", content=too_large, headers=headers).status_code == 413
    assert (
        client.post(
            "/api/github/webhook", content=b"{}", headers={**headers, "Content-Encoding": "gzip"}
        ).status_code
        == 415
    )
    middleware = app.middleware_stack
    while not hasattr(middleware, "webhook_failures"):
        middleware = middleware.app
    assert [count for _, count in middleware.webhook_failures.values()] == [1]
    assert send(harness).status_code == 202
    assert [count for _, count in middleware.webhook_failures.values()] == [1]


@pytest.mark.parametrize("path, old, new, expected", [
    ("env/prod.tfvars", b"a = 1", b"a = 2", True),
    ("live/terragrunt.hcl", b"a", b"b", True),
    (".github/workflows/deploy.yml", b"run: x -var a=1", b"run: x", True),
    (".github/workflows/deploy.yml", b"run: x", b"run: TF_VAR_a=1 x", True),
    (".github/workflows/test.yml", b"run: x", b"run: y", False),
    ("src/app.py", b"a", b"b", False),
    ("README.md", b"a", b"terraform -var a=1", False),
    ("other/main.tf", b"a", b"b", False),
    ("env/prod.tfvars", b"same", b"same", False),
    ("data.bin", b"a", b"\0" * 300_000, True),
], ids=["tfvars", "terragrunt", "flag-gone", "flag-new", "workflow", "code", "readme", "terraform", "same", "too-large"])
def test_a_changed_file_that_can_set_variables_is_noticed(settings, path, old, new, expected):
    provider = Provider()
    provider.entry_path = path
    provider.files = {BASE: old, HEAD: new}
    repository = Repository.model_validate(provider.repository)
    with GitHubAPI(settings, httpx.MockTransport(provider)) as api:
        assert api.values_can_differ(TOKEN, repository, BASE, HEAD, "infra") is expected


def test_a_changed_link_or_submodule_can_set_variables(settings):
    provider = Provider()
    provider.entry_path, provider.entry_mode = "deploy", "160000"
    provider.files = {BASE: b"a", HEAD: b"b"}
    repository = Repository.model_validate(provider.repository)
    with GitHubAPI(settings, httpx.MockTransport(provider)) as api:
        assert api.values_can_differ(TOKEN, repository, BASE, HEAD, "infra") is True


def _several_files(provider, sides):
    """Answers for trees with more than one file."""
    blobs = {git_blob(data): data for files in sides.values() for data in files.values()}

    def answer(request):
        if request.url.path == "/graphql":
            assert request.method == "POST" and "mutation" not in request.content.decode()
            asked = re.findall(r'f(\w{40}): object\(oid: "(\w{40})"\)', json.loads(request.content)["query"])
            assert asked and all(a == b for a, b in asked)
            provider.groups.append(len(asked))
            return httpx.Response(200, json=provider.group_answer(
                {f"f{sha}": {"text": blobs[sha].decode("utf-8", "replace")} for sha, _ in asked}))
        kind, sha = request.url.path.split("/")[-2:]
        if kind == "blobs":
            getattr(provider, "single", []).append(sha)   # some tests give a function
        if kind == "trees":
            return httpx.Response(200, json={"sha": sha, "truncated": False, "tree": [
                {"path": path, "mode": "160000", "type": "commit", "sha": git_blob(data)} if data.startswith(b"submodule") else
                {"path": path, "mode": "120000" if data.startswith(b"../") else "100644", "type": "blob", "sha": git_blob(data), "size": len(data)}
                for path, data in sides[sha].items()]})
        if kind == "blobs":
            data = blobs[sha]
            return httpx.Response(200, json={"sha": sha, "size": len(data), "encoding": "base64",
                                             "content": base64.b64encode(data).decode()})
        return provider(request)
    return answer


_APP = b'module "app" {\n  source = "../../modules/app"\n  internal = var.x\n}\n'


@pytest.mark.parametrize("root, unchanged, path, old, new, expected", [
    ("modules/app", {}, "live/prod/main.tf", _APP, _APP.replace(b"var.x", b"false"), True),
    ("modules/app", {"live/prod/main.tf": _APP}, "live/prod/variables.tf", b"a", b"b", True),
    ("modules/other", {"live/prod/main.tf": _APP}, "live/prod/variables.tf", b"a", b"b", False),
    ("modules/app", {"live/prod/main.tf": _APP}, "modules/app/main.tf", b"a", b"b", False),
    (".", {"live/main.tf": b'module "a" {\n  source = "../"\n}'}, "live/variables.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP}, "stage/main.tf", b"a", b"b", False),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'strcontains(file("../../stage/main.tf"), "x")')}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'[for f in fileset("../../stage", "*") : file("../../stage/${f}")]')}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "live/prod/x.tf": b"../y.tf", "live/y.tf": b"../shared/z.tf"}, "shared/z.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "live/prod/x.tf.json": b"../../shared/z.tf.json",
                     "shared/z.tf.json": b'{"module": {"s": {"source": "./names"}}}'}, "live/prod/names/outputs.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP + b'module "n" {\n  source = "./names"\n}\n', "live/prod/names": b"../../shared/names"},
     "shared/names/outputs.tf", b"a", b"b", True),
    ("modules/app", {"live/main.tf": b'module "a" {\n  source = "./all/app"\n}\n', "live/all": b"../modules"}, "live/x.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "live/prod/names": b"../../shared/names"}, "shared/names/outputs.tf", b"a", b"b", False),
    ("modules/app", {"live/prod/main.tf": _APP, "live/prod/x.tf": b"../../alias/x.tf", "alias": b"../shared"}, "shared/x.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'file(var.name)')}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'templatefile("${var.name}", {})')}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'templatefile("a.tftpl", {})')}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'file("a.json")'), "live/prod/a.json": b"../../stage/main.tf"}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP + b'data "local_file" "s" {\n  filename = var.name\n}\n'}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP + b'module "s" {\n  source = "../../st\\u0061ge"\n}\n'}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf.json": b'{"module": {"app": {"source": "..\\/..\\/modules\\/app"}}}'}, "live/prod/x.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"/app", b"/\\u0061pp")}, "live/prod/x.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP + b'data /* a */ "external" "s" {\n}\n'}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'file("a.md")'), "live/prod/a.md": b"../../stage/main.tf"}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP + b'resource "archive_file" "p" {\n  source_dir = "../../stage"\n}\n'}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "live/prod/x.tf": b"../any"}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'file("${path.module}/a.json")')}, "stage/main.tf", b"a", b"b", False),
    ("modules/app", {"live/prod/main.tf": _APP.replace(b"var.x", b'file("${path.module}/a/${var.name}.json")')}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "x.tf": b"x.tf"}, "stage/main.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "live/prod/x.tf": b"../shared/z.tf"}, "shared/other.tf", b"a", b"b", False),
    ("modules/app", {"live/prod/main.tf": b"../../shared/z.tf"}, "live/prod/x.tf", b"a", b"b", False),
    ("modules/app", {"live/prod/main.tf": b"../../shared/z.tf", "shared/z.tf": _APP}, "live/prod/x.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP + b'module "names" {\n  source /* a */ = # b\n // c\n (("../names"))\n}\n'}, "live/names/outputs.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP + b'module "names" {\n  source = "../names"\n}\n'}, "live/names/outputs.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "all/main.tf": b'module "p" {\n  source = "../live/prod"\n}\n'}, "all/x.tf", b"a", b"b", True),
    ("modules/app", {"live/prod/main.tf": _APP, "modules/app/main.tf": b'module "d" {\n  source = "../disk"\n}\n'}, "modules/disk/main.tf", b"a", b"b", False),
    ("modules/app", {"live/prod/main.tf": _APP, "modules/app/main.tf": b'module "s" {\n  source = "./sub"\n}\n',
                     "modules/app/sub/main.tf": b'module "x" {\n  source = "../../disk"\n}\n'}, "modules/disk/main.tf", b"a", b"b", False),
    ("infra", {"live/terragrunt.hcl": b"x"}, "live/env.yaml", b"a: 1", b"a: 2", True),
    ("infra", {}, "live/env.yaml", b"a: 1", b"a: 2", False),
], ids=["caller", "beside-the-caller", "another-module", "only-the-module", "root-is-called", "caller-elsewhere", "read-as-a-text", "listed", "linked", "linked-json", "linked-folder", "caller-with-a-linked-folder", "unused-linked-folder", "link-through-a-linked-folder", "computed-name", "computed-template", "template", "linked-data", "data-source", "escaped-source", "json-caller", "escaped-caller", "comment-in-a-data-source", "linked-document", "archive", "link-to-something", "another-file", "computed-ending", "link-to-itself", "beside-the-linked", "a-link", "caller-is-linked", "comments", "result-of-another-module",
        "caller-of-the-caller", "module-of-the-module", "module-below-the-module", "terragrunt", "yaml"])
def test_the_caller_of_a_module_can_set_its_variables(settings, root, unchanged, path, old, new, expected):
    provider = Provider()
    sides = {BASE: {**unchanged, path: old}, HEAD: {**unchanged, path: new}}
    repository = Repository.model_validate(provider.repository)
    with GitHubAPI(settings, httpx.MockTransport(_several_files(provider, sides))) as api:
        assert api.values_can_differ(TOKEN, repository, BASE, HEAD, root) is expected


_READS = 'resource "aws_iam_policy" "p" {\n  policy = %s\n}\n'


@pytest.mark.parametrize("policy, changed, unused", [
    ('file("${path.module}/policy.json")', {"live/prod/policy.json", "app/code.py", "live/prod/notes.txt"}, {"app/code.py", "live/prod/notes.txt"}),
    ('file("${path.module}/${var.name}.json")', {"live/prod/policy.json", "live/prod/notes.txt"}, {"live/prod/notes.txt"}),
    ('file(var.name)', {"live/prod/policy.json", "app/code.py"}, set()),
    ('templatefile("${path.module}/list.tftpl", {})', {"live/prod/policy.json", "app/code.py"}, set()),
    ('jsonencode({})', {"live/prod/policy.json", "app/code.py"}, {"live/prod/policy.json", "app/code.py"}),
], ids=["by-name", "by-ending", "any-file", "a-template-that-reads", "no-file"])
def test_which_changed_files_the_code_can_use(settings, policy, changed, unused):
    """`file_use.files_beside` with the files of a repository on GitHub; the rules are tested in test_file_use.py."""
    provider = Provider()
    code = (_READS % policy + 'variable "name" {}\n').encode()
    same = {"live/prod/main.tf": code, "live/prod/list.tftpl": b'${file("live/prod/policy.json")}'}
    sides = {BASE: {**same, **dict.fromkeys(changed, b"a")}, HEAD: {**same, **dict.fromkeys(changed, b"b")}}
    repository = Repository.model_validate(provider.repository)
    files = {"main.tf": code.decode()}
    with GitHubAPI(settings, httpx.MockTransport(_several_files(provider, sides))) as api:
        digests = [api.file_digests(TOKEN, repository, sha, "live/prod", files) for sha in (BASE, HEAD)]
        beside = api.files_beside(TOKEN, repository, BASE, HEAD, "live/prod", files, files, digests)
        assert set(beside.unused) & changed == unused
        assert {"../../app/code.py"} <= digests[0].digests.keys() or "app/code.py" not in changed   # its name is nowhere in the code
        assert api.only_read_files_differ(TOKEN, repository, BASE, HEAD, "live/prod", files, files, False, beside) is (unused == changed)


def _many(count, **more):
    return {**{f"m{n}/main.tf": b"x = %d" % n for n in range(count)}, **{k.replace("__", "/") + ".tf": v for k, v in more.items()}}


def _large(settings, sides, root="modules/app", group_answer=lambda files: {"data": {"repository": files}}):
    provider = Provider()
    provider.groups, provider.single, provider.group_answer = [], [], group_answer
    with GitHubAPI(settings, httpx.MockTransport(_several_files(provider, sides))) as api:
        return api.values_file(TOKEN, Repository.model_validate(provider.repository), BASE, HEAD, root), provider


def test_a_large_repository_is_read_in_groups(settings):
    """More Terraform files elsewhere than can be read one by one."""
    before = _many(250, live__prod=b"x")
    found, provider = _large(settings, {BASE: before, HEAD: {**before, "m7/main.tf": b"y"}})
    assert found == "" and provider.groups == [100, 100, 52] and not provider.single
    caller = {"live/prod/main.tf": _APP}
    found, _ = _large(settings, {BASE: {**before, **caller}, HEAD: {**before, **caller, "m7/main.tf": b"y"}})
    assert found == ""   # the changed file has nothing to do with the caller
    found, _ = _large(settings, {BASE: {**before, **caller}, HEAD: {**before, **caller, "live/prod/x.tf": b"y"}})
    assert found == "live/prod/x.tf"   # the file that changed, not the one that calls


@pytest.mark.parametrize("group_answer", [
    lambda files: {"data": None, "errors": [{"type": "RATE_LIMITED"}]},
    lambda files: {"data": {"repository": dict.fromkeys(files)}},
    lambda files: {"data": {"repository": {name: {"text": "cut"} for name in files}}},
    lambda files: [],
], ids=["error", "missing", "not-whole", "shape"])
def test_files_that_a_group_does_not_give_are_not_known(settings, group_answer):
    before = _many(160)
    found, provider = _large(settings, {BASE: before, HEAD: {**before, "m7/main.tf": b"y"}}, group_answer=group_answer)
    assert found == "m7/main.tf" and not provider.single
    limited = isinstance(group_answer({}), dict) and "errors" in group_answer({})
    assert len(provider.groups) == (1 if limited else 2)   # after a limit the next question would get the same answer


def test_no_file_is_asked_for_after_a_limit(settings):
    """The first 100 arrive. The last group is small enough to be read one by one, but GitHub said to wait."""
    before = _many(110)
    found, provider = _large(settings, {BASE: before, HEAD: {**before, "m7/main.tf": b"y"}}, group_answer=lambda files: (
        {"data": {"repository": files}} if len(files) == 100 else {"data": None, "errors": [{"type": "RATE_LIMITED"}]}))
    assert found == "m7/main.tf" and len(provider.groups) == 2 and not provider.single


def test_a_few_files_that_a_group_does_not_give_are_read_one_by_one(settings):
    before = {**_many(60), "live/prod/main.tf": b"\xff" + _APP}   # not UTF-8: the group gives another text
    found, provider = _large(settings, {BASE: before, HEAD: {**before, "live/prod/x.tf": b"y"}})
    assert found == "live/prod/x.tf" and provider.single == [git_blob(before["live/prod/main.tf"])]


def test_a_text_with_another_digest_is_an_error_and_not_an_answer(settings, monkeypatch):
    monkeypatch.setattr("blastradius.server.github_api._is_blob", lambda content, sha: False)
    before = {"live/prod/main.tf": _APP}
    with pytest.raises(GitHubError, match="github_blob_mismatch"):
        _large(settings, {BASE: before, HEAD: {**before, "live/prod/x.tf": b"y"}})


@pytest.mark.parametrize("left", ["requests", "time"])
def test_the_rest_of_a_group_is_not_read_when_the_budget_ends(settings, monkeypatch, left):
    before = _many(60)
    sides = {BASE: before, HEAD: {**before, "m7/main.tf": b"y"}}
    provider = Provider()
    with GitHubAPI(settings, httpx.MockTransport(_several_files(provider, sides))) as api:
        def answer(files):   # the first 30 are missing
            if left == "time":
                api.deadline = 0
            return {"data": {"repository": dict(list(files.items())[30:])}}
        provider.group_answer = answer
        repository = Repository.model_validate(provider.repository)
        api._tree(TOKEN, repository, BASE), api._tree(TOKEN, repository, HEAD)
        api.remaining = 45 if left == "requests" else 160
        assert api.values_file(TOKEN, repository, BASE, HEAD, "infra") == "m7/main.tf"
        assert api.remaining >= 20
    assert provider.groups and len(provider.single) == (24 if left == "requests" else 0)


def test_too_many_files_for_groups_are_not_known(settings, monkeypatch):
    monkeypatch.setattr("blastradius.server.github_api.MAX_GROUPS", 2)
    before = _many(250)
    found, provider = _large(settings, {BASE: before, HEAD: {**before, "m7/main.tf": b"y"}})
    assert found == "m7/main.tf" and not provider.groups


def _with_modules(ranges, **files):
    """A project in `live/prod` that calls a module beside it, in a repository with other folders."""
    main = (b'module "net" {\n  source = "../../modules/net"\n  ranges = %s\n}\n'
            b'resource "aws_instance" "i" {\n  vpc_security_group_ids = [module.net.id]\n}\n') % ranges
    group = (b'variable "ranges" {}\nresource "aws_security_group" "g" {\n  ingress {\n    from_port = 22\n    to_port = 22\n'
             b'    protocol = "tcp"\n    cidr_blocks = var.ranges\n  }\n}\noutput "id" {\n  value = aws_security_group.g.id\n}\n')
    return {"live/prod/main.tf": main, "live/prod/terraform.tfvars": b'x = 1\n', "modules/net/main.tf": group,
            "modules/net/README.md": b"x", "modules/unused/main.tf": b"not terraform {", "live/prod/old/main.tf": b"{{",
            **{name.replace("__", "/"): data for name, data in files.items()}}


@pytest.mark.parametrize("main, changed, same", [
    (b"a", {}, True),
    (b"a", {"README.md": b"new", "docs/x.md": b"new"}, True),
    (b"a", {"live/prod/main.tf": b"b", "modules/net/main.tf": b"b"}, True),
    (b"a", {"app.py": b"new"}, False),
    (b"a", {"live/prod/policy.json": b"new"}, False),
    (b"a", {"modules/unused/main.tf": b"new"}, True),
    (b'x = fileset("../stage", "*.json")', {"stage/x.tf.json": b"{}"}, False),
    (b'x = file("../assets/${var.name}")', {"stage/main.tf": b"new"}, False),   # `../stage/main.tf` is a name too
    (b'module "m" { source = "\\u002e./net" }', {"stage/main.tf": b"new"}, False),
    (b'resource "archive_file" "p" {\n  source_dir = var.x\n}', {"stage/main.tf": b"new"}, False),
    (b'x = {\n  folder = "../stage"\n}', {"stage/main.tf": b"new"}, False),
    (b'x = split(".", replace(a, ".", "/"))', {"stage/main.tf": b"new"}, True),
    (b'source_path = "src"', {"live/prod/src/main.tf": b"new"}, False),
    (b'source_path = "src"', {"live/stage/main.tf": b"new"}, True),
    (b'x = "${path.module}/../stage"', {"stage/main.tf": b"new"}, False),
    (b'module "m" { source = local.net }', {"stage/main.tf": b"new"}, False),
    (b'module "m" { source = "../../modules/net" }', {"stage/main.tf": b"new"}, True),
    (b'source = "./gone"', {"stage/main.tf": b"new"}, False),   # a module that was not read can use it
    (b'x = file("../../stage/main.tf")', {"stage/main.tf": b"new"}, False),
    (b'x = file("README.md")', {"README.md": b"new"}, False),
    (b'x = file(one(fileset(".", "READ*")))', {"README.md": b"new"}, False),
    (b'x = file("../../modules/net/main.tf")', {"modules/net/main.tf": b"b"}, False),
    (b"a", {"live/prod/envs/prod.tfvars": b"x = 1"}, True),
    (b'source = "acme/iam/aws"', {"live/prod/envs/prod.tfvars": b"x = 1"}, False),
    (b'source = "acme/iam/aws"', {"live/prod/terraform.tfvars": b"x = 1"}, True),
])
def test_whether_every_changed_file_was_read(settings, main, changed, same):
    provider = Provider()
    old = {"live/prod/main.tf": main, "modules/net/main.tf": b"a", "README.md": b"old"}
    sides = {BASE: old, HEAD: {**old, **changed}}
    repository = Repository.model_validate(provider.repository)
    read = [{posixpath.relpath(name, "live/prod"): text.decode() for name, text in files.items()
             if name in ("live/prod/main.tf", "modules/net/main.tf") or name.endswith(".tfvars")}
            for files in sides.values()]
    with GitHubAPI(settings, httpx.MockTransport(_several_files(provider, sides))) as api:
        assert api.only_read_files_differ(TOKEN, repository, BASE, HEAD, "live/prod", *read) is same
        left = api.remaining
        api.only_read_files_differ(TOKEN, repository, BASE, HEAD, "live/prod", *read)
        assert api.remaining == left   # the lists of files are asked for once


@pytest.mark.parametrize("changed, decision", [
    ({"README.md": b"new"}, "SAFE TO MERGE"), ({"p.json": b"[]"}, "REVIEW REQUIRED"),
], ids=["document", "policy"])
def test_a_pull_request_without_a_change_of_terraform_files(harness, monkeypatch, changed, decision):
    app, client, provider, _, _ = harness
    text = b'resource "aws_sqs_queue_policy" "l" {\n  queue_url = "q"\n  policy = file("p.json")\n}\n'
    old = {"main.tf": text, "p.json": b"{}", "README.md": b"old"}
    sides = {BASE: old, HEAD: {**old, **changed}}
    inner = provider.__class__.__call__
    monkeypatch.setattr(provider.__class__, "__call__",
                        lambda self, request: _several_files(lambda other: inner(self, other), sides)(request))
    assert send(harness).status_code == 202
    drain(app)
    job = client.get(f"/api/analyses/{run_record(app).analysis_id}").json()
    assert job["status"] == "succeeded", job["error"]
    assert job["result"]["analysis_complete"] is False and job["result"]["decision"] == decision


def test_a_changed_submodule_is_named_without_a_variable(harness, monkeypatch):
    app, client, provider, _, _ = harness
    text = b'terraform {\n  required_version = ">= 1.%d"\n}\nresource "aws_lb" "front" {\n  name = file("tools/name.txt")\n}\n'
    sides = {sha: {"main.tf": text % n, "tools": b"submodule %d" % n} for n, sha in ((11, BASE), (12, HEAD))}
    inner = provider.__class__.__call__
    monkeypatch.setattr(provider.__class__, "__call__",
                        lambda self, request: _several_files(lambda other: inner(self, other), sides)(request))
    assert send(harness).status_code == 202
    drain(app)
    job = client.get(f"/api/analyses/{run_record(app).analysis_id}").json()
    assert job["status"] == "succeeded", job["error"]
    assert job["result"]["decision"] == "REVIEW REQUIRED"
    assert [place["address"] for place in job["result"]["places_to_look"]] == ["tools"]


def test_the_modules_of_a_project_are_read_from_github(harness, monkeypatch):
    app, client, provider, project, _ = harness
    sides = {BASE: _with_modules(b'["10.0.0.0/8"]'), HEAD: _with_modules(b'["0.0.0.0/0"]')}
    with app.state.db.session(write=True) as session:
        for stored in session.scalars(select(Project)):
            stored.terraform_root = "live/prod"
    inner = provider.__class__.__call__
    fetched = []

    def answer(self, request):
        if "/git/blobs/" in request.url.path:
            fetched.append(request.url.path)
        return _several_files(lambda other: inner(self, other), sides)(request)

    monkeypatch.setattr(provider.__class__, "__call__", answer)
    assert send(harness).status_code == 202
    drain(app)
    job = client.get(f"/api/analyses/{run_record(app).analysis_id}").json()
    assert job["status"] == "succeeded" and job["result"]["analysis_complete"] is True, job
    assert [path["nodes"] for path in job["result"]["new_attack_paths"]] == [
        ["INTERNET", "module.net.aws_security_group.g", "aws_instance.i"]]
    assert "module.net.aws_security_group.g" in provider.comments[0]["body"]
    assert "`modules/net/main.tf`" not in provider.comments[0]["body"]   # only the call changed
    assert len(fetched) == len(set(fetched)) == 3   # two versions of the call, and the module once


@pytest.mark.parametrize("path, decision", [("live/prod/main.tf", "REVIEW REQUIRED"), ("modules/unused/main.tf", "SAFE TO MERGE")])
def test_a_check_asks_when_only_the_caller_of_the_module_changes(harness, monkeypatch, path, decision):
    """The project is the module itself, with a part that is never analyzed."""
    app, client, provider, project, _ = harness
    old = _with_modules(b'["10.0.0.0/8"]', modules__net__more=b"")
    old["modules/net/gap.tf"] = b'resource "google_project" "p" {\n  name = var.ranges\n}\n'
    sides = {BASE: old, HEAD: {**old, path: old[path].replace(b"10.0.0.0/8", b"0.0.0.0/0") + b"\n"}}
    with app.state.db.session(write=True) as session:
        for stored in session.scalars(select(Project)):
            stored.terraform_root = "modules/net"
    inner = provider.__class__.__call__
    monkeypatch.setattr(provider.__class__, "__call__",
                        lambda self, request: _several_files(lambda other: inner(self, other), sides)(request))
    assert send(harness).status_code == 202
    drain(app)
    job = client.get(f"/api/analyses/{run_record(app).analysis_id}").json()
    assert job["status"] == "succeeded" and job["result"]["decision"] == decision, job["error"]
    assert [place["address"] for place in job["result"]["places_to_look"]] == ([path] if decision == "REVIEW REQUIRED" else [])


@pytest.mark.parametrize(("extra", "mode"), [
    ({"modules__net__more.tf.json": b"{}"}, "100644"),
    ({"modules__net__link.tf": b"x"}, "120000"),
])
def test_a_module_folder_that_is_not_plain_is_not_read(settings, extra, mode):
    provider = Provider()
    sides = {BASE: _with_modules(b"[]", **extra)}
    answer = _several_files(provider, sides)

    def with_mode(request):
        response = answer(request)
        if "/git/trees/" in request.url.path:
            tree = response.json()
            for entry in tree["tree"]:
                entry["mode"] = mode if entry["path"].endswith(("link.tf", ".tf.json")) else entry["mode"]
            return httpx.Response(200, json=tree)
        return response

    repository = Repository.model_validate(provider.repository)
    with GitHubAPI(settings, httpx.MockTransport(with_mode)) as api:
        assert set(api.snapshot(TOKEN, repository, BASE, "live/prod")) == {"main.tf"}


def test_modules_that_do_not_fit_are_left_out(settings):
    provider = Provider()
    sides = {BASE: _with_modules(b"[]", **{f"modules__net__{n}.tf": b"#" for n in range(settings.max_files)})}
    repository = Repository.model_validate(provider.repository)
    with GitHubAPI(settings, httpx.MockTransport(_several_files(provider, sides))) as api:
        assert set(api.snapshot(TOKEN, repository, BASE, "live/prod")) == {"main.tf"}


def test_module_files_have_plain_names():
    from blastradius.server.schemas import terraform_file_name
    for name in ("main.tf", "_data.tf", "modules/net/main.tf", "../net/main.tf", "../../a/b_c/d-e/x.y.tf", "../a.tf"):
        assert terraform_file_name(name), name
    for name in ("", ".tf", "a.tf.json", "/etc/a.tf", "a/../b.tf", "a//b.tf", "a/./b.tf", "a\\b.tf", ".git/a.tf",
                 "a/.x/b.tf", "a b.tf", "../" * 9 + "a/b.tf", "a/" * 11 + "b.tf", "a..tf", "C:/a.tf", "a\n.tf"):
        assert not terraform_file_name(name), name


def test_a_comment_before_a_variable_does_not_switch_the_rule_off(harness, monkeypatch):
    app, _, provider, _, _ = harness
    text = b'/* owner */ variable "team" {\n  default = "%s"\n}\n'
    provider.files = {BASE: text % b"a", HEAD: text % b"b"}
    asked = []
    monkeypatch.setattr(GitHubAPI, "values_file", lambda self, *args: asked.append(args[-1]) or "x.tfvars")
    monkeypatch.setattr(GitHubAPI, "only_read_files_differ", lambda self, *args: False)
    send(harness)
    drain(app)
    assert len(asked) == 1


@pytest.fixture
def redelivery_round():
    """Naming this fixture lets the service ask GitHub for missed deliveries (see conftest)."""


def redelivered(provider):
    return [path.split("/")[4] for method, path in provider.requests if method == "POST"]


def test_a_missed_delivery_is_asked_for_again_and_runs_once(harness, redelivery_round):
    app, _, provider, project, _ = harness
    missed = app.state.github.missed
    assert send(harness, delivery="stored-1").status_code == 202
    drain(app)
    lost = provider.attempt("lost-1")
    provider.delivery_pages = [[
        provider.attempt("push-1", event="push", action=None),
        provider.attempt("closed-1", action="closed"),
        provider.attempt("arrived-1", 202),
        provider.attempt("stored-1", 504),
        lost,
        provider.attempt("old-1", minutes=600),
    ]]
    provider.requests.clear()
    lines: list[str] = []
    keep = logging.Handler()
    keep.emit = lambda record: lines.append(record.getMessage())
    logger = logging.getLogger("blastradius.server.github_redelivery")
    logger.addHandler(keep)
    try:
        assert missed.run() == {
            "listed": 5, "missed": 1, "requested": 1, "given_up": 0, "stopped": "",
        }
    finally:
        logger.removeHandler(keep)
    assert redelivered(provider) == [str(lost["id"])]
    assert [json.loads(line) for line in lines] == [{
        "event": "github.redelivery_round",
        "listed": 5, "missed": 1, "requested": 1, "given_up": 0, "stopped": "",
    }]

    # GitHub sends it again under the same GUID, with another head than the stored one.
    provider.pull["head"]["sha"] = "c" * 40
    provider.files["c" * 40] = provider.files[HEAD]
    assert send(harness, delivery="lost-1").json()["status"] != "duplicate"
    drain(app)
    assert send(harness, delivery="lost-1").json()["status"] == "duplicate"
    drain(app)
    with app.state.db.session() as session:
        assert session.scalar(select(func.count()).select_from(GitHubRun)) == 2
        assert session.get(Usage, (project["organization_id"], period())).analyses == 1

    provider.delivery_pages[0].insert(0, provider.attempt("lost-1", 202, 1, redelivery=True))
    provider.requests.clear()
    assert missed.run()["requested"] == 0 and redelivered(provider) == []


def test_an_old_installation_message_is_not_asked_for_again(harness, redelivery_round):
    """Removed while the service slept, then added again: "removed" must not arrive last."""
    app, _, provider, _, _ = harness
    life = {"event": "installation_repositories"}
    removed = provider.attempt("removed-1", minutes=9, action="removed", **life)
    other = provider.attempt("other-1", minutes=8, action="removed", **life, installation_id=11)
    pull = provider.attempt("pull-1", minutes=7)
    provider.delivery_pages = [[
        provider.attempt("suspend-1", 202, 3, event="installation", action="suspend"),
        provider.attempt("unknown-1", minutes=6, action="added", **life, installation_id=None),
        pull, other, removed,
    ]]
    provider.requests.clear()
    assert app.state.github.missed.run()["requested"] == 2
    assert redelivered(provider) == [str(other["id"]), str(pull["id"])]

    provider.delivery_pages = [[removed]]
    provider.requests.clear()
    assert app.state.github.missed.run()["requested"] == 1


def test_redelivery_keeps_its_limits(harness, redelivery_round):
    app, _, provider, _, _ = harness
    missed = app.state.github.missed
    tried = [
        provider.attempt("tried-1", 502, 4 - n, redelivery=True) for n in range(MAX_REDELIVERIES)
    ] + [provider.attempt("tried-1", minutes=9)]
    cut = [provider.attempt("cut-1", 502, 4, redelivery=True)]  # its first attempt is too old
    many = [provider.attempt(f"many-{n}", minutes=10 + n) for n in range(MAX_PER_ROUND + 2)]
    provider.delivery_pages = [tried + cut + many]
    provider.requests.clear()
    assert missed.run() == {
        "listed": len(tried + cut + many),
        "missed": 1 + len(many),
        "requested": MAX_PER_ROUND,
        "given_up": 1,
        "stopped": "round_limit",
    }
    oldest_first = [str(attempt["id"]) for attempt in reversed(many)]
    assert redelivered(provider) == oldest_first[:MAX_PER_ROUND]

    # GitHub's list does not show the new attempts yet: the process counts its own requests.
    provider.delivery_pages = [[provider.attempt("silent-1")]]
    provider.requests.clear()
    for _ in range(MAX_REDELIVERIES + 2):
        missed.run()
    assert len(redelivered(provider)) == MAX_REDELIVERIES

    provider.delivery_pages = [[provider.attempt(f"page-{n}", 202)] for n in range(MAX_PAGES + 2)]
    provider.listings = 0
    assert missed.run()["listed"] == MAX_PAGES and provider.listings == MAX_PAGES


@pytest.mark.parametrize(("status", "headers", "stopped"), [
    (403, {"retry-after": "60"}, "rate_limited"),
    (429, {}, "rate_limited"),
    (422, {}, "rate_limited"),
    (500, {}, "github_unavailable"),
])
def test_redelivery_stops_when_github_refuses(harness, redelivery_round, status, headers, stopped):
    app, _, provider, _, _ = harness
    provider.delivery_pages = [[provider.attempt(f"lost-{n}") for n in range(3)]]
    provider.redelivery_status, provider.redelivery_headers = status, headers
    provider.requests.clear()
    counts = app.state.github.missed.run()
    assert counts["stopped"] == stopped and counts["requested"] == 0
    assert len(redelivered(provider)) == 1


def test_a_failing_redelivery_round_never_stops_the_service(harness, redelivery_round, caplog):
    app, _, provider, _, _ = harness
    missed = app.state.github.missed
    provider.transient_reads = 5
    assert missed.run()["stopped"] == "github_unavailable"
    provider.delivery_pages = [[{"id": "x"}]]
    assert missed.run()["stopped"] == "github_response_invalid"
    provider.delivery_pages = [[provider.attempt("gone-1"), provider.attempt("lost-1", minutes=8)]]
    provider.redelivery_status = 404
    assert missed.run() == {
        "listed": 2, "missed": 2, "requested": 0, "given_up": 0, "stopped": "",
    }
    app.state.github.missed = MissedDeliveries(app.state.db, lambda: 1 / 0)
    assert app.state.github.missed.run()["stopped"] == "ZeroDivisionError"
    assert TOKEN not in caplog.text
    assert send(harness).status_code == 202
    drain(app)
    assert run_record(app).status == "published"


def test_the_service_asks_for_missed_deliveries_when_it_starts(redelivery_round, harness):
    provider = harness[2]
    deadline = time.monotonic() + 10
    while not provider.listings and time.monotonic() < deadline:
        time.sleep(0.05)
    assert provider.listings == 1


def landed(provider, number=1, sha=HEAD, parents=(BASE, HEAD), commits=1, message="landed"):
    provider.files[sha] = provider.files[HEAD]
    provider.commits[sha] = {"sha": sha, "parents": [{"sha": p} for p in parents],
                             "message": message}
    provider.details[f"/repos/acme/infra/pulls/{number}"] = {
        "commits": commits, "head": {"sha": "f" * 40}}
    provider.details[f"/repos/acme/infra/pulls/{number}/commits"] = [{"commit": {"message": "another"}}] * commits
    return {"number": number, "base": {"ref": "main"}, "title": "x" * 250,
            "merged_at": f"2026-01-{number:02}T00:00:00Z", "merge_commit_sha": sha}


def rebased(provider, number, messages, before=BASE, landed_messages=None):
    """A pull request whose commits are on the branch one after the other."""
    shas = [f"{number:02x}{i:038x}" for i in range(len(messages))]
    chain = [before, *shas]
    for sha, parent_sha, message in zip(shas, chain, landed_messages or messages):
        provider.commits[sha] = {"sha": sha, "parents": [{"sha": parent_sha}], "message": message}
        provider.files[sha] = provider.files[HEAD]
    head = f"{number:02x}" + "e" * 38
    provider.commits[head] = {"sha": head, "message": messages[-1]}
    path = f"/repos/acme/infra/pulls/{number}"
    provider.details[path] = {"commits": len(messages), "head": {"sha": head}}
    provider.details[path + "/commits"] = [{"commit": {"message": m}} for m in messages]
    return {"number": number, "base": {"ref": "main"}, "title": "t", "merged_at": f"2026-01-{number:02}T00:00:00Z", "merge_commit_sha": shas[-1]}


def replay_result(harness):
    app, client, _, project, _ = harness
    app.state.github.replays.executor.submit(lambda: None).result(timeout=30)
    return client.get(f"/api/projects/{project['id']}/replay").json()


def test_project_replay_landings_and_limit(harness):
    app, client, provider, project, _ = harness
    provider.commits["f" * 40] = {"sha": "f" * 40, "message": "original"}
    provider.closed = [
        [landed(provider, 1, "1" * 40), landed(provider, 4, "4" * 40, (BASE,), 2, "original\n"),
         landed(provider, 6, "6" * 40, ()), dict(landed(provider, 7, "7" * 40), merged_at=None)],
        [landed(provider, 2), landed(provider, 5, "5" * 40, (BASE,), 2, "original"),
         landed(provider, 3, "3" * 40, (BASE,)), dict(landed(provider, 8, "8" * 40), base={"ref": "other"})],
        [], [], [], [landed(provider, 9, "9" * 40)],
    ]
    path = f"/api/projects/{project['id']}/replay"
    assert client.get(path).json()["status"] == "none"
    with app.state.db.session(write=True) as session:
        session.add(Usage(organization_id=project["organization_id"], period=period(), analyses=75))
    assert client.post(path).status_code == 202
    record = replay_result(harness)
    assert record["status"] == "finished" and not record["all_inspected"]
    assert record["branch"] == "main"
    assert [row["number"] for row in record["rows"]] == [6, 5, 4, 3, 2, 1]
    for row in record["rows"]:
        assert len(row["title"]) == 200
        if row["number"] >= 5:
            assert row["status"] == "unchecked" and row["reason"]
        else:
            assert row["status"] == "checked" and row["decision"] == "BLOCK CHANGE", row
    assert not provider.writes
    assert TOKEN not in json.dumps(record) and "cidr_blocks =" not in json.dumps(record)
    with app.state.db.session() as session:
        assert session.scalar(select(Usage.analyses)) == 75
        assert session.scalar(select(Analysis)) is None
    denied = client.post(path)
    assert denied.status_code == 429 and denied.json()["detail"] == "replay_too_soon"
    assert 0 < int(denied.headers["Retry-After"]) <= 3600


def test_project_replay_stops_when_later_pages_must_be_older(harness):
    _, client, provider, project, _ = harness
    first = [dict(landed(provider, n, f"{n:040x}", ()), updated_at=f"2026-01-{n:02}T00:00:09Z") for n in range(15, 0, -1)]
    first.append(dict(landed(provider, 30, "9" * 40), merged_at=None, updated_at="2026-01-01T00:00:01Z"))
    provider.closed = [first, [landed(provider, 16, "0" * 40, ())], []]
    path = f"/api/projects/{project['id']}/replay"
    assert client.post(path).status_code == 202
    record = replay_result(harness)
    # The last one was touched after #1 was merged, so page two can still hold a newer merge.
    assert [row["number"] for row in record["rows"]] == list(range(16, 1, -1)) and record["all_inspected"]
    pages = [url for _, url in provider.requests if url == "/repos/acme/infra/pulls"]
    assert len(pages) == 3


def test_project_replay_reads_one_page_when_it_is_certain(harness):
    _, client, provider, project, _ = harness
    provider.closed = [[dict(landed(provider, n, f"{n:040x}", ()), updated_at=f"2026-01-{n:02}T00:00:00Z")
                        for n in range(16, 0, -1)], [landed(provider, 20)]]
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    record = replay_result(harness)
    assert [row["number"] for row in record["rows"]] == list(range(16, 1, -1)) and record["all_inspected"]
    assert len([url for _, url in provider.requests if url == "/repos/acme/infra/pulls"]) == 1


def test_project_replay_shows_the_changes_of_terraform_and_counts_the_others(harness):
    _, client, provider, project, _ = harness
    same = [landed(provider, n, f"{n:040x}", (f"{n:040x}",)) for n in range(15, 0, -1)]
    provider.closed = [same]
    # #13 and #2 changed something: the parent has the other files.
    for n in (13, 2):
        provider.commits[f"{n:040x}"]["parents"] = [{"sha": BASE}]
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    record = replay_result(harness)
    assert [row["number"] for row in record["rows"]] == [13, 2] and record["skipped"] == 13
    assert {row["decision"] for row in record["rows"]} == {"BLOCK CHANGE"}
    # Equal files are read from GitHub once for the whole run.
    assert len({url for _, url in provider.requests if "/git/blobs/" in url}) == len(
        [url for _, url in provider.requests if "/git/blobs/" in url])


def test_project_replay_follows_a_rebase(harness):
    _, client, provider, project, _ = harness
    unsure = [rebased(provider, n, ["a", "b", "c"], landed_messages=["other", "b", "c"]) for n in range(9, 2, -1)]
    provider.closed = [[*unsure, rebased(provider, 2, ["a", "b", "c"])]]
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    rows = replay_result(harness)["rows"]
    # Those that cannot be told do not take the place of one that can.
    assert [row["status"] for row in rows] == ["unchecked"] * 7 + ["checked"]
    assert rows[-1]["decision"] == "BLOCK CHANGE" and "rebased" in rows[0]["reason"]


def test_project_replay_stops_when_a_group_of_files_meets_the_limit(harness, monkeypatch):
    _, client, provider, project, _ = harness
    provider.closed = [[landed(provider, 3, "3" * 40), landed(provider, 2, "2" * 40)]]
    asked = []

    def limited(self, *args):
        asked.append(args)
        self.rate_limited = True
        return "x.tf"
    monkeypatch.setattr(GitHubAPI, "values_file", limited)
    monkeypatch.setattr(GitHubAPI, "changed_link", limited, raising=False)
    provider.files = {sha: text + b'variable "x" {}\n' for sha, text in provider.files.items()}
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    record = replay_result(harness)
    assert record["status"] == "stopped" and len(asked) == 1
    assert [row["status"] for row in record["rows"]] == ["waiting", "waiting"]


def test_project_replay_stops_at_the_limit_of_github(harness, monkeypatch):
    from blastradius.server import github_replay

    _, client, provider, project, _ = harness
    provider.closed = [[landed(provider, 3, "3" * 40), landed(provider, 2, "2" * 40), landed(provider)]]
    asked, parent = [], github_replay.parent

    def limited(api, token, repo, row):
        asked.append(row["number"])
        if row["number"] == 2:
            raise GitHubError("github_access_denied", rate_limited=True, status=403)
        return parent(api, token, repo, row)
    monkeypatch.setattr(github_replay, "parent", limited)
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    record = replay_result(harness)
    assert record["status"] == "stopped" and "limits how many requests" in record["reason"]
    assert [row["status"] for row in record["rows"]] == ["checked", "waiting", "waiting"] and asked == [3, 2]


def test_what_counts_as_the_same_terraform():
    from blastradius.server.github_replay import no_other_file, same_terraform
    from blastradius.server.schemas import AnalysisInput

    def made(**more):
        return AnalysisInput(**{**dict(project_id="p", before_files={"main.tf": 'x = file("notes.md")'},
                                       after_files={"main.tf": 'x = file("notes.md")'}, file_digests_complete=True), **more})
    gap = [{"code": "UNSUPPORTED_HCL_JSON", "message": "m"}]
    assert same_terraform(made(before_diagnostics=gap, after_diagnostics=gap))   # it was there before
    assert not same_terraform(made(after_diagnostics=gap))
    assert not same_terraform(made(before_lock="a"))
    changed = dict(before_file_digests={"README.md": "1"}, after_file_digests={"README.md": "2"})
    assert no_other_file(made(**changed, before_files={"main.tf": 'x = file("notes.txt")'}))
    # With a computed name nobody can say which document it is.
    assert not no_other_file(made(**changed, before_files={"main.tf": 'x = file("${path.module}/${var.name}.md")'}))
    assert no_other_file(made(before_file_digests={"x.tofu": "1"}, after_file_digests={"x.tofu": "1"}))
    for path in ("notes.md", "run.sh", "main.tf.json"):
        assert not no_other_file(made(before_file_digests={path: "1"}, after_file_digests={path: "2"}))
    assert not no_other_file(made(file_digests_complete=False))


def test_project_replay_is_gone_with_the_workspace(harness):
    app, client, provider, project, _ = harness
    provider.closed = [[landed(provider)]]
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    replay_result(harness)
    assert project["id"] in app.state.github.replays.records
    assert client.delete(f"/api/organizations/{project['organization_id']}").status_code == 204
    assert not app.state.github.replays.records


@pytest.mark.parametrize("custom_policy", [False, True])
def test_project_replay_matches_live_and_continues(harness, custom_policy):
    app, client, provider, project, _ = harness
    if custom_policy:
        assign_plan(app.state.db, project["organization_id"], "team")
        gate = {"block_new_critical_paths": False, "block_new_sensitive_exposure": False,
                "block_public_admin_ports": False}
        assert client.put(f"/api/projects/{project['id']}/policy", json={"gate": gate}).status_code == 200
    send(harness)
    drain(app)
    with app.state.db.session() as session:
        job = session.scalar(select(Analysis))
        result = job.result
        assert (result["decision"] == "BLOCK CHANGE") != custom_policy
    provider.writes.clear()
    provider.closed = [[landed(provider), landed(provider, 2, "2" * 40),
                        landed(provider, 3, "3" * 40, ("4" * 40, HEAD))]]
    del provider.commits["2" * 40]
    provider.files["4" * 40] = b""
    provider.without_files.update({"3" * 40, "4" * 40})
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    record = replay_result(harness)
    bad, good = record["rows"]
    assert record["all_inspected"] and record["skipped"] == 1
    assert bad["status"] == "unchecked" and bad["reason"]
    assert good["decision"] == result["decision"] and good["headline"] == result["headline"]
    assert good["places_total"] == len(result["places_to_look"])
    assert not provider.writes


@pytest.mark.parametrize("delete", [False, True])
def test_project_replay_live_first_and_forget(harness, delete):
    app, client, provider, project, _ = harness
    provider.closed = [[landed(provider)]]
    path = f"/api/projects/{project['id']}"
    assert app.state.jobs.reserve()
    try:
        assert client.post(path + "/replay").status_code == 202
        denied = client.post(path + "/replay")
        assert denied.status_code == 409 and denied.json()["detail"] == "replay_running"
        assert client.get(path + "/replay").json()["status"] == "waiting"
        assert not any("/commits/" in url for _, url in provider.requests)
        assert client.delete(path if delete else path + "/github").status_code == 204
    finally:
        app.state.jobs.slots.release()
    record = replay_result(harness)
    assert project["id"] not in app.state.github.replays.records
    if not delete:
        assert record["status"] == "none" and record["next_allowed_at"]
        assert client.post(path + "/replay").json()["detail"] == "github_not_connected"


@pytest.mark.parametrize("settings", [{"replay": False}], indirect=True)
def test_project_replay_disabled(harness):
    _, client, _, project, _ = harness
    path = f"/api/projects/{project['id']}/replay"
    assert client.get(path).status_code == client.post(path).status_code == 404


def test_project_replay_yields_worker_and_validates(harness, monkeypatch):
    app, client, provider, project, _ = harness
    provider.closed = [[landed(provider)]]
    started = threading.Event()
    calls = []

    def execute(*args):
        calls.append(args[0])
        if len(calls) == 1:
            started.set()
            assert args[-1].wait(5)
        return {"result": {"decision": "SAFE"}}

    monkeypatch.setattr("blastradius.server.jobs.execute", execute)
    assert client.post(f"/api/projects/{project['id']}/replay").status_code == 202
    assert started.wait(5)
    assert app.state.jobs.reserve()
    try:
        assert app.state.jobs.slots.replay_done.wait(5)
        assert len(calls) == 1
    finally:
        app.state.jobs.slots.release()
    row, = replay_result(harness)["rows"]
    assert len(calls) == 2 and row["status"] == "unchecked" and row["decision"] is None


def test_project_replay_timeout_and_expiry(harness, monkeypatch):
    app, client, provider, project, _ = harness
    provider.closed = [[landed(provider)]]
    path = f"/api/projects/{project['id']}/replay"
    monkeypatch.setattr("blastradius.server.github_replay.WAIT_SECONDS", 0)
    assert app.state.jobs.reserve()
    try:
        assert client.post(path).status_code == 202
        record = replay_result(harness)
        assert record["status"] == "stopped" and "five minutes" in record["reason"]
    finally:
        app.state.jobs.slots.release()
    replays = app.state.github.replays
    with replays.lock:
        replays.records[project["id"]]["finished_at"] -= 3600
        replays.allowed[project["organization_id"]] -= 3600
    empty = client.get(path).json()
    assert empty["status"] == "none" and empty["next_allowed_at"] is None


def test_project_replay_record_limit_and_workspace_cooldown(harness):
    app, client, provider, project, _ = harness
    provider.closed = [[]]
    replays = app.state.github.replays
    with replays.lock:
        replays.records.update({str(i): {"finished_at": time.time()} for i in range(200)})
    path = f"/api/projects/{project['id']}/replay"
    assert client.post(path).status_code == 202
    record = replay_result(harness)
    assert record["status"] == "finished" and record["rows"] == []
    assert len(replays.records) == 200 and "0" not in replays.records
    assert replays.record("another", project["organization_id"])["next_allowed_at"] == record["next_allowed_at"]
    assert replays.record("another", "elsewhere")["next_allowed_at"] is None


def test_project_replay_switch(monkeypatch):
    monkeypatch.delenv("BR_REPLAY", raising=False)
    assert Settings.from_env().replay
    monkeypatch.setenv("BR_REPLAY", "false")
    assert not Settings.from_env().replay
