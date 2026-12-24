"""Pages, the not-found page and the Content-Security-Policy."""

import base64
import hashlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastradius.server.static import FrontendFiles, FrontendMount

SCRIPT = "\n      var theme = 'light';\n    "


@pytest.fixture
def client(tmp_path):
    (tmp_path / "index.html").write_text(f"<!doctype html><script>{SCRIPT}</script><div id='root'></div>", encoding="utf-8")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("1", encoding="utf-8")
    app = FastAPI()
    app.router.routes.append(FrontendMount("/", app=FrontendFiles(directory=tmp_path), name="frontend"))
    return TestClient(app)


@pytest.mark.parametrize("path", ["/", "/dashboard", "/invitations/accept"])
def test_pages_are_served_with_the_policy(client, path):
    response = client.get(path)
    assert response.status_code == 200 and "id='root'" in response.text
    policy = response.headers["content-security-policy"]
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    assert f"script-src 'self' 'sha256-{digest}'" in policy
    assert "unsafe" not in policy and "frame-ancestors 'none'" in policy


@pytest.mark.parametrize("path", ["/no-such-page", "/dashboard/none"])
def test_unknown_pages_show_the_app_with_404(client, path):
    response = client.get(path)
    assert response.status_code == 404 and "id='root'" in response.text
    assert "content-security-policy" in response.headers


@pytest.mark.parametrize("path", ["/assets/old.js", "/robots.txt", "/api/nope", "/health/nope", "/%2e%2e/etc/passwd.txt"])
def test_missing_files_and_api_paths_stay_plain_404(client, path):
    response = client.get(path)
    assert response.status_code == 404 and "id='root'" not in response.text
