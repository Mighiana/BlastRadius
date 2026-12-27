"""Pages, the not-found page and the Content-Security-Policy."""

import base64
import hashlib
import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastradius.brand import NAME
from blastradius.server.static import TITLES, FrontendFiles, FrontendMount

SCRIPT = "\n      var theme = 'light';\n    "


@pytest.fixture
def client(tmp_path):
    (tmp_path / "index.html").write_text(f"<!doctype html><title>App</title><script>{SCRIPT}</script><div id='root'></div>", encoding="utf-8")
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


def test_every_page_has_its_own_title(client):
    assert "<title>App</title>" in client.get("/").text
    shown = [client.get(f"/{path}").text.split("<title>")[1].split("</title>")[0] for path in TITLES]
    assert shown == [f"{title} — {NAME}" for title in TITLES.values()] and len(set(shown)) == len(TITLES)
    assert f"<title>Page not found — {NAME}</title>" in client.get("/no-such-page").text


def test_a_titled_page_keeps_its_caching_headers(client):
    first = client.get("/pricing")
    assert first.headers["last-modified"] and first.headers["content-type"].startswith("text/html")
    assert client.get("/pricing", headers={"If-None-Match": first.headers["etag"]}).status_code == 304


def test_the_website_uses_the_same_titles():
    source = Path(__file__).parents[1] / "web/src/pageTitles.json"
    assert json.loads(source.read_text(encoding="utf-8")) == TITLES
