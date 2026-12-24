import base64
import hashlib
import re

from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException
from starlette.responses import Response
from starlette.routing import Match, Mount
from starlette.types import Scope

PAGES = frozenset({
    ".", "demo", "dashboard", "overview", "history", "pricing", "billing", "beta", "operator", "guide",
    "account", "settings", "team", "integrations", "security", "privacy", "terms",
    "invitations/accept",
})
_INLINE_SCRIPT = re.compile(r"<script>(.*?)</script>", re.DOTALL)


class FrontendMount(Mount):
    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if scope["type"] in {"http", "websocket"}:
            path = scope["path"].removeprefix(scope.get("root_path", "")).lstrip("/")
            if path.split("/", 1)[0] in {"api", "health"}:
                return Match.NONE, {}
        return super().matches(scope)


def content_security_policy(page: str) -> str:
    """Only this site's own files may run; the page's inline theme script by its hash."""
    hashes = "".join(
        f" 'sha256-{base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()}'"
        for script in _INLINE_SCRIPT.findall(page)
    )
    return "; ".join((
        "default-src 'self'",
        f"script-src 'self'{hashes}",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ))


class FrontendFiles(StaticFiles):
    def __init__(self, *, directory) -> None:
        super().__init__(directory=directory)
        page = (directory / "index.html").read_bytes().decode("utf-8")
        self._policy = content_security_policy(page)

    async def get_response(self, path: str, scope: Scope) -> Response:
        if path in PAGES:
            path = "index.html"
        try:
            response = await super().get_response(path, scope)
        except HTTPException as error:
            # The app shows its own "Page not found"; a missing file stays a plain 404.
            if error.status_code != 404 or "." in path.rsplit("/", 1)[-1]:
                raise
            response = await super().get_response("index.html", scope)
            response.status_code = 404
        response.headers["Content-Security-Policy"] = self._policy
        return response
