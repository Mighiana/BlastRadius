from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import threading
import time
import uuid

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from blastradius.server.config import Settings

logger = logging.getLogger("blastradius.http")
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_SEGMENT = re.compile(r"^[0-9a-fA-F]{32,}$")
# The build puts a hash of the content in these names, so a new version has a new name.
_HASHED_FILE = re.compile(r"^/assets/[A-Za-z0-9_.-]+-[A-Za-z0-9_-]{8}\.(?:js|css|woff2|svg|png)$")
# Pages and their files are cheap, and one page load needs several of them.
_STATIC_SHARE = 10
# Requests to the webhook address that fail before or at the signature check, per
# address and minute. Real deliveries never count here.
_WEBHOOK_FAILURES = 30
_DETAIL = re.compile(r"^[a-z_]{1,64}$")
# These work without the database, or, like the webhook, store what they get for the new version.
_WITHOUT_DATABASE = re.compile(r"^/api/(?:github/webhook|plans|demo(?:/.*)?)/?$")
# A browser opens these itself, not the script of a page.
_OPENED = frozenset({"/api/auth/login", "/api/auth/callback", "/api/auth/github/login", "/api/github/callback"})


def _not_yet(path: str) -> Response:
    if path.rstrip("/") in _OPENED:
        return PlainTextResponse(
            "We are updating the service. This page continues by itself.",
            status_code=503, headers={"Retry-After": "2", "Refresh": "2"})
    return JSONResponse({"detail": "service_starting"}, status_code=503, headers={"Retry-After": "2"})


def _sanitized_path(path: str) -> str:
    segments = []
    for segment in path.split("/"):
        if not segment:
            continue
        if (
            not _SAFE_SEGMENT.fullmatch(segment)
            or _UUID_SEGMENT.fullmatch(segment)
            or _HEX_SEGMENT.fullmatch(segment)
            or len(segment) > 40
        ):
            segments.append("*")
        else:
            segments.append(segment)
    return "/" + "/".join(segments)


def _route_path(scope: Scope) -> str:
    """The path inside this application, without the prefix it is mounted under."""
    path: str = scope["path"]
    root: str = scope.get("root_path", "").rstrip("/")
    if root and (path == root or path.startswith(root + "/")):
        return path[len(root) :] or "/"
    return path


def _client_address(scope: Scope, headers: Headers, header: str) -> str:
    """The address that request limits are counted for.

    `header` names a header that the host's proxy sets itself. Without it, or when
    its value is not one address, the network peer is used: behind a proxy that is
    the proxy, so all visitors share one limit instead of having none.
    """
    if header:
        values = headers.getlist(header)
        if len(values) == 1:
            try:
                ip = ipaddress.ip_address(values[0].strip())
                if ip.version == 6:
                    # One customer network usually holds a whole /64.
                    return str(ipaddress.ip_network((ip, 64), strict=False).network_address)
                return str(ip)
            except ValueError:
                pass
    client = scope.get("client")
    return client[0] if client else "unknown"


def _error_detail(body: bytearray, too_large: bool) -> str | None:
    if too_large:
        return None
    try:
        detail = json.loads(body)
    except (UnicodeDecodeError, TypeError, ValueError):
        return None
    value = detail.get("detail") if isinstance(detail, dict) else None
    return value if isinstance(value, str) and _DETAIL.fullmatch(value) else None


class GuardMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings, starting: threading.Event | None = None):
        self.app = app
        self.starting = starting
        self.settings = settings
        self.buckets: dict[tuple[str, str], tuple[float, int]] = {}
        self.submissions: dict[str, tuple[float, int]] = {}
        self.webhook_failures: dict[str, tuple[float, int]] = {}
        self.webhooks: tuple[float, int] = (0.0, 0)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = time.monotonic()
        path = _route_path(scope)
        if self.settings.trust_proxy_headers and self.settings.public_url.startswith("https://"):
            # The proxy in front ends HTTPS; the scheme comes from configuration, not a header.
            scope["scheme"] = "https"
        request_id = str(uuid.uuid4())
        scope.setdefault("state", {})["request_id"] = request_id
        status = 500
        response_started = False
        error_body = bytearray()
        error_body_too_large = False

        async def safe_send(message: Message) -> None:
            nonlocal error_body_too_large, status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                headers["X-Content-Type-Options"] = "nosniff"
                keep = status in (200, 206, 304) and _HASHED_FILE.fullmatch(path)
                headers["Cache-Control"] = "public, max-age=31536000, immutable" if keep else "no-store"
                headers["Referrer-Policy"] = "no-referrer"
                headers["X-Frame-Options"] = "DENY"
                if self.settings.production:
                    headers["Strict-Transport-Security"] = "max-age=31536000"
            elif message["type"] == "http.response.body" and status >= 400:
                body = message.get("body", b"")
                remaining = 512 - len(error_body)
                if not error_body_too_large:
                    if len(body) > remaining:
                        error_body.extend(body[:remaining])
                        error_body_too_large = True
                    else:
                        error_body.extend(body)
                        if message.get("more_body") and len(error_body) >= 512:
                            error_body_too_large = True
            await send(message)

        async def error(code: int, detail: str) -> None:
            await JSONResponse({"detail": detail}, status_code=code)(scope, receive, safe_send)

        try:
            headers = Headers(scope=scope)
            if headers.get("content-encoding", "identity") != "identity":
                await error(415, "content_encoding_unsupported")
                return
            submission = (
                "beta"
                if path.rstrip("/") == "/api/beta-interest" and scope["method"] == "POST"
                else "feedback"
                if path.startswith("/api/analyses/")
                and path.rstrip("/").endswith("/feedback")
                and scope["method"] == "PUT"
                else None
            )
            category = (
                submission
                if submission
                else "auth"
                if path.startswith("/api/auth/")
                else "demo"
                if path.startswith("/api/demo")
                else "api"
                if path.strip("/").split("/", 1)[0] in ("api", "health")
                or scope["method"] not in ("GET", "HEAD")
                else "static"
            )
            if (self.starting is not None and self.starting.is_set() and path.startswith("/api/")
                    and not _WITHOUT_DATABASE.fullmatch(path)):
                # Refused before the limits, the session cookie and the database are touched,
                # so the same request can be sent again without doing anything twice.
                await _not_yet(path)(scope, receive, safe_send)
                return
            address = _client_address(scope, headers, self.settings.client_address_header)
            key = (address, category)
            now = time.monotonic()
            webhook = path.rstrip("/") == "/api/github/webhook" and scope["method"] == "POST"

            def webhook_failed() -> None:
                if not webhook:
                    return
                # A full table shares one entry, so it stays bounded.
                name = (
                    address
                    if address in self.webhook_failures or len(self.webhook_failures) < 10000
                    else "overflow"
                )
                window, count = self.webhook_failures.get(name, (now, 0))
                self.webhook_failures[name] = (window, count + 1)

            self.buckets = {k: v for k, v in self.buckets.items() if now - v[0] < 60}
            limit = {
                "auth": self.settings.auth_rate_limit,
                "demo": self.settings.demo_rate_limit,
                "api": self.settings.rate_limit,
                "static": self.settings.rate_limit * _STATIC_SHARE,
                "beta": 5,
                "feedback": 30,
            }[category]
            if webhook:
                # GitHub sends every delivery from a few addresses and does not send a
                # refused one again, so deliveries are counted apart from the API limit
                # and only after the signature is known (below).
                self.webhook_failures = {
                    k: v for k, v in self.webhook_failures.items() if now - v[0] < 60
                }
                failures = self.webhook_failures.get(
                    address if address in self.webhook_failures else "overflow", (now, 0)
                )[1]
                if failures >= _WEBHOOK_FAILURES:
                    await error(429, "rate_limit_exceeded")
                    return
            else:
                window, count = self.buckets.get(key, (now, 0))
                if count >= limit or (key not in self.buckets and len(self.buckets) >= 10000):
                    await error(429, "rate_limit_exceeded")
                    return
                self.buckets[key] = (window, count + 1)
            if submission:
                global_window, global_count = self.submissions.get(submission, (now, 0))
                if now - global_window >= 60:
                    global_window, global_count = now, 0
                if global_count >= {"beta": 60, "feedback": 120}[submission]:
                    await error(429, "rate_limit_exceeded")
                    return
                self.submissions[submission] = (global_window, global_count + 1)
            body_limit = min(
                self.settings.max_body_bytes,
                {"beta": 8192, "feedback": 4096}.get(
                    submission or "", self.settings.max_body_bytes
                ),
            )
            try:
                length = int(headers.get("content-length", "0"))
            except ValueError:
                webhook_failed()
                await error(400, "invalid_content_length")
                return
            if length < 0 or length > body_limit:
                webhook_failed()
                await error(413, "body_too_large")
                return
            body = bytearray()
            try:
                async with asyncio.timeout(15):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            webhook_failed()
                            return
                        body.extend(message.get("body", b""))
                        if len(body) > body_limit:
                            webhook_failed()
                            await error(413, "body_too_large")
                            return
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                webhook_failed()
                await error(408, "request_timeout")
                return
            if webhook:
                expected = (
                    "sha256="
                    + hmac.new(
                        self.settings.github_webhook_secret.encode(), bytes(body), hashlib.sha256
                    ).hexdigest()
                )
                if self.settings.github_enabled and hmac.compare_digest(
                    headers.get("x-hub-signature-256", "").encode(), expected.encode()
                ):
                    window, count = self.webhooks
                    if now - window >= 60:
                        window, count = now, 0
                    if count >= self.settings.webhook_rate_limit:
                        await error(429, "rate_limit_exceeded")
                        return
                    self.webhooks = (window, count + 1)
                else:
                    # The route answers 401 (or 503 when GitHub is not configured).
                    webhook_failed()
            delivered = False

            async def replay() -> Message:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {
                        "type": "http.request",
                        "body": bytes(body),
                        "more_body": False,
                    }
                return await receive()

            try:
                await self.app(scope, replay, safe_send)
            except Exception as exc:
                logger.warning(
                    json.dumps(
                        {
                            "request_id": request_id,
                            "event": "unhandled_exception",
                            "exception": type(exc).__name__,
                        }
                    )
                )
                if not response_started:
                    await error(500, "internal_error")
        finally:
            route = scope.get("route")
            event = {
                "request_id": request_id,
                "method": scope["method"],
                "status": status,
                "duration_ms": round((time.monotonic() - start) * 1000, 2),
            }
            endpoint = getattr(route, "path", None)
            if endpoint:
                event["endpoint"] = endpoint
            else:
                event["path"] = _sanitized_path(scope["path"])
            try:
                analysis_id = scope.get("path_params", {}).get("analysis_id")
                event["analysis_id"] = str(uuid.UUID(analysis_id))
            except (AttributeError, TypeError, ValueError):
                pass
            if status >= 400:
                detail = _error_detail(error_body, error_body_too_large)
                if detail:
                    event["error"] = detail
            logger.log(
                logging.WARNING if status >= 500 else logging.INFO,
                json.dumps(event),
            )
