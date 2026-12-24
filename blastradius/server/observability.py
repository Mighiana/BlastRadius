from __future__ import annotations

import json
import logging
import queue
import re
import sys
import threading
import urllib.request
from datetime import datetime, timezone

from blastradius.server.config import Settings


REDACTED = "[redacted]"
_SECRET_KEYS = re.compile(
    r"(authorization|cookie|passw(or)?d|secret|token|private_key|api_?key|database_url|dsn)",
    re.IGNORECASE,
)
_SECRET_VALUES = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    r"|AGE-SECRET-KEY-1[0-9A-Z]+"
    r"|\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"
    r"|\b(AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+"
    r"|\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|(?<=://)[^/\s:@]*:[^/\s@]+(?=@)"
    r"|(?<![A-Za-z])(passw(or)?d|secret|token|api_?key)\s*[=:]\s*[^\s&,;\"']+",
    re.IGNORECASE | re.DOTALL,
)


def redact(value: object, key: str = "") -> object:
    """Last line of defence: call sites must still not log secrets or customer input."""
    if key and _SECRET_KEYS.search(key) and value not in (None, ""):
        return REDACTED
    if isinstance(value, str):
        return _SECRET_VALUES.sub(REDACTED, value)
    if isinstance(value, dict):
        return {str(name): redact(item, str(name)) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


def log_event(logger: logging.Logger, level: int, event: str, **fields: object) -> None:
    """Emit one structured JSON log line for JsonFormatter to merge into its record."""
    logger.log(level, json.dumps({"event": event, **fields}, sort_keys=True), stacklevel=2)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "time": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
        }
        message = record.getMessage()
        try:
            decoded = json.loads(message)
        except (TypeError, ValueError):
            decoded = None
        if isinstance(decoded, dict):
            payload.update(decoded)
        else:
            payload["message"] = message
        if record.exc_info:
            exception_type = record.exc_info[0]
            if exception_type is not None:
                payload["exception"] = exception_type.__name__
        return json.dumps(redact(payload), default=str, sort_keys=True)


class ErrorWebhookHandler(logging.Handler):
    """Optional error reporting; sends the event name and exception type, never the message.

    Records wait in a bounded queue for one background thread, so logging never
    blocks on the network and a slow receiver drops reports instead of memory.
    """

    FIELDS = ("event", "exception", "request_id")
    # Logged as a warning because the client still gets an answer; it is still a fault.
    ALWAYS = frozenset({"unhandled_exception"})

    def __init__(self, url: str, capacity: int = 100):
        super().__init__(logging.WARNING)
        self.url = url
        self.pending: queue.Queue[dict] = queue.Queue(capacity)
        self.dropped = 0
        self.closed = False
        threading.Thread(target=self._send, name="error-webhook", daemon=True).start()

    def emit(self, record: logging.LogRecord) -> None:
        report: dict[str, object] = {
            "service": "blastradius",
            "time": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
        }
        try:
            decoded = json.loads(record.getMessage())
        except (TypeError, ValueError):
            decoded = None
        event = decoded.get("event") if isinstance(decoded, dict) else None
        if record.levelno < logging.ERROR and event not in self.ALWAYS:
            return
        if isinstance(decoded, dict):
            report.update(
                {name: decoded[name] for name in self.FIELDS if isinstance(decoded.get(name), str)}
            )
        if record.exc_info and record.exc_info[0] is not None:
            report["exception"] = record.exc_info[0].__name__
        report = redact(report)  # type: ignore[assignment]
        report["text"] = " ".join(
            str(report[name])
            for name in ("service", "level", "event", "exception")
            if name in report
        )
        try:
            self.pending.put_nowait(report)
        except queue.Full:
            self.dropped += 1

    def close(self) -> None:
        self.closed = True
        try:
            self.pending.put_nowait({})
        except queue.Full:
            pass
        super().close()

    def _send(self) -> None:
        while True:
            report = self.pending.get()
            if self.closed:
                return
            try:
                request = urllib.request.Request(  # noqa: S310
                    self.url,
                    data=json.dumps(report, sort_keys=True).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                urllib.request.urlopen(request, timeout=5).close()  # noqa: S310
            except Exception:
                # Logging here would report the failure to the same receiver.
                self.dropped += 1
            finally:
                self.pending.task_done()


def configure_logging(settings: Settings) -> None:
    logger = logging.getLogger("blastradius")
    logger.propagate = False
    written = next((item for item in logger.handlers if item.name == "blastradius-json"), None)
    if written is None:
        written = logging.StreamHandler(sys.stderr)
        written.name = "blastradius-json"
        written.setFormatter(JsonFormatter())
        logger.addHandler(written)
    level = logging.getLevelName(settings.log_level)
    written.setLevel(level)
    # unhandled_exception is a WARNING and must reach the webhook at BR_LOG_LEVEL=ERROR.
    logger.setLevel(min(level, logging.WARNING) if settings.error_webhook_url else level)
    for handler in [item for item in logger.handlers if isinstance(item, ErrorWebhookHandler)]:
        if handler.url == settings.error_webhook_url:
            return
        logger.removeHandler(handler)
        handler.close()
    if settings.error_webhook_url:
        logger.addHandler(ErrorWebhookHandler(settings.error_webhook_url))
