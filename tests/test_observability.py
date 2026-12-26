from __future__ import annotations

import json
import logging
import sys
from dataclasses import replace

import pytest

from blastradius.server.config import Settings
from tests.log_capture import capture_once
from blastradius.server.observability import (
    REDACTED,
    ErrorWebhookHandler,
    JsonFormatter,
    configure_logging,
    log_event,
    redact,
)


def test_json_formatter_merges_json_and_sanitizes_exceptions():
    formatter = JsonFormatter()
    merged = json.loads(
        formatter.format(
            logging.LogRecord(
                "blastradius.test",
                logging.INFO,
                __file__,
                1,
                '{"event":"request.completed","status":200}',
                (),
                None,
            )
        )
    )
    assert merged["event"] == "request.completed"
    assert merged["status"] == 200
    assert merged["level"] == "INFO"
    assert merged["logger"] == "blastradius.test"
    assert "time" in merged

    plain = json.loads(
        formatter.format(
            logging.LogRecord(
                "blastradius.test", logging.INFO, __file__, 1, "plain message", (), None
            )
        )
    )
    assert plain["message"] == "plain message"

    try:
        raise ValueError("private-secret")
    except ValueError:
        record = logging.LogRecord(
            "blastradius.test",
            logging.WARNING,
            __file__,
            1,
            '{"event":"failed"}',
            (),
            sys.exc_info(),
        )
    formatted = json.loads(formatter.format(record))
    assert formatted["exception"] == "ValueError"
    assert "private-secret" not in formatter.format(record)
    assert "Traceback" not in formatter.format(record)


def test_log_event_emits_a_json_event_line_at_the_requested_level(caplog, monkeypatch):
    logger = logging.getLogger("blastradius.test.log_event")
    monkeypatch.setattr(logger, "propagate", False)   # else caplog sees each line twice
    capture_once(logger, caplog.handler)
    try:
        with caplog.at_level(logging.INFO, logger=logger.name):
            log_event(logger, logging.WARNING, "service.lease_released", held=True, duration_ms=3)
            log_event(logger, logging.INFO, "service.ready")
    finally:
        logger.removeHandler(caplog.handler)
    first, second = caplog.records
    assert first.levelno == logging.WARNING
    assert json.loads(first.getMessage()) == {
        "event": "service.lease_released",
        "held": True,
        "duration_ms": 3,
    }
    assert first.funcName == "test_log_event_emits_a_json_event_line_at_the_requested_level"
    assert json.loads(second.getMessage()) == {"event": "service.ready"}
    merged = json.loads(JsonFormatter().format(first))
    assert merged["event"] == "service.lease_released"
    assert merged["level"] == "WARNING"


def test_configure_logging_is_idempotent():
    logger = logging.getLogger("blastradius")
    old_handlers = list(logger.handlers)
    for handler in old_handlers:
        if handler.name == "blastradius-json":
            logger.removeHandler(handler)
    try:
        settings = Settings(log_level="DEBUG")
        configure_logging(settings)
        configure_logging(settings)
        tagged = [handler for handler in logger.handlers if handler.name == "blastradius-json"]
        assert len(tagged) == 1
        assert logger.level == logging.DEBUG
        assert logger.propagate is False
    finally:
        for handler in list(logger.handlers):
            if handler.name == "blastradius-json":
                logger.removeHandler(handler)
        for handler in old_handlers:
            if handler not in logger.handlers:
                logger.addHandler(handler)


SECRETS = (
    "ghp_" + "a1B2" * 9,
    "github_pat_" + "a1B2_" * 6,
    "AKIA" + "ABCDEFGH12345678",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
    "AGE-SECRET-KEY-1" + "QQQQ" * 10,
)


@pytest.mark.parametrize("secret", SECRETS)
def test_token_shaped_values_never_reach_the_log_line(secret):
    record = logging.LogRecord(
        "blastradius.test", logging.ERROR, __file__, 1, f"failed with {secret} in text", (), None
    )
    line = JsonFormatter().format(record)
    assert secret not in line and REDACTED in line
    nested = json.dumps(redact({"event": "x", "detail": {"items": [secret, 3]}}))
    assert secret not in nested


def test_passwords_headers_and_keys_are_redacted_and_safe_fields_are_kept():
    payload = {
        "event": "analysis.completed",
        "analysis_id": "5b2f6f0e-33b1-4e0e-9b1f-0d7a3b1c2d3e",
        "duration_ms": 12,
        "outcome": "succeeded",
        "url": "postgresql://app:hunter2@db.example:5432/app",
        "header": "Authorization: Bearer abcdefghijklmnop",
        "query": "state=1&token=abcdef&next=/x",
        "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
        "Authorization": "anything",
        "session_cookie": "anything",
        "client_secret": "anything",
        "password": None,
    }
    clean = redact(payload)
    text = json.dumps(clean)
    for leaked in ("hunter2", "abcdefghijklmnop", "abcdef", "MIIE", "anything"):
        assert leaked not in text
    assert clean["url"] == f"postgresql://{REDACTED}@db.example:5432/app"
    assert clean["query"] == f"state=1&{REDACTED}&next=/x"
    assert clean["password"] is None
    for kept in ("event", "analysis_id", "duration_ms", "outcome"):
        assert clean[kept] == payload[kept]


class Receiver:
    def __init__(self, monkeypatch, fail=False):
        self.calls: list[tuple[str, dict]] = []

        def urlopen(request, timeout):
            assert timeout == 5
            self.calls.append((request.full_url, json.loads(request.data)))
            if fail:
                raise OSError("receiver is down")

            class Response:
                def close(self):
                    pass

            return Response()

        monkeypatch.setattr("blastradius.server.observability.urllib.request.urlopen", urlopen)


def test_error_webhook_is_off_by_default_and_requires_https_in_production(tmp_path, monkeypatch):
    logger = logging.getLogger("blastradius")
    before = list(logger.handlers)
    levels = [(item, item.level) for item in (logger, *before)]
    propagate = logger.propagate
    try:
        configure_logging(Settings(data_dir=tmp_path))
        assert not any(isinstance(handler, ErrorWebhookHandler) for handler in logger.handlers)

        def receivers():
            return [item.url for item in logger.handlers if isinstance(item, ErrorWebhookHandler)]

        first = Settings(
            data_dir=tmp_path, error_webhook_url="https://hooks.example/one", log_level="ERROR"
        )
        configure_logging(first)
        configure_logging(first)
        assert receivers() == ["https://hooks.example/one"]
        # unhandled_exception is logged as a warning and must still reach the receiver.
        assert logger.isEnabledFor(logging.WARNING)
        written = next(item for item in logger.handlers if item.name == "blastradius-json")
        assert written.level == logging.ERROR
        configure_logging(replace(first, error_webhook_url="https://hooks.example/two"))
        assert receivers() == ["https://hooks.example/two"]
        configure_logging(Settings(data_dir=tmp_path, log_level="ERROR"))
        assert receivers() == [] and not logger.isEnabledFor(logging.WARNING)
    finally:
        logger.handlers[:] = before
        for item, level in levels:
            item.setLevel(level)
        logger.propagate = propagate
    assert "hooks.example" not in repr(Settings(error_webhook_url="https://hooks.example/abc"))
    with pytest.raises(ValueError, match="BR_ERROR_WEBHOOK_URL"):
        Settings(error_webhook_url="ftp://hooks.example/abc").validate()
    monkeypatch.setenv("BR_ERROR_WEBHOOK_URL", "https://hooks.example/abc")
    monkeypatch.setenv("BR_DATA_DIR", str(tmp_path))
    assert Settings.from_env().error_webhook_url == "https://hooks.example/abc"


def test_error_webhook_sends_only_the_event_type_and_request_id(monkeypatch):
    receiver = Receiver(monkeypatch)
    handler = ErrorWebhookHandler("https://hooks.example/abc")
    logger = logging.getLogger("blastradius.test.webhook")
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        log_event(logger, logging.INFO, "analysis.completed", outcome="succeeded")
        log_event(logger, logging.WARNING, "service.lease_lost")
        log_event(
            logger,
            logging.ERROR,
            "analysis.persistence_failed",
            analysis_id="private-analysis",
            exception="OperationalError",
            organization_id="private-workspace",
        )
        log_event(
            logger,
            logging.WARNING,
            "unhandled_exception",
            request_id="request-1",
            exception="KeyError",
        )
        try:
            raise RuntimeError("customer text ghp_" + "a1B2" * 9)
        except RuntimeError:
            logger.exception("plain message with customer text")
        handler.pending.join()
    finally:
        logger.removeHandler(handler)
    assert [url for url, _ in receiver.calls] == ["https://hooks.example/abc"] * 3
    first, second, third = (body for _, body in receiver.calls)
    assert set(first) == {"service", "time", "level", "logger", "event", "exception", "text"}
    assert first["text"] == "blastradius ERROR analysis.persistence_failed OperationalError"
    assert second["request_id"] == "request-1" and second["event"] == "unhandled_exception"
    assert third["exception"] == "RuntimeError" and "event" not in third
    sent = json.dumps(receiver.calls)
    assert "private" not in sent and "customer text" not in sent and "ghp_" not in sent
    assert handler.dropped == 0


def test_error_webhook_never_blocks_or_raises_when_the_receiver_is_down(monkeypatch):
    Receiver(monkeypatch, fail=True)
    handler = ErrorWebhookHandler("https://hooks.example/abc", capacity=1)
    logger = logging.getLogger("blastradius.test.webhook-down")
    logger.propagate = False
    logger.addHandler(handler)
    try:
        for _ in range(50):
            log_event(logger, logging.ERROR, "service.fatal", reason="startup_failed")
        handler.pending.join()
    finally:
        logger.removeHandler(handler)
    assert handler.dropped == 50
