"""Attach pytest's `caplog` to a logger that does not hand its records to the root logger."""

from __future__ import annotations

import logging


def capture_once(logger: logging.Logger, handler: logging.Handler) -> None:
    """Add `handler` to `logger` unless a record of `logger` reaches it already.

    The `blastradius` logger does not propagate once the service has configured it. pytest 9.2 attaches
    `caplog.handler` to such loggers by itself, pytest 9.0 does not; added twice, each record is there twice.
    """
    current: logging.Logger | None = logger
    while current is not None:
        if handler in current.handlers:
            return
        if not current.propagate:
            break
        current = current.parent
    logger.addHandler(handler)
