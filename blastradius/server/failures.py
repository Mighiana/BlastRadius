from __future__ import annotations

from enum import StrEnum
from typing import Literal, TypedDict


class FailureCode(StrEnum):
    """Terminal analysis error codes persisted on failed analyses."""

    ANALYSIS_FAILED = "analysis_failed"
    ANALYSIS_TIMEOUT = "analysis_timeout"
    DISPATCH_FAILED = "dispatch_failed"
    GITHUB_ANALYSIS_FAILED = "github_analysis_failed"
    INVALID_ANALYSIS_INPUT = "invalid_analysis_input"
    INVALID_WORKER_RESULT = "invalid_worker_result"
    RESOURCE_LIMIT_EXCEEDED = "resource_limit_exceeded"
    RESULT_TOO_LARGE = "result_too_large"
    SERVER_RESTARTED = "server_restarted"
    SERVICE_LEASE_LOST = "service_lease_lost"
    WORKER_FAILED = "worker_failed"


class FailureLocation(TypedDict):
    snapshot: str
    line: int
    file: str
    reason: str


_SEPARATOR = "|"
# analyses.error holds 100 characters; a file name may be longer.
_MAX_FILE = 50


def syntax_failure(snapshot: Literal["baseline", "candidate"], file: str, line: int, reason: str = "") -> str:
    """The input failure code together with where the file is broken."""
    name = file if len(file) <= _MAX_FILE else file[: _MAX_FILE - 1] + "\u2026"
    return _SEPARATOR.join((FailureCode.INVALID_ANALYSIS_INPUT, snapshot, str(line), name, reason))


def failure_code(error: str | None) -> str | None:
    return error.split(_SEPARATOR, 1)[0] if error else error


def failure_location(error: str | None) -> FailureLocation | None:
    parts = (error or "").split(_SEPARATOR, 4)
    if len(parts) not in (4, 5) or not parts[2].isdecimal():
        return None
    return {"snapshot": parts[1], "line": int(parts[2]), "file": parts[3], "reason": parts[4] if len(parts) == 5 else ""}
