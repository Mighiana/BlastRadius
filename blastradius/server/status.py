"""Operational state of the service as counts, ages and sizes; no customer data.

    python -m blastradius.server.status            # print the state as JSON
    python -m blastradius.server.status --check    # exit 1 and name each problem

`--check` is meant for a scheduler: it reads the database directly, so it also
works while the web process is down.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import QueuePool

from blastradius.server.auth import current_session, require_user
from blastradius.server.config import Settings
from blastradius.server.db import Database
from blastradius.server.schema_head import expected_head
from blastradius.server.failures import FailureCode, failure_code
from blastradius.server.models import Analysis, AnalysisStatus, DeliveryStatus, GitHubDelivery
from blastradius.server.operator import is_platform_admin
from blastradius.server.persistence import audit

FAILURE_CODES = frozenset(FailureCode)
# Starting points of `--check`, and the limits of the operator page.
MAX_QUEUE_SECONDS = MAX_RUNNING_SECONDS = 900
MAX_FAILURES_HOUR = 10
MAX_DELIVERY_SECONDS = 3600
WAITING = (DeliveryStatus.PENDING, DeliveryStatus.QUEUED, DeliveryStatus.RETRYABLE)


def _age(now: float, moment: float | None) -> int:
    return 0 if moment is None else max(0, round(now - moment))


def _finished(session: Session, since: float) -> dict:
    succeeded = session.scalar(
        select(func.count())
        .select_from(Analysis)
        .where(Analysis.status == AnalysisStatus.SUCCEEDED, Analysis.completed_at >= since)
    )
    failures: dict[str, int] = {}
    for error, count in session.execute(
        select(Analysis.error, func.count())
        .where(Analysis.status == AnalysisStatus.FAILED, Analysis.completed_at >= since)
        .group_by(Analysis.error)
    ):
        # The stored text may end with a file name; only the known code is reported.
        code = failure_code(error)
        category = code if code in FAILURE_CODES else FailureCode.ANALYSIS_FAILED.value
        failures[category] = failures.get(category, 0) + count
    return {
        "succeeded": succeeded or 0,
        "failed": sum(failures.values()),
        "failures": dict(sorted(failures.items())),
    }


def _database(session: Session) -> dict:
    connection = session.connection()
    dialect = connection.dialect.name
    if dialect == "postgresql":
        size = connection.exec_driver_sql("SELECT pg_database_size(current_database())").scalar()
    else:
        size = (connection.exec_driver_sql("PRAGMA page_count").scalar() or 0) * (
            connection.exec_driver_sql("PRAGMA page_size").scalar() or 0
        )
    pool = connection.engine.pool
    return {
        "dialect": dialect,
        "size_bytes": int(size or 0),
        "migration_head": connection.exec_driver_sql(
            "SELECT version_num FROM alembic_version"
        ).scalar(),
        "expected_migration_head": expected_head(),
        "pool": (
            {
                "size": pool.size(),
                "in_use": pool.checkedout(),
                "overflow": max(0, pool.overflow()),
            }
            if isinstance(pool, QueuePool)
            else None
        ),
    }


def service_status(session: Session, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    queued, oldest_queued = session.execute(
        select(func.count(), func.min(Analysis.created_at)).where(
            Analysis.status == AnalysisStatus.QUEUED
        )
    ).one()
    running, oldest_running = session.execute(
        select(func.count(), func.min(Analysis.started_at)).where(
            Analysis.status == AnalysisStatus.RUNNING
        )
    ).one()
    waiting, oldest_delivery, attempts = session.execute(
        select(
            func.count(), func.min(GitHubDelivery.created_at), func.max(GitHubDelivery.attempts)
        ).where(GitHubDelivery.status.in_(WAITING))
    ).one()
    retrying = session.scalar(
        select(func.count())
        .select_from(GitHubDelivery)
        .where(GitHubDelivery.status == DeliveryStatus.RETRYABLE)
    )
    rejected = session.scalar(
        select(func.count())
        .select_from(GitHubDelivery)
        .where(
            GitHubDelivery.status == DeliveryStatus.REJECTED,
            GitHubDelivery.created_at >= now - 86400,
        )
    )
    return {
        "generated_at": now,
        "queue": {
            "queued": queued,
            "oldest_queued_seconds": _age(now, oldest_queued),
            "running": running,
            "longest_running_seconds": _age(now, oldest_running),
        },
        "analyses": {
            "last_hour": _finished(session, now - 3600),
            "last_day": _finished(session, now - 86400),
        },
        "github": {
            "waiting": waiting,
            "retrying": retrying or 0,
            "oldest_waiting_seconds": _age(now, oldest_delivery),
            "most_attempts": attempts or 0,
            "rejected_last_day": rejected or 0,
        },
        "database": _database(session),
    }


def problems(
    status: dict,
    *,
    max_queue_seconds: int = MAX_QUEUE_SECONDS,
    max_running_seconds: int = MAX_RUNNING_SECONDS,
    max_failures_hour: int = MAX_FAILURES_HOUR,
    max_delivery_seconds: int = MAX_DELIVERY_SECONDS,
    max_database_bytes: int | None = None,
    max_database_percent: int = 80,
) -> list[str]:
    """One line per condition an operator must act on; counts and ages only."""
    found = []
    queue, github, database = status["queue"], status["github"], status["database"]
    if queue["oldest_queued_seconds"] > max_queue_seconds:
        found.append(
            f"queue stuck: {queue['queued']} waiting, oldest for {queue['oldest_queued_seconds']}s"
        )
    if queue["longest_running_seconds"] > max_running_seconds:
        found.append(f"check running for {queue['longest_running_seconds']}s")
    failed = status["analyses"]["last_hour"]["failed"]
    if failed > max_failures_hour:
        found.append(f"{failed} failed checks in the last hour")
    if github["oldest_waiting_seconds"] > max_delivery_seconds:
        found.append(
            f"GitHub deliveries stuck: {github['waiting']} waiting, "
            f"oldest for {github['oldest_waiting_seconds']}s"
        )
    if database["migration_head"] != database["expected_migration_head"]:
        found.append("database schema differs from this release")
    if max_database_bytes:
        percent = database["size_bytes"] * 100 // max_database_bytes
        if percent >= max_database_percent:
            found.append(f"database is {percent}% full")
    return found


def status_router(db: Database, settings: Settings) -> APIRouter:
    router = APIRouter()

    @router.get("/api/admin/status")
    def status(request: Request):
        with db.session(write=True) as session:
            user = require_user(request, session, settings)
            if not is_platform_admin(user, current_session(request, session), settings):
                raise HTTPException(403, "platform_admin_required")
            audit(session, None, user.id, "operator.inspect", "status", {})
            state = service_status(session)
            return {**state, "problems": problems(state)}

    return router


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return None


def _ready(url: str) -> bool:
    """Only a direct 200 counts; a redirect to a login or error page does not."""
    try:
        with urllib.request.build_opener(_NoRedirect).open(url, timeout=10) as response:
            return response.status == 200
    except (urllib.error.URLError, OSError, ValueError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Operational state; counts, ages and sizes only.")
    parser.add_argument("--check", action="store_true", help="exit 1 when a limit is exceeded")
    parser.add_argument("--ready-url", help="also require HTTP 200 from this /health/ready address")
    parser.add_argument("--max-queue-seconds", type=int, default=MAX_QUEUE_SECONDS)
    parser.add_argument("--max-running-seconds", type=int, default=MAX_RUNNING_SECONDS)
    parser.add_argument("--max-failures-hour", type=int, default=MAX_FAILURES_HOUR)
    parser.add_argument("--max-delivery-seconds", type=int, default=MAX_DELIVERY_SECONDS)
    parser.add_argument("--max-database-bytes", type=int, help="storage limit of the database plan")
    parser.add_argument("--max-database-percent", type=int, default=80)
    args = parser.parse_args(argv)
    if args.ready_url and not args.ready_url.startswith(("https://", "http://")):
        parser.error("--ready-url must start with https:// or http://")
    settings = Settings.from_env()
    if not settings.admin_enabled:
        parser.error("set BR_ADMIN_ENABLED=true in the trusted operator environment")
    found = []
    if args.ready_url and not _ready(args.ready_url):
        found.append("service is not ready")
    status = None
    db = Database(settings)
    try:
        with db.session() as session:
            status = service_status(session)
    except Exception as error:
        # The message of a driver error can contain the database address.
        found.append(f"database unreachable ({type(error).__name__})")
    finally:
        db.engine.dispose()
    if not args.check:
        print(json.dumps({"status": status, "problems": found}, sort_keys=True))
        return 1 if status is None else 0
    if status is not None:
        found += problems(
            status,
            max_queue_seconds=args.max_queue_seconds,
            max_running_seconds=args.max_running_seconds,
            max_failures_hour=args.max_failures_hour,
            max_delivery_seconds=args.max_delivery_seconds,
            max_database_bytes=args.max_database_bytes,
            max_database_percent=args.max_database_percent,
        )
    for line in found:
        print(f"PROBLEM: {line}", file=sys.stderr)
    if not found:
        print("OK")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
