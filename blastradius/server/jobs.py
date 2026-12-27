from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, wait
from collections.abc import Callable
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from blastradius.server.config import Settings
from blastradius.server.db import Database, LeaseLost, retryable_db_conflict_code
from blastradius.server.events import analysis_event, terminal_events
from blastradius.server.failures import FailureCode, failure_code
from blastradius.server.models import Analysis, AnalysisStatus, GitHubRun, RunStatus
from blastradius.server.persistence import apply_prepared_result, prepare_result
from blastradius.server.quotas import lock_org_if_exists, refund_interrupted
from blastradius.server.results import worker_response
from blastradius.server.schemas import AnalysisInput, WorkerInput

logger = logging.getLogger("blastradius.jobs")


def execute(
    payload: AnalysisInput,
    settings: Settings,
    policy_snapshot: dict | None = None,
    lease_healthy: Callable[[], bool] | None = None,
    stopping: threading.Event | None = None,
    work_dir: Path | None = None,
) -> dict:
    jobs_dir = work_dir or settings.data_dir.resolve() / "jobs"
    jobs_dir = jobs_dir.resolve()
    jobs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix="job-", dir=jobs_dir) as directory:
        workdir = Path(directory)
        (workdir / "input.json").write_text(
            WorkerInput(analysis=payload, policy_snapshot=policy_snapshot).model_dump_json(),
            encoding="utf-8",
        )
        try:
            command = [
                sys.executable,
                "-I",
                "-m",
                "blastradius.server.worker",
                str(workdir),
                str(settings.max_resources),
                str(settings.job_timeout_seconds),
            ]
            if lease_healthy is None:
                completed = subprocess.run(
                    command,
                    cwd=workdir,
                    env={"PATH": os.defpath, "PYTHONHASHSEED": "0"},
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=settings.job_timeout_seconds,
                    check=False,
                )
                returncode = completed.returncode
            else:
                if not lease_healthy():
                    return {"error": FailureCode.SERVICE_LEASE_LOST}
                with subprocess.Popen(
                    command,
                    cwd=workdir,
                    env={"PATH": os.defpath, "PYTHONHASHSEED": "0"},
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ) as process:
                    deadline = time.monotonic() + settings.job_timeout_seconds
                    while process.poll() is None:
                        error = (
                            FailureCode.SERVER_RESTARTED
                            if stopping is not None and stopping.is_set()
                            else FailureCode.SERVICE_LEASE_LOST
                            if not lease_healthy()
                            else FailureCode.ANALYSIS_TIMEOUT
                            if time.monotonic() >= deadline
                            else None
                        )
                        if error:
                            process.kill()
                            process.wait()
                            return {"error": error}
                        try:
                            process.wait(timeout=0.1)
                        except subprocess.TimeoutExpired:
                            pass
                    returncode = process.returncode
        except subprocess.TimeoutExpired:
            return {"error": FailureCode.ANALYSIS_TIMEOUT}
        output = workdir / "output.json"
        if returncode != 0 or not output.exists():
            return {"error": FailureCode.WORKER_FAILED}
        if output.stat().st_size > 8 * 1024 * 1024:
            return {"error": FailureCode.RESULT_TOO_LARGE}
        return json.loads(output.read_text(encoding="utf-8"))


class LiveSlots:
    """Reservations include queued jobs. A live reservation interrupts any replay worker."""

    def __init__(self, capacity: int):
        self.capacity = capacity
        self.used = 0
        self.building_demos = False
        self.lock = threading.Lock()
        self.idle = threading.Event()
        self.idle.set()
        self.interrupt = threading.Event()
        self.replay_done = threading.Event()
        self.replay_done.set()

    def reserve(self) -> bool:
        with self.lock:
            if self.used >= self.capacity:
                return False
            self.used += 1
            self.idle.clear()
            self.interrupt.set()
            return True

    def release(self) -> None:
        with self.lock:
            if not self.used:
                raise ValueError("No reserved job")
            self.used -= 1
            if not self.used and not self.building_demos:
                self.idle.set()

    def demo_build(self, running: bool) -> None:
        # Startup can run the analyzer outside the ordinary job queue.
        with self.lock:
            self.building_demos = running
            if running:
                self.idle.clear()
            elif not self.used:
                self.idle.set()

    def begin_replay(self) -> bool:
        with self.lock:
            if not self.idle.is_set():
                return False
            self.interrupt.clear()
            self.replay_done.clear()
            return True


class JobManager:
    def __init__(self, db: Database, settings: Settings):
        self.db = db
        self.settings = settings
        self.slots = LiveSlots(settings.max_jobs)
        self.executor = ThreadPoolExecutor(
            max_workers=settings.workers, thread_name_prefix="analysis"
        )
        self.persistence_failed = threading.Event()
        self.draining = threading.Event()
        self.stopping = threading.Event()
        self.running: set[Future] = set()
        self.running_lock = threading.Lock()

    def recover(self) -> None:
        while True:
            with self.db.session(write=True) as session:
                candidates = session.execute(
                    select(Analysis.organization_id, Analysis.id)
                    .where(Analysis.status.in_((AnalysisStatus.QUEUED, AnalysisStatus.RUNNING)))
                    .order_by(Analysis.organization_id, Analysis.id)
                    .limit(100)
                ).all()
                by_org: dict[str, list[str]] = {}
                for org_id, analysis_id in candidates:
                    by_org.setdefault(org_id, []).append(analysis_id)
                for org_id, ids in by_org.items():
                    if not lock_org_if_exists(session, org_id):
                        continue
                    rows = list(
                        session.scalars(
                            select(Analysis)
                            .where(
                                Analysis.id.in_(ids),
                                Analysis.status.in_((AnalysisStatus.QUEUED, AnalysisStatus.RUNNING)),
                            )
                            .order_by(Analysis.id)
                            .with_for_update()
                        )
                    )
                    for job in rows:
                        job.status, job.error, job.completed_at = (
                            AnalysisStatus.FAILED,
                            FailureCode.SERVER_RESTARTED,
                            time.time(),
                        )
                        job.result, job.decision = None, None
                        terminal_events(session, job)
                        refund_interrupted(session, job)
            if len(candidates) < 100:
                break
        directory = self.settings.data_dir / "jobs"
        if directory.exists():
            for path in directory.glob("job-*"):
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)

    def reserve(self) -> bool:
        return (
            not self.draining.is_set()
            and self.db.lease_healthy()
            and not self.persistence_failed.is_set()
            and self.slots.reserve()
        )

    def submit(self, analysis_id: str, payload: AnalysisInput) -> None:
        try:
            self.track(self.executor.submit(self._run, analysis_id, payload))
        except Exception:
            self.finish(analysis_id, {"error": FailureCode.DISPATCH_FAILED})
            raise

    def finish(self, analysis_id: str, response: object, run_id: str | None = None) -> str:
        validated = worker_response(response)
        cause: str | None = None
        for attempt in range(3):
            try:
                prepared: tuple[dict, list[object]] | None = None
                if not validated.get("error"):
                    prepared = prepare_result(analysis_id, validated["result"])
                with self.db.session(write=True) as session:
                    org_id = session.scalar(
                        select(Analysis.organization_id).where(Analysis.id == analysis_id)
                    )
                    if org_id is None or not lock_org_if_exists(session, org_id):
                        return "deleted_or_terminal"
                    job = session.scalar(
                        select(Analysis)
                        .where(Analysis.id == analysis_id)
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                    if not job or job.status not in (AnalysisStatus.QUEUED, AnalysisStatus.RUNNING):
                        return "deleted_or_terminal"
                    job.error = validated.get("error")
                    if prepared is not None:
                        summary, rows = prepared
                        apply_prepared_result(session, job, validated["result"], summary, rows)
                    else:
                        job.result, job.decision = None, None
                    job.status = AnalysisStatus.FAILED if job.error else AnalysisStatus.SUCCEEDED
                    job.completed_at = time.time()
                    terminal_events(session, job)
                    refund_interrupted(session, job)
                    if run_id:
                        run = session.get(GitHubRun, run_id)
                        if run:
                            run.status, run.error = RunStatus.READY, failure_code(job.error)
                    outcome = job.status
                return outcome
            except LeaseLost:
                raise
            except SQLAlchemyError as error:
                cause = type(error).__name__
                self._log_persistence_error(analysis_id, attempt, error)
                if retryable_db_conflict_code(error) is None and not validated.get("error"):
                    validated = {"error": FailureCode.WORKER_FAILED}   # an error that is there says more
                if attempt < 2:
                    time.sleep(0.05 * (attempt + 1))
            except Exception as error:
                cause = type(error).__name__
                self._log_persistence_error(analysis_id, attempt, error)
                if not validated.get("error"):
                    validated = {"error": FailureCode.WORKER_FAILED}
        self.persistence_failed.set()
        logger.error(
            json.dumps(
                {
                    "event": "analysis.persistence_failed",
                    "analysis_id": analysis_id,
                    "exception": cause,
                }
            )
        )
        raise RuntimeError("terminal_persistence_failed")

    @staticmethod
    def _log_persistence_error(analysis_id: str, attempt: int, error: Exception) -> None:
        logger.warning(
            json.dumps(
                {
                    "event": "analysis.persistence_error",
                    "analysis_id": analysis_id,
                    "attempt": attempt + 1,
                    "exception": type(error).__name__,
                }
            )
        )

    def _start(self, analysis_id: str) -> tuple[dict | None, dict] | None:
        """Mark a queued check as running. Its policy and what the log says about it, None when it is gone."""
        for attempt in range(3):
            try:
                with self.db.session(write=True) as session:
                    org_id = session.scalar(
                        select(Analysis.organization_id).where(Analysis.id == analysis_id)
                    )
                    if org_id is None or not lock_org_if_exists(session, org_id):
                        return None
                    job = session.scalar(
                        select(Analysis)
                        .where(Analysis.id == analysis_id)
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                    if not job or job.status != AnalysisStatus.QUEUED:
                        return None
                    job.status, job.started_at = AnalysisStatus.RUNNING, time.time()
                    analysis_event(session, job, "analysis_started")
                    started = job.policy_snapshot, {
                        "request_id": job.request_id,
                        "organization_id": job.organization_id,
                        "project_id": job.project_id,
                    }
                return started
            except SQLAlchemyError as error:
                if attempt == 2 or retryable_db_conflict_code(error) is None:
                    raise
                self._log_persistence_error(analysis_id, attempt, error)
                time.sleep(0.05 * (attempt + 1))
        return None

    def _run(self, analysis_id: str, payload: AnalysisInput) -> None:
        started = time.monotonic()
        context: dict = {"analysis_id": analysis_id, "outcome": "deleted"}
        error = FailureCode.DISPATCH_FAILED   # nothing ran yet, so the check is given back
        try:
            found = self._start(analysis_id)
            if found is None:
                return
            error = FailureCode.WORKER_FAILED
            policy_snapshot, about = found
            context.update(about)
            self.slots.replay_done.wait()
            response = (
                {"error": FailureCode.SERVER_RESTARTED}
                if self.stopping.is_set()
                else execute(
                    payload, self.settings, policy_snapshot, self.db.lease_healthy, self.stopping
                )
            )
            context["outcome"] = self.finish(analysis_id, response)
        except LeaseLost:
            context["outcome"] = "service_lease_lost"
        except Exception:
            context["outcome"] = "failed"
            if not self.persistence_failed.is_set():
                self.finish(analysis_id, {"error": error})
        finally:
            context["duration_ms"] = round((time.monotonic() - started) * 1000)
            logger.info(json.dumps({"event": "analysis.completed", **context}))
            self.slots.release()

    def track(self, future: Future) -> None:
        def discard(done: Future) -> None:
            with self.running_lock:
                self.running.discard(done)

        with self.running_lock:
            self.running.add(future)
        future.add_done_callback(discard)

    def drain(
        self,
        executors: list[tuple[ThreadPoolExecutor, set[Future] | None]],
        deadline: float,
    ) -> None:
        """Let all work finish until the shared deadline, then stop it."""
        self.draining.set()
        for executor, _ in executors:
            executor.shutdown(wait=False, cancel_futures=False)
        with self.running_lock:
            running = set(self.running)
        wait(running, timeout=max(0.0, deadline - time.monotonic()))
        for _, futures in executors:
            if futures is not None:
                with self.running_lock:
                    pending = set(futures)
                for future in pending:
                    future.cancel()
        self.stopping.set()
        for executor, _ in executors:
            executor.shutdown(wait=True)

    def shutdown(self, deadline: float | None = None) -> None:
        if deadline is None:
            deadline = time.monotonic() + self.settings.shutdown_drain_seconds
        self.drain([(self.executor, None)], deadline)
