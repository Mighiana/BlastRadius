"""Benchmark the hosted service from a source checkout: API, database, queue, worker memory.

Runs against a temporary SQLite file, or a disposable PostgreSQL given with
--database-url. Never point it at a database that holds real data: it writes
synthetic workspaces and checks into it.
"""

import argparse
import json
import math
import os
import platform
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import event, insert, make_url, select  # noqa: E402

from blastradius import __version__  # noqa: E402
from blastradius.server import app as app_module  # noqa: E402
from blastradius.server.config import Settings  # noqa: E402
from blastradius.server.github_api import GitHubAPI  # noqa: E402
from blastradius.server.github_repos import Listing, search  # noqa: E402
from blastradius.server.models import (  # noqa: E402
    Analysis,
    AnalysisArtifact,
    AttackPath,
    AttackPathHop,
    Finding,
    Organization,
)
from blastradius.server.schemas import AnalysisInput, WorkerInput  # noqa: E402
from benchmark import generate  # noqa: E402

RESOURCES = 250
HISTORY = 2000
REPOSITORIES = 2000
REPEATS = 15
CONCURRENCY = (1, 2, 8)
NOISE_MS = 2.0
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass
class Result:
    group: str
    name: str
    median_ms: float
    p95_ms: float
    queries: float | None = None
    database_ms: float | None = None
    extra: dict[str, Any] | None = None
    delta_ms: float | None = None
    regression: bool = False


def p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)]


class Queries:
    """Counts statements and the time the database spends on them."""

    def __init__(self, engine: Any) -> None:
        self.count, self.seconds, self.started = 0, 0.0, 0.0
        event.listen(engine, "before_cursor_execute", self._before)
        event.listen(engine, "after_cursor_execute", self._after)

    def _before(self, *_: object) -> None:
        self.started = perf_counter()

    def _after(self, *_: object) -> None:
        self.count += 1
        self.seconds += perf_counter() - self.started

    def reset(self) -> None:
        self.count, self.seconds = 0, 0.0


def timed(
    group: str, name: str, call: Callable[[], object], repeats: int, queries: Queries | None = None
) -> Result:
    call()
    if queries:
        queries.reset()
    times = []
    for _ in range(repeats):
        start = perf_counter()
        call()
        times.append((perf_counter() - start) * 1000)
    row = Result(group, name, median(times), p95(times))
    if queries:
        row.queries = queries.count / repeats
        row.database_ms = queries.seconds * 1000 / repeats
    return row


Files = dict[str, str]


def files(resources: int) -> tuple[Files, Files]:
    before, after = generate(resources)
    return {"main.tf": before}, {"main.tf": after}


@contextmanager
def service(database_url: str | None, workers: int = 2) -> Iterator[tuple[TestClient, Any]]:
    with TemporaryDirectory(prefix="blastradius-service-benchmark-") as directory:
        root = Path(directory)
        settings = Settings(
            environment="test",
            data_dir=root / "data",
            database_url=database_url or f"sqlite:///{root / 'benchmark.sqlite'}",
            public_url="http://testserver",
            auth_mode="demo",
            rate_limit=10_000_000,
            log_level="ERROR",
            workers=workers,
        )
        build_demos = getattr(app_module, "build_demos")
        setattr(app_module, "build_demos", lambda _: {})
        try:
            app = app_module.create_app(settings)
            with TestClient(app) as client:
                yield client, app
        finally:
            setattr(app_module, "build_demos", build_demos)


def login(client: TestClient) -> dict[str, Any]:
    anonymous = client.get("/api/me").json()
    client.post("/api/auth/demo", headers={"X-CSRF-Token": anonymous["csrf_token"]})
    me = client.get("/api/me").json()
    client.headers["X-CSRF-Token"] = me["csrf_token"]
    return dict(me)


def workspace(client: TestClient, app: Any) -> tuple[str, str]:
    me = login(client)
    organization_id = me["organizations"][0]["id"]
    with app.state.db.session(write=True) as session:
        organization = session.get(Organization, organization_id)
        organization.plan_limits = {"analyses_per_month": 10_000_000, "retention_days": 365}
    project = client.post(
        "/api/projects", json={"name": "Benchmark", "organization_id": organization_id}
    )
    return organization_id, project.json()["id"]


def submit(client: TestClient, project_id: str, before: Files, after: Files) -> str:
    response = client.post(
        "/api/analyses",
        json={"project_id": project_id, "before_files": before, "after_files": after},
    )
    if response.status_code != 202:
        raise RuntimeError(f"check was not accepted: {response.status_code} {response.text}")
    return str(response.json()["id"])


def wait(client: TestClient, ids: list[str], seconds: float = 300) -> None:
    deadline = time.monotonic() + seconds
    waiting = set(ids)
    while waiting and time.monotonic() < deadline:
        for analysis_id in list(waiting):
            status = client.get(f"/api/analyses/{analysis_id}").json()["status"]
            if status not in ("queued", "running"):
                if status != "succeeded":
                    raise RuntimeError(f"check ended as {status}")
                waiting.discard(analysis_id)
        time.sleep(0.02)
    if waiting:
        raise RuntimeError("checks did not finish")


def copy(row: Any, **changes: object) -> dict[str, Any]:
    values = {column.name: getattr(row, column.name) for column in row.__table__.columns}
    values.update(changes)
    return values


def fill_history(app: Any, analysis_id: str, count: int) -> None:
    """Copies one real finished check `count` times, spread over the last 5 days (inside every plan's retention)."""
    now = time.time()
    with app.state.db.session(write=True) as session:
        source = session.get(Analysis, analysis_id)
        children = {
            model: list(session.scalars(select(model).where(model.analysis_id == analysis_id)))
            for model in (Finding, AttackPath, AnalysisArtifact)
        }
        hops = list(
            session.scalars(
                select(AttackPathHop).where(
                    AttackPathHop.path_id.in_([path.id for path in children[AttackPath]])
                )
            )
        )
        for start in range(0, count, 200):
            rows: dict[Any, list[dict[str, Any]]] = {
                Analysis: [],
                Finding: [],
                AttackPath: [],
                AnalysisArtifact: [],
            }
            hop_rows = []
            for index in range(start, min(count, start + 200)):
                new_id = str(uuid.uuid4())
                created = now - 60 - (index * 5 * 86400 / max(count, 1))
                rows[Analysis].append(
                    copy(
                        source,
                        id=new_id,
                        created_at=created,
                        started_at=created,
                        completed_at=created + 1,
                        candidate_ref=f"branch-{index % 20}",
                        request_id=None,
                    )
                )
                for model, items in children.items():
                    for item in items:
                        child_id = str(uuid.uuid4())
                        rows[model].append(copy(item, id=child_id, analysis_id=new_id))
                        if model is AttackPath:
                            hop_rows += [
                                copy(hop, path_id=child_id)
                                for hop in hops
                                if hop.path_id == item.id
                            ]
            for model, values in rows.items():
                if values:
                    session.execute(insert(model), values)
            if hop_rows:
                session.execute(insert(AttackPathHop), hop_rows)


def api(
    client: TestClient, app: Any, organization_id: str, project_id: str, analysis_id: str
) -> list[Result]:
    queries = Queries(app.state.db.engine)
    history = f"/api/projects/{project_id}/analyses"
    routes = {
        "me": "/api/me",
        "projects": "/api/projects",
        "project": f"/api/projects/{project_id}",
        "history first page": history,
        "history page 20": f"{history}?offset=950",
        "history 100 rows": f"{history}?limit=100",
        "history by branch": f"{history}?branch=branch-3",
        "history blocked": f"{history}?decision=BLOCK%20CHANGE",
        "check": f"/api/analyses/{analysis_id}",
        "findings": f"/api/analyses/{analysis_id}/findings",
        "paths": f"/api/analyses/{analysis_id}/paths",
        "report": f"/api/analyses/{analysis_id}/report",
        "overview": f"/api/organizations/{organization_id}/overview",
        "usage": f"/api/organizations/{organization_id}/usage",
        "usage history": f"/api/organizations/{organization_id}/usage/history",
        "ready": "/health/ready",
    }
    rows = []
    for name, path in routes.items():
        size = 0

        def call(path: str = path) -> None:
            nonlocal size
            response = client.get(path)
            # The benchmark starts without the bundled demos, so the readiness check does
            # the same work and then answers 503. Any other answer is an error.
            allowed = (200, 503) if path == "/health/ready" else (200,)
            if response.status_code not in allowed:
                raise RuntimeError(f"{path} returned {response.status_code}")
            size = len(response.content)

        row = timed("api", name, call, REPEATS, queries)
        row.extra = {"bytes": size}
        rows.append(row)
    return rows


def queue(database_url: str | None, before: Files, after: Files) -> list[Result]:
    """Complete checks through the queue, `count` submitted at the same moment."""
    rows = []
    for count in CONCURRENCY:
        with service(database_url) as (client, app):
            _, project_id = workspace(client, app)
            wait(client, [submit(client, project_id, before, after)])  # warm-up
            start = perf_counter()
            ids = [submit(client, project_id, before, after) for _ in range(count)]
            wait(client, ids)
            elapsed = perf_counter() - start
            with app.state.db.session() as session:
                jobs = list(session.scalars(select(Analysis).where(Analysis.id.in_(ids))))
            waits = [(job.started_at - job.created_at) * 1000 for job in jobs]
            runs = [(job.completed_at - job.started_at) * 1000 for job in jobs]
            rows.append(
                Result(
                    "queue",
                    f"{count} at once",
                    median(runs),
                    p95(runs),
                    extra={
                        "workers": app.state.settings.workers,
                        "total_ms": round(elapsed * 1000, 1),
                        "checks_per_minute": round(count / elapsed * 60, 1),
                        "median_wait_ms": round(median(waits), 1),
                        "longest_wait_ms": round(max(waits), 1),
                    },
                )
            )
    return rows


# A child starts with its parent's memory counted, so the worker is started from a small
# process: the peak is then the worker's own, not that of this benchmark.
LAUNCHER = """
import os, subprocess, sys, time
start = time.perf_counter()
process = subprocess.Popen(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
_, status, usage = os.wait4(process.pid, 0)
print(time.perf_counter() - start, usage.ru_maxrss)
"""


def worker(before: Files, after: Files, repeats: int = 5) -> Result:
    """The worker process exactly as the service starts it: wall time and peak memory."""
    times, peaks = [], []
    payload = WorkerInput(
        analysis=AnalysisInput(project_id=str(uuid.uuid4()), before_files=before, after_files=after)
    ).model_dump_json()
    for _ in range(repeats + 1):
        with TemporaryDirectory(prefix="blastradius-worker-benchmark-") as directory:
            (Path(directory) / "input.json").write_text(payload, encoding="utf-8")
            command = [sys.executable, "-I", "-m", "blastradius.server.worker", directory]
            measured = subprocess.run(
                [sys.executable, "-I", "-c", LAUNCHER, *command, "300", "30"],
                cwd=ROOT,
                env={"PATH": os.defpath, "PYTHONHASHSEED": "0", "PYTHONPATH": str(ROOT)},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=True,
            )
            seconds, peak = measured.stdout.split()
            times.append(float(seconds) * 1000)
            output = json.loads((Path(directory) / "output.json").read_text(encoding="utf-8"))
            if "result" not in output:
                raise RuntimeError(f"worker failed: {output}")
            # Linux reports kilobytes, macOS bytes.
            peaks.append(int(peak) * (1 if sys.platform == "darwin" else 1024))
    times, peaks = times[1:], peaks[1:]
    return Result(
        "worker", "process", median(times), p95(times), extra={"peak_rss_bytes": max(peaks)}
    )


def startup() -> Result:
    """Interpreter start and imports of the worker, without any analysis."""
    times = []
    for _ in range(6):
        start = perf_counter()
        subprocess.run(
            [sys.executable, "-I", "-c", "import blastradius.server.worker"],
            cwd=ROOT,
            env={"PATH": os.defpath, "PYTHONHASHSEED": "0", "PYTHONPATH": str(ROOT)},
            check=True,
        )
        times.append((perf_counter() - start) * 1000)
    return Result("worker", "start and imports", median(times[1:]), p95(times[1:]))


def repositories(count: int) -> list[Result]:
    """Reading and searching a long repository list. GitHub's own network time is not included."""

    def page(request: httpx.Request) -> httpx.Response:
        number = int(request.url.params["page"])
        first = (number - 1) * 100
        return httpx.Response(
            200,
            json={
                "total_count": count,
                "repositories": [
                    {
                        "id": index + 1,
                        "full_name": f"example/service-{index:05d}",
                        "owner": {"id": 1, "login": "example"},
                        "private": True,
                    }
                    for index in range(first, min(count, first + 100))
                ],
            },
        )

    settings = Settings(environment="test")
    found: list[Any] = []

    def fetch() -> None:
        nonlocal found
        with GitHubAPI(settings, transport=httpx.MockTransport(page)) as client:
            found, _ = client.repositories("token", 1)

    rows = [timed("github", f"read {count} repositories", fetch, 5)]
    listing = Listing(tuple(sorted(found, key=lambda item: item.full_name.lower())), False, 0.0)
    rows.append(
        timed(
            "github",
            f"search {count} repositories",
            lambda: search(listing, "service 019")[:30],
            REPEATS,
        )
    )
    return rows


def run(database_url: str | None) -> list[Result]:
    before, after = files(RESOURCES)
    with service(database_url) as (client, app):
        organization_id, project_id = workspace(client, app)
        analysis_id = submit(client, project_id, before, after)
        wait(client, [analysis_id])
        fill_history(app, analysis_id, HISTORY)
        rows = api(client, app, organization_id, project_id, analysis_id)
    rows += queue(database_url, before, after)
    rows += [startup(), worker(before, after)]
    rows += repositories(REPOSITORIES)
    return rows


def compare_run(rows: list[Result], path: Path, limit: float) -> None:
    previous = json.loads(path.read_text(encoding="utf-8"))
    medians = {(r["group"], r["name"]): float(r["median_ms"]) for r in previous["results"]}
    for row in rows:
        old = medians[row.group, row.name]
        if not math.isfinite(old) or old < 0:
            raise ValueError("invalid baseline median")
        row.delta_ms = row.median_ms - old
        row.regression = row.delta_ms > NOISE_MS and row.median_ms > old * limit


def disposable(database_url: str | None, allow_remote: bool) -> str | None:
    if not database_url or database_url.startswith("sqlite"):
        return None
    if allow_remote:
        return None
    url = make_url(database_url)
    # Without a host, or with these options, the driver may connect somewhere else.
    if url.host in LOCAL_HOSTS and not {"host", "hostaddr", "service"} & set(url.query):
        return None
    return "refusing a database that is not on this machine; it must be disposable"


def installed_from_checkout() -> bool:
    """The worker runs isolated and imports the installed package, not this directory."""
    found = subprocess.run(
        [sys.executable, "-I", "-c", "import blastradius; print(blastradius.__file__)"],
        capture_output=True,
        text=True,
        cwd=ROOT.parent,
    )
    return found.returncode == 0 and Path(found.stdout.strip()).resolve().is_relative_to(ROOT)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", help="a disposable PostgreSQL; default: temporary SQLite")
    parser.add_argument("--allow-remote-database", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--max-slowdown", type=float, default=1.5)
    args = parser.parse_args(argv)
    if not math.isfinite(args.max_slowdown) or args.max_slowdown < 1:
        parser.error("--max-slowdown must be a finite factor of at least 1")
    refused = disposable(args.database_url, args.allow_remote_database)
    if refused:
        parser.error(refused)
    if not installed_from_checkout():
        parser.error("blastradius is not installed from this checkout (pip install -e .)")

    rows = run(args.database_url)
    if args.compare:
        try:
            compare_run(rows, args.compare, args.max_slowdown)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            parser.error(f"cannot compare baseline: {exc}")

    info = dict(
        python=platform.python_version(),
        platform=platform.system(),
        package_version=__version__,
        database=make_url(args.database_url).get_backend_name() if args.database_url else "sqlite",
        resources=RESOURCES,
        history=HISTORY,
        repeats=REPEATS,
    )
    if args.json:
        print(json.dumps(dict(info, results=[asdict(row) for row in rows]), indent=2))
    else:
        print("  ".join(f"{key}={value}" for key, value in info.items()))
        print(
            f"{'Group':<7} {'Name':<28} {'Median ms':>10} {'p95 ms':>10} {'Queries':>8} {'DB ms':>8}"
            + ("   Delta ms" if args.compare else "")
            + "  Details"
        )
        for row in rows:
            queries = "" if row.queries is None else f"{row.queries:.1f}"
            database = "" if row.database_ms is None else f"{row.database_ms:.2f}"
            delta = ""
            if row.delta_ms is not None:
                delta = f" {row.delta_ms:+10.2f}" + (" FAIL" if row.regression else "")
            details = " ".join(f"{key}={value}" for key, value in (row.extra or {}).items())
            print(
                f"{row.group:<7} {row.name:<28} {row.median_ms:>10.2f} {row.p95_ms:>10.2f}"
                f" {queries:>8} {database:>8}{delta}  {details}"
            )
    return int(any(row.regression for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
