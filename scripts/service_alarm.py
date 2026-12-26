"""Daily look at the running service from outside. See docs/operations.md.

It reads public pages only and needs no secret. Every problem is one
`PROBLEM:` line; the exit code is 1 when there is at least one.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, date, datetime
from typing import Any

# (scenario, stage) -> the answer the demo must give
DEMOS = {("public_ssh", "risky"): "BLOCK CHANGE", ("public_ssh", "safe"): "SAFE TO MERGE"}
Fetch = Callable[[str], tuple[int, Any]]


def fetch(url: str) -> tuple[int, Any]:
    """Status and JSON body of a page; status 0 when there was no answer."""
    headers = {"User-Agent": "blastradius-service-alarm"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=30
        ) as answer:
            status, text = answer.status, answer.read(1 << 20)
    except urllib.error.HTTPError as error:
        status, text = error.code, b""
    except (OSError, ValueError):
        return 0, None
    try:
        return status, json.loads(text)
    except ValueError:
        return status, None


def problems(
    service: str,
    repository: str,
    database_ends: date,
    *,
    today: date | None = None,
    get: Fetch = fetch,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    ready_seconds: float = 180,
    deploy_seconds: float = 900,
    database_days: int = 14,
) -> list[str]:
    found = []
    left = (database_ends - (today or datetime.now(UTC).date())).days
    if left <= database_days:
        found.append(
            f"the database ends on {database_ends} ({left} days); it must be more than {database_days} days away"
        )

    start = clock()
    while True:
        status, body = get(f"{service}/health/ready")
        if status == 200 and isinstance(body, dict) and body.get("status") == "ready":
            break
        if clock() - start >= ready_seconds:
            found.append(
                f"/health/ready did not answer ready within {ready_seconds:.0f} s (last status {status})"
            )
            return found
        sleep(10)

    # A deploy takes some minutes after a merge, so the version may be behind for a while.
    start = clock()
    while True:
        version = body.get("version") if isinstance(body, dict) else None
        code, commit = get(f"https://api.github.com/repos/{repository}/commits/main")
        newest = commit.get("sha") if code == 200 and isinstance(commit, dict) else None
        if (
            isinstance(version, str)
            and version
            and isinstance(newest, str)
            and newest.startswith(version)
        ):
            break
        if clock() - start >= deploy_seconds:
            if not isinstance(newest, str):
                found.append(f"the newest commit on main could not be read (status {code})")
            else:
                found.append(
                    f"the service runs version {version}, the newest commit on main is {newest[:7]}"
                )
            break
        sleep(30)
        status, body = get(f"{service}/health/ready")
        if status != 200:
            body = None  # restarting for the deploy

    for (scenario, stage), expected in DEMOS.items():
        status, body = get(f"{service}/api/demo/{scenario}?stage={stage}")
        answer = body.get("decision") if isinstance(body, dict) else None
        if status != 200 or answer != expected:
            found.append(
                f"demo {scenario} ({stage}) answered {answer!r} with status {status}, not {expected!r}"
            )
    return found


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", required=True, help="https://host of the running service")
    parser.add_argument("--repository", required=True, help="owner/name on GitHub")
    parser.add_argument(
        "--database-ends", required=True, type=date.fromisoformat, help="YYYY-MM-DD"
    )
    given = parser.parse_args(arguments)
    found = problems(given.service.rstrip("/"), given.repository, given.database_ends)
    for line in found:
        print(f"PROBLEM: {line}")
    if not found:
        print("OK")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
