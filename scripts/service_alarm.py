"""Daily look at the running service from outside. See docs/operations.md.

It reads public pages only and needs no secret. Every problem is one
`PROBLEM:` line; the exit code is 1 when there is at least one.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, date, datetime
from typing import Any

# (scenario, stage) -> the answer the demo must give
DEMOS = {("public_ssh", "risky"): "BLOCK CHANGE", ("public_ssh", "safe"): "SAFE TO MERGE"}
VERSION = "[0-9a-f]{7}"  # what /health/ready sends: the first seven characters of the commit
Fetch = Callable[[str], tuple[int, Any]]


def fetch(url: str) -> tuple[int, Any]:
    """Status and JSON body of a page; status 0 when there was no answer."""
    headers = {"User-Agent": "blastradius-service-alarm"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=10
        ) as answer:
            status, text = answer.status, answer.read((1 << 20) + 1)
            length = answer.headers.get("Content-Length")
        if len(text) > 1 << 20 or (length is not None and length.strip() != str(len(text))):
            # Too long, or cut off: the part that arrived can look like a whole answer.
            return 0, None
    except urllib.error.HTTPError as error:
        status, text = error.code, b""
    except (OSError, ValueError, http.client.HTTPException):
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

    def ready() -> tuple[int, str | None]:
        """Status of `/health/ready`, and the version when the service says it is ready."""
        status, body = get(f"{service}/health/ready")
        if status != 200 or not isinstance(body, dict) or body.get("status") != "ready":
            return status, None
        version = body.get("version")
        return status, version if isinstance(version, str) else ""

    start = clock()
    while True:
        status, version = ready()
        if version is not None:
            break
        if clock() - start >= ready_seconds:
            found.append(
                f"/health/ready did not answer ready within {ready_seconds:.0f} s (last status {status})"
            )
            return found
        sleep(10)

    # A deploy takes some minutes after a merge: the version may be behind, and the service
    # restarts in between. Every try asks again whether it is ready.
    start = clock()
    while True:
        code, commit = get(f"https://api.github.com/repos/{repository}/commits/main")
        newest = commit.get("sha") if code == 200 and isinstance(commit, dict) else None
        whole = version is not None and re.fullmatch(VERSION, version)
        if whole and isinstance(newest, str) and newest[:7] == version:
            break
        if clock() - start >= deploy_seconds:
            if version is None:
                found.append(
                    f"/health/ready stopped answering ready and did not come back within "
                    f"{deploy_seconds:.0f} s (last status {status})"
                )
                return found
            if not whole:
                found.append(
                    f"/health/ready gives no version of seven characters (it gives {version!r})"
                )
            elif not isinstance(newest, str):
                found.append(f"the newest commit on main could not be read (status {code})")
            else:
                found.append(
                    f"the service runs version {version}, the newest commit on main is {newest[:7]}"
                )
            break
        sleep(30)
        status, version = ready()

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
