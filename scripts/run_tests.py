"""Run every test file in its own pytest process, as many at a time as there are processors.

    python scripts/run_tests.py            # all of tests/
    python scripts/run_tests.py some/dir   # all test files of another folder

The result is the same as `python -m pytest` over the folder, only sooner. Exit 1 when a file
fails, cannot be collected, or holds no test; nothing is left out without a message.
With BR_TEST_DATABASE_URL the files share one database, so they run one after the other.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_COUNT = re.compile(r"(\d+) (passed|failed|skipped|errors?|xfailed|xpassed)")


def run(file: Path) -> tuple[Path, int, str]:
    with tempfile.TemporaryDirectory() as folder:
        # The demo storage has one owner at a time, so each process gets its own.
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", "-p", "no:cacheprovider", str(file)],
            cwd=ROOT, env={**os.environ, "BLASTRADIUS_DEMO_STORAGE_ROOT": folder},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
        )
    # pytest says 5 when it ran no test; that is fine only if the file skipped itself, and says so.
    skipped = done.returncode == 5 and re.search(r"\d+ skipped", done.stdout.rstrip().rpartition("\n")[2])
    return file, 0 if skipped else done.returncode, done.stdout


def main(arguments: list[str]) -> int:
    folder = Path(arguments[0]).resolve() if arguments else ROOT / "tests"
    # The largest files first, so that a long one does not run alone at the end.
    files = sorted(folder.rglob("test_*.py"), key=lambda file: -file.stat().st_size)
    if not files:
        print(f"No test files in {folder}")
        return 1
    started, totals, failed = time.monotonic(), dict[str, int](), list[Path]()
    # Tests that share one PostgreSQL database would disturb each other.
    workers = 1 if os.environ.get("BR_TEST_DATABASE_URL") else os.cpu_count() or 1
    with ThreadPoolExecutor(workers) as pool:
        for file, code, output in pool.map(run, files):
            summary = output.rstrip().rpartition("\n")[2]
            for number, word in _COUNT.findall(summary):
                totals[word] = totals.get(word, 0) + int(number)
            if code:
                failed.append(file)
                print(f"\n===== {file.name}: exit {code}\n{output}", flush=True)
            else:
                print(f"{file.name}: {summary}", flush=True)
    counts = ", ".join(f"{number} {word}" for word, number in sorted(totals.items()))
    print(f"\n{len(files)} files in {time.monotonic() - started:.0f} s: {counts}")
    for file in failed:
        print(f"FAILED {file.name}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
