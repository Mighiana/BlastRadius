"""Run every test file in its own pytest process, as many at a time as there are processors.

    python scripts/run_tests.py            # all of tests/
    python scripts/run_tests.py some/dir   # all test files of another folder

The result is the same as `python -m pytest` over the folder, only sooner. Exit 1 when a file
fails, cannot be collected, or holds no test; nothing is left out without a message.
With BR_TEST_DATABASE_URL the files share one database, so they run one after the other.
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECONDS = int(os.environ.get("BR_TEST_FILE_SECONDS", "600"))   # for one file
_RESULT = re.compile(r"^(?:no tests ran|\d+ [a-z]+(?:, \d+ [a-z]+)*) in [\d.]+s\b.*$", re.MULTILINE)
_COUNT = re.compile(r"(\d+) (passed|failed|skipped|errors?|xfailed|xpassed)")


def summary_of(output: str) -> str:
    """The result line of pytest. A background thread can still write something after it."""
    lines = _RESULT.findall(output)
    return lines[-1] if lines else ""


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Also what the test started and left behind. On Windows only while the test process still runs."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True, check=False)
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)


def run(file: Path) -> tuple[Path, int, str]:
    # The output goes to a file: a program that a test leaves behind would keep a pipe open.
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as written:
        # The demo storage has one owner at a time, so each process gets its own.
        with subprocess.Popen(
            [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", "-p", "no:cacheprovider",
             "--color=no", str(file)],
            cwd=ROOT, env={**os.environ, "BLASTRADIUS_DEMO_STORAGE_ROOT": folder},
            stdout=written, stderr=subprocess.STDOUT, start_new_session=True,
        ) as process:
            try:
                code, note = process.wait(timeout=SECONDS), ""
            except subprocess.TimeoutExpired:
                code, note = 1, f"\nstopped after {SECONDS} s"
            finally:
                _stop(process)
        written.seek(0)
        output = written.read().decode("utf-8", errors="replace")
    if note:
        return file, code, output + note
    # pytest says 5 when it ran no test; that is fine only if the file skipped itself. A process
    # that ends with 0 but without a result did not finish its tests.
    counted = {word for _, word in _COUNT.findall(summary_of(output))}
    if code == 5 and "skipped" in counted:
        code = 0
    elif code == 0 and not counted:
        code = 1
    return file, code, output


def main(arguments: list[str]) -> int:
    folder = Path(arguments[0]).resolve() if arguments else ROOT / "tests"
    # The largest files first, so that a long one does not run alone at the end.
    files = sorted({*folder.rglob("test_*.py"), *folder.rglob("*_test.py")}, key=lambda file: -file.stat().st_size)
    if not files:
        print(f"No test files in {folder}")
        return 1
    started, totals, failed = time.monotonic(), dict[str, int](), list[Path]()
    # Tests that share one PostgreSQL database would disturb each other.
    workers = 1 if os.environ.get("BR_TEST_DATABASE_URL") else os.cpu_count() or 1
    with ThreadPoolExecutor(workers) as pool:
        for file, code, output in pool.map(run, files):
            summary = summary_of(output)
            for number, word in _COUNT.findall(summary):
                totals[word] = totals.get(word, 0) + int(number)
            if code:
                failed.append(file)
                print(f"\n===== {file.relative_to(folder)}: exit {code}\n{output}", flush=True)
            else:
                print(f"{file.name}: {summary}", flush=True)
    counts = ", ".join(f"{number} {word}" for word, number in sorted(totals.items()))
    print(f"\n{len(files)} files in {time.monotonic() - started:.0f} s: {counts}")
    for file in failed:
        print(f"FAILED {file.relative_to(folder)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
