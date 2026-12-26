"""The parallel runner must not hide a failing, broken or empty test file."""

import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_tests.py"
GOOD = "def test_one():\n    assert True\n"


def run(folder, **files):
    for name, text in files.items():
        (folder / f"test_{name}.py").write_text(text, encoding="utf-8")
    done = subprocess.run([sys.executable, str(SCRIPT), str(folder)], capture_output=True, encoding="utf-8")
    return done.returncode, done.stdout


def assert_ended(pid):
    if sys.platform == "linux":
        status = Path(f"/proc/{pid.read_text()}/status")
        assert not status.exists() or "State:\tZ" in status.read_text()   # ended, perhaps not collected yet


def test_all_files_pass(tmp_path):
    skipped = 'import pytest\npytest.skip("not here", allow_module_level=True)\n'
    code, output = run(tmp_path, good=GOOD, other=GOOD, skipped=skipped)
    assert code == 0
    assert "3 files" in output and "2 passed, 1 skipped" in output


@pytest.mark.parametrize("bad", ["def test_two():\n    assert 1 == 2\n", "import no_such_module\n", "value = 1\n"])
def test_one_bad_file_fails_the_run_and_is_named(tmp_path, bad):
    code, output = run(tmp_path, good=GOOD, bad=bad)
    assert code == 1
    assert "FAILED test_bad.py" in output and "test_good.py: 1 passed" in output


def test_a_line_written_after_the_result_does_not_matter(tmp_path):
    late = "import atexit\n" + GOOD + "atexit.register(print, 'late words')\n"
    code, output = run(tmp_path, late=late)
    assert code == 0 and "test_late.py: 1 passed" in output
    code, output = run(tmp_path, late=late.replace("assert True", "assert False"))
    assert code == 1 and "1 files" in output and "1 failed" in output


def test_a_file_that_ends_early_or_hangs_fails(tmp_path, monkeypatch):
    monkeypatch.setenv("BR_TEST_FILE_SECONDS", "6")
    code, output = run(tmp_path, good=GOOD, ends="import os\ndef test_two():\n    os._exit(0)\n",
                       hangs="import time\ndef test_three():\n    time.sleep(60)\n")
    assert code == 1
    assert "FAILED test_ends.py" in output and "FAILED test_hangs.py" in output
    assert "stopped after 6 s" in output and "test_good.py: 1 passed" in output


def test_the_other_file_name_that_pytest_knows(tmp_path):
    (tmp_path / "billing_test.py").write_text("def test_two():\n    assert False\n", encoding="utf-8")
    code, output = run(tmp_path, good=GOOD)
    assert code == 1 and "FAILED billing_test.py" in output


def test_colors_and_a_program_that_a_test_leaves_behind(tmp_path, monkeypatch):
    # Without `-s` pytest gives the program a file of its own, not the output that the runner reads.
    monkeypatch.setenv("PYTEST_ADDOPTS", "--color=yes -s")
    monkeypatch.setenv("BR_TEST_FILE_SECONDS", "6")
    started = time.monotonic()
    code, output = run(tmp_path, good=GOOD, child=(
        "import pathlib, subprocess, sys, time\ndef test_three():\n"
        "    left = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(50)'])\n"
        f"    pathlib.Path({str(tmp_path / 'pid')!r}).write_text(str(left.pid))\n    time.sleep(50)\n"))
    assert code == 1 and "test_good.py: 1 passed" in output and "stopped after 6 s" in output
    assert time.monotonic() - started < 20
    assert_ended(tmp_path / "pid")


def test_a_program_that_outlives_its_test(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTEST_ADDOPTS", "-s")
    started = time.monotonic()
    code, output = run(tmp_path, child=(
        "import pathlib, subprocess, sys\ndef test_three():\n"
        "    left = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(50)'])\n"
        f"    pathlib.Path({str(tmp_path / 'pid')!r}).write_text(str(left.pid))\n"))
    assert code == 0 and "1 passed" in output and time.monotonic() - started < 20
    assert_ended(tmp_path / "pid")


def test_a_folder_without_tests_fails(tmp_path):
    assert run(tmp_path)[0] == 1
