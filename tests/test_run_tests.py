"""The parallel runner must not hide a failing, broken or empty test file."""

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_tests.py"
GOOD = "def test_one():\n    assert True\n"


def run(folder, **files):
    for name, text in files.items():
        (folder / f"test_{name}.py").write_text(text, encoding="utf-8")
    done = subprocess.run([sys.executable, str(SCRIPT), str(folder)], capture_output=True, encoding="utf-8")
    return done.returncode, done.stdout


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


def test_a_folder_without_tests_fails(tmp_path):
    assert run(tmp_path)[0] == 1
