"""A broken file is reported by name and line, without quoting its content."""

import io

import pytest

from blastradius.cli import run
from blastradius.parser import parse_directory
from blastradius.parser.terraform_parser import TerraformSyntaxError
from blastradius.server.analysis import BrokenFileError, analyze_input
from blastradius.server.failures import failure_code, failure_location, syntax_failure
from blastradius.server.schemas import AnalysisInput

GOOD = 'resource "aws_s3_bucket" "a" {\n}\n'
BROKEN = 'resource "aws_s3_bucket" "a" {\n  bucket = = "top-secret-name"\n}\n'


@pytest.mark.parametrize("text, line", [
    (BROKEN, 2), ('resource "aws_s3_bucket" "a" {\n  bucket = "x"\n', 3), ('resource "a" {', 1),
], ids=["double-equals", "missing-brace", "one-line"])
def test_parser_names_the_file_and_line(tmp_path, text, line):
    (tmp_path / "network.tf").write_text(text, encoding="utf-8")
    with pytest.raises(TerraformSyntaxError) as error:
        parse_directory(tmp_path)
    assert error.value.filename == "network.tf" and abs(error.value.line - line) <= 1
    assert "top-secret-name" not in str(error.value)


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_server_reports_which_snapshot_is_broken(tmp_path, side):
    files = {"baseline": {"main.tf": GOOD}, "candidate": {"main.tf": GOOD}, side: {"main.tf": GOOD, "network.tf": BROKEN}}
    payload = AnalysisInput(project_id="p", before_files=files["baseline"], after_files=files["candidate"])
    with pytest.raises(BrokenFileError) as error:
        analyze_input(payload, tmp_path, 300)
    stored = str(error.value)
    assert failure_code(stored) == "invalid_analysis_input"
    assert failure_location(stored) == {"snapshot": side, "line": 2, "file": "network.tf", "reason": ""}


def test_stored_failure_fits_the_database_column():
    assert len(syntax_failure("candidate", "n" * 100 + ".tf", 1_048_576, "open")) <= 100


@pytest.mark.parametrize("error", [None, "", "server_restarted", "a|b|c|d", "a|b"])
def test_plain_codes_have_no_location(error):
    assert failure_location(error) is None
    assert failure_code(error) == (error.split("|")[0] if error else error)


def test_cli_names_the_file_and_line(tmp_path):
    for name, text in (("before", GOOD), ("after", BROKEN)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
    out = io.StringIO()
    assert run(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")], out) == 2
    assert "main.tf has a syntax error near line 2" in out.getvalue()


@pytest.mark.parametrize("text, line, reason", [
    ('resource "aws_s3_bucket" "a"\n  bucket = "x"\n}\n', 1, "open"),
    (GOOD + '\nresource "aws_s3_bucket" "b"  # note\n\n  bucket = "x"\n}\n', 4, "open"),
    ('variable "x"\n  default = 1\n}\n', 1, "open"),
    ('resource "aws_s3_bucket" "a" {\n  bucket = "x"\n', 2, "end"),
    (BROKEN, 2, ""),
], ids=["no-brace", "comment-and-gap", "variable", "unclosed", "other"])
def test_common_mistakes_are_explained_at_the_right_line(tmp_path, text, line, reason):
    (tmp_path / "main.tf").write_text(text, encoding="utf-8")
    with pytest.raises(TerraformSyntaxError) as error:
        parse_directory(tmp_path)
    assert (error.value.line, error.value.reason) == (line, reason)


def test_locations_saved_before_reasons_existed_are_still_read():
    assert failure_location("invalid_analysis_input|baseline|7|main.tf") == {
        "snapshot": "baseline", "line": 7, "file": "main.tf", "reason": ""}
