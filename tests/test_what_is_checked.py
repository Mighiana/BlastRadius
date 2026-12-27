"""Every line in a list or table of `docs/what-is-checked.md` is held by an example here or by a named test."""

from __future__ import annotations

import io
import json
import os
import re
import socket
import subprocess
from pathlib import Path

import pytest

from blastradius.cli import run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.policy import load_policy_data
from blastradius.security.decision import Decision, decide
from tests.conftest import ROOT

PAGE = ROOT / "docs/what-is-checked.md"
SERVER = 'resource "aws_instance" "web" {\n  instance_type = "t3.micro"\n}\n'
GROUP = 'resource "aws_security_group" "desk" {}\n'
OPEN = '''resource "aws_security_group" "desk" {
  ingress {
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
'''
DATABASE = 'resource "aws_db_instance" "ledger" {\n  publicly_accessible = false\n  deletion_protection = true\n}\n'
PUBLIC = DATABASE.replace("publicly_accessible = false", "publicly_accessible = true")
BUCKET = 'resource "aws_s3_bucket" "site" { bucket = "site" }\n'
EVERYONE = '''resource "aws_s3_bucket_policy" "site" {
  bucket = aws_s3_bucket.site.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::site/*" }]
  })
}
'''
TRUST = '''resource "aws_iam_role" "worker" {
  assume_role_policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = %s, Action = "sts:AssumeRole" }]
  })
}
'''
SERVICE = TRUST % '{ Service = "ec2.amazonaws.com" }'
ADMIN = '''resource "aws_iam_role_policy_attachment" "admin" {
  role = aws_iam_role.worker.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
'''
MODULE = 'module "network" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "5.1.0"\n  cidr = "%s"\n}\n'
FUNCTION = 'resource "aws_lambda_function" "job" {\n  function_name = "job"\n  filename = "job.zip"\n  source_code_hash = "%s"\n}\n'
OLD_GAP = 'resource "aws_lb" "portal" { internal = true }\n'
PORTAL = 'resource "aws_lb" "portal" {\n  internal = true\n  subnets = ["%s"]\n}\n'
SENSITIVE = 'resource "aws_s3_bucket" "site" {\n  bucket = "site"\n  tags = { DataClassification = "confidential" }\n}\n'
POSTGRES = OPEN.replace("22", "5432") + '''resource "aws_db_instance" "ledger" {
  port = 5432
  publicly_accessible = %s
  vpc_security_group_ids = [aws_security_group.desk.id]
}
'''
# The change, the answer, and a text that the report must give as the reason.
CHANGES: dict[str, tuple[str, str, Decision, str]] = {
    "It compares the Terraform files before the change with the files after the change.": (
        GROUP, OPEN, Decision.REVIEW, "SSH access is open to the whole internet on aws_security_group.desk"),
    "Lets everyone read a bucket that is marked as sensitive | BLOCK": (
        SENSITIVE, SENSITIVE + EVERYONE, Decision.BLOCK, "1 new path from the internet to data marked sensitive"),
    "Lets everyone read another bucket | REVIEW": (BUCKET, BUCKET + EVERYONE, Decision.REVIEW, '"newly_exposed": ["aws_s3_bucket.site"]'),
    "Lets anyone with AWS credentials assume an IAM role | BLOCK": (
        SERVICE, TRUST % '"*"', Decision.BLOCK, "aws_iam_role.worker can be assumed by anyone with AWS credentials"),
    "Opens SSH to the whole internet, without a path to sensitive data | REVIEW": (
        GROUP, OPEN, Decision.REVIEW, "SSH access is open to the whole internet on aws_security_group.desk"),
    "Makes a database publicly accessible, and its port is open to everyone | BLOCK": (
        POSTGRES % "false", POSTGRES % "true", Decision.BLOCK, "Database aws_db_instance.ledger is open to the whole internet"),
    "Makes a database publicly accessible, and no open port is known | REVIEW": (
        DATABASE, PUBLIC, Decision.REVIEW, "Database aws_db_instance.ledger is set to be publicly accessible"),
    "Gives full administrator access | REVIEW": (
        SERVICE, SERVICE + ADMIN, Decision.REVIEW, "aws_iam_role_policy_attachment.admin gives full administrator access"),
    "Switches off a protection, such as deletion protection of a database | REVIEW": (
        DATABASE, DATABASE.replace("deletion_protection = true", "deletion_protection = false"), Decision.REVIEW,
        "aws_db_instance.ledger: deletion protection is switched off"),
    "Deletes a database | REVIEW": (DATABASE + SERVER, SERVER, Decision.REVIEW, "aws_db_instance.ledger was removed"),
    "Moves a load balancer, which BlastRadius does not model, to another subnet | REVIEW": (
        PORTAL % "one", PORTAL % "two", Decision.REVIEW, "aws_lb.portal"),
    "A module from a registry is not downloaded. Most changed inputs of such a module need a person.": (
        MODULE % "10.0.0.0/16", MODULE % "10.1.0.0/16", Decision.REVIEW, "module.network"),
    "A value that is known only when Terraform runs is not guessed. A change needs a person when that value could matter for security.": (
        'variable "office" {}\n' + GROUP, 'variable "office" {}\n' + OPEN.replace('"0.0.0.0/0"', "var.office"),
        Decision.REVIEW, "INVALID_INGRESS"),
    "Many AWS resource types are not in the model. The report names them.": (SERVER, SERVER + OLD_GAP, Decision.REVIEW, "aws_lb"),
    "BlastRadius does not check what your programs do. In Terraform files, a change of only a Lambda function's code hash can be SAFE.": (
        FUNCTION % "one", FUNCTION % "two", Decision.SAFE, "PROGRAM_NOT_CHECKED"),
    "SAFE | BlastRadius found nothing in your change that needs a person under your rules. | 0": (
        SERVER, SERVER.replace("micro", "small"), Decision.SAFE, ""),
    "REVIEW | A person should look at the named places before merging. | 0, or 1 with `--fail-on-review`": (
        GROUP, OPEN, Decision.REVIEW, "aws_security_group.desk"),
    "SAFE is an answer about your change, not about the whole project. An SSH port that was already open to everyone can still be open.": (
        OPEN + SERVER, OPEN + SERVER.replace("micro", "small"), Decision.SAFE, ""),
    "With the default rules, an old part that could not be checked does not stop SAFE when your change cannot affect it. The report lists it.": (
        OLD_GAP + SERVER, OLD_GAP + SERVER.replace("micro", "small"), Decision.SAFE, "aws_lb"),
    "When your change could affect such a part, the answer is REVIEW, or BLOCK when the change also breaks a rule.": (OLD_GAP, OLD_GAP + SERVER, Decision.REVIEW, "aws_lb"),
    "REVIEW does not mean that the change is wrong. It means that BlastRadius cannot say that it is harmless.": (
        MODULE % "10.0.0.0/16", MODULE % "10.1.0.0/16", Decision.REVIEW, "module.network"),
    "The score alone does not tell you the answer. A change can keep the score 100 and still get REVIEW.": (
        MODULE % "10.0.0.0/16", MODULE % "10.1.0.0/16", Decision.REVIEW, "module.network"),
    "The size of a server changes nothing about who can reach it, so the answer is SAFE.": (
        SERVER, SERVER.replace("micro", "small"), Decision.SAFE, ""),
    "The answer is REVIEW, and the report names the database.": (
        DATABASE, PUBLIC, Decision.REVIEW, "Database aws_db_instance.ledger is set to be publicly accessible"),
    "When the security group of the database also lets everyone reach its port, the answer is BLOCK.": (
        POSTGRES % "false", POSTGRES % "true", Decision.BLOCK, "Database aws_db_instance.ledger is open to the whole internet"),
}
DEMO = (
    "Opens a new path from the internet to a bucket that is marked as sensitive | BLOCK",
    "BLOCK | The change breaks a rule and should not be merged as it is. | 1",
    "The answer is BLOCK and the command ends with exit code 1.",
)
POINTERS = {
    "It can also read a saved Terraform plan (`terraform show -json`).":
        "tests/test_what_is_checked.py::test_a_saved_plan_is_read",
    "It only reads. It never runs Terraform and never calls AWS.":
        "tests/test_what_is_checked.py::test_a_check_starts_no_program_and_opens_no_connection",
    "BlastRadius does not look at your real AWS account. It knows only what the files or the plan say.":
        "tests/test_what_is_checked.py::test_a_check_starts_no_program_and_opens_no_connection",
    "The same input always gives the same answer.": "tests/test_what_is_checked.py::test_the_same_input_gives_the_same_report",
    "A policy outside the input can still choose by a tag that you change, and BlastRadius cannot see that.":
        "tests/test_what_is_checked.py::test_a_changed_role_tag_is_safe_and_the_limit_is_written",
    "When two folders are compared, a changed script that Terraform runs needs a person. What the script itself reads or downloads is not followed.":
        "tests/test_what_is_checked.py::test_a_changed_script_needs_a_person_and_the_limit_is_written",
    "When BlastRadius cannot read the input at all, it gives no answer and the command ends with exit code 2.":
        "tests/test_what_is_checked.py::test_unreadable_input_ends_with_exit_two",
    "A score of 100 is not proof that the infrastructure is safe.":
        "tests/test_what_is_checked.py::test_a_review_can_keep_the_score_at_100",
    "[Getting started](getting-started.md): install it and run the first check.": "",
    "[Command line](cli.md): inputs, formats and exit codes.": "",
    "[Reports](reports.md) and [plain explanations](explanations.md): how to read an answer.": "",
    "[Coverage](coverage.md): the resources, the rules and the exceptions in detail.": "",
}


def flat(text: str) -> str:
    return " ".join(text.split())


def check(tmp_path: Path, before: str, after: str, *extra: str) -> tuple[int, dict]:
    for name, text in (("before", before), ("after", after)):
        (tmp_path / name).mkdir(exist_ok=True)
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
    out = io.StringIO()
    code = run(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after"), "--format", "json", *extra],
               stream=out)
    return code, json.loads(out.getvalue())


def claims() -> list[str]:
    """The lines that say something: list items and table rows, without the table heads."""
    found, code = [], False
    for line in PAGE.read_text(encoding="utf-8").splitlines():
        code ^= line.startswith("```")
        if code:
            continue
        if line.startswith("- "):
            found.append(line[2:])
        elif line.startswith("| ") and not line.startswith(("| The change", "| Answer", "|---")):
            found.append(line.strip("| "))
    return found


def test_the_page_is_short() -> None:
    assert len(PAGE.read_text(encoding="utf-8").splitlines()) <= 150


def test_every_link_leads_to_a_document() -> None:
    links = re.findall(r"\]\(([^)#]+)#?([^)]*)\)", PAGE.read_text(encoding="utf-8"))
    assert links and any(part for _, part in links)
    for link, part in links:
        heads = re.findall(r"^#+ (.+)$", (PAGE.parent / link).read_text(encoding="utf-8"), re.MULTILINE)
        assert not part or part in {re.sub(r"[^\w -]", "", head).lower().replace(" ", "-") for head in heads}


def test_every_line_that_says_something_has_a_test() -> None:
    held = {flat(quote) for quote in (*CHANGES, *DEMO, *POINTERS)}
    page = [flat(line) for line in claims()]
    assert [line for line in page if line not in held] == []
    assert [quote for quote in held if quote not in page] == []


@pytest.mark.parametrize("pointer", sorted({p for p in POINTERS.values() if p}))
def test_a_named_test_exists(pointer: str) -> None:
    file, name = pointer.split("::")
    assert f"def {name}(" in (ROOT / file).read_text(encoding="utf-8")


@pytest.mark.parametrize("quote", CHANGES, ids=range(len(CHANGES)))
def test_the_answer_on_the_page(quote: str, tmp_path: Path) -> None:
    before, after, decision, reason = CHANGES[quote]
    code, report = check(tmp_path, before, after)
    assert report["decision"] == decision.value and reason in json.dumps(report)
    assert code == (1 if decision is Decision.BLOCK else 0)


def test_a_value_that_is_not_known_is_not_called_open(tmp_path: Path) -> None:
    report = check(tmp_path, 'variable "office" {}\n' + GROUP, 'variable "office" {}\n' + OPEN.replace('"0.0.0.0/0"', "var.office"))[1]
    assert report["new_findings"] == [] and report["new_public_ingress"] == []
    assert ("INVALID_INGRESS", "aws_security_group.desk") in {(d["code"], d["resource"]) for d in report["coverage_diagnostics"]}


def test_an_old_gap_does_not_hide_a_change_that_breaks_a_rule(tmp_path: Path) -> None:
    report = check(tmp_path, OLD_GAP + SERVICE, OLD_GAP + SERVER + TRUST % '"*"')[1]
    assert report["decision"] == Decision.BLOCK.value and report["change_analysis_complete"] is False
    assert any("aws_lb" in d["message"] for d in report["coverage_diagnostics"])


def test_the_two_folders_give_what_the_function_gives(tmp_path: Path) -> None:
    for name, text in (("b", GROUP), ("a", OPEN)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
    before, after = (analyze(build_graph(parse_directory(tmp_path / name))) for name in "ba")
    diff = compare(before, after)
    assert decide(diff, load_policy_data(None)).decision.value == check(tmp_path, GROUP, OPEN)[1]["decision"] == Decision.REVIEW.value


def test_the_example_of_the_repository_is_blocked_for_a_path_to_sensitive_data() -> None:
    out = io.StringIO()
    code = run(["--before", str(ROOT / "examples/safe"), "--after", str(ROOT / "examples/vulnerable"),
                "--format", "json"], stream=out)
    report = json.loads(out.getvalue())
    assert code == 1 and report["decision"] == Decision.BLOCK.value
    assert report["new_critical_paths"]
    assert report["new_critical_paths"][0][0] == "Internet" and report["new_critical_paths"][0][-1] == "Sensitive Data"
    assert "aws_s3_bucket.customer_data" in json.dumps(report["new_critical_path_details"])


def test_review_fails_the_command_only_when_asked(tmp_path: Path) -> None:
    assert check(tmp_path, GROUP, OPEN)[0] == 0
    assert check(tmp_path, GROUP, OPEN, "--fail-on-review")[0] == 1


def test_the_report_names_the_place(tmp_path: Path) -> None:
    assert "aws_db_instance.ledger" in json.dumps(check(tmp_path, DATABASE, PUBLIC)[1]["new_findings"])
    report = check(tmp_path, OLD_GAP + SERVER, OLD_GAP + SERVER.replace("micro", "small"))[1]
    assert report["change_analysis_complete"] is True and report["analysis_complete"] is False
    assert any(d["inherited"] and "aws_lb" in d["message"] for d in report["coverage_diagnostics"])
    assert "aws_lb" in json.dumps(check(tmp_path, SERVER, SERVER + OLD_GAP)[1]["coverage_diagnostics"])


def test_safe_says_nothing_about_what_was_already_open(tmp_path: Path) -> None:
    report = check(tmp_path, OPEN + SERVER, OPEN + SERVER.replace("micro", "small"))[1]
    assert report["decision"] == Decision.SAFE.value and report["new_findings"] == []


def test_a_review_can_keep_the_score_at_100(tmp_path: Path) -> None:
    report = check(tmp_path, MODULE % "10.0.0.0/16", MODULE % "10.1.0.0/16")[1]
    assert report["decision"] == Decision.REVIEW.value
    assert report["score"]["before"] == report["score"]["after"] == 100
    assert "100 is not a security certification" in flat((ROOT / "docs/security-model.md").read_text(encoding="utf-8"))


def test_the_same_input_gives_the_same_report(tmp_path: Path) -> None:
    assert check(tmp_path, SERVICE, SERVICE + ADMIN) == check(tmp_path, SERVICE, SERVICE + ADMIN)


def test_unreadable_input_ends_with_exit_two(tmp_path: Path) -> None:
    for name in ("before", "after"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text("unfinished {", encoding="utf-8")
    out = io.StringIO()
    assert run(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")], stream=out) == 2
    assert not any(decision.value in out.getvalue() for decision in Decision)


def test_a_changed_role_tag_is_safe_and_the_limit_is_written(tmp_path: Path) -> None:
    tagged = SERVICE.replace("resource \"aws_iam_role\" \"worker\" {", "resource \"aws_iam_role\" \"worker\" {\n  tags = { team = \"%s\" }")
    assert check(tmp_path, tagged % "reports", tagged % "billing")[1]["decision"] == Decision.SAFE.value
    assert "a policy outside the input" in flat((ROOT / "docs/limitations.md").read_text(encoding="utf-8"))


def test_a_changed_script_needs_a_person_and_the_limit_is_written(tmp_path: Path) -> None:
    code = 'resource "null_resource" "setup" {\n  provisioner "local-exec" {\n    command = "./setup.sh"\n  }\n}\n'
    for name in ("before", "after"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(code, encoding="utf-8")
        (tmp_path / name / "setup.sh").write_text(f"echo {name}\n", encoding="utf-8")
    out = io.StringIO()
    run(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after"), "--format", "json"], stream=out)
    assert json.loads(out.getvalue())["decision"] == Decision.REVIEW.value
    assert "what a script itself reads, calls or downloads is not followed" in flat((ROOT / "docs/coverage.md").read_text(encoding="utf-8"))


def test_a_saved_plan_is_read() -> None:
    out = io.StringIO()
    code = run(["--plan", str(ROOT / "examples/plans/ssh_open_plan.json"), "--format", "json"], stream=out)
    report = json.loads(out.getvalue())
    assert code == 1 and report["decision"] == Decision.BLOCK.value and report["new_critical_paths"]


def test_a_check_starts_no_program_and_opens_no_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a check of two folders must only read")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(os, "system", refuse)
    assert check(tmp_path, GROUP, OPEN)[1]["decision"] == Decision.REVIEW.value
