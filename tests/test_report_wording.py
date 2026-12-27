"""What a report says: the danger by its name, and nothing that did not happen."""

import io
import json
import subprocess

import pytest

from blastradius.cli import run

MODULE = """resource "aws_security_group" "this" {
  name = "x"
}
resource "aws_sqs_queue" "q" {
  name = "q"
  lifecycle {
    prevent_destroy = true
  }
}
output "id" {
  value = aws_security_group.this.id
}
"""
CALL = 'module "sg" {\n  source = "%s"\n}\n'
UNREAD = 'resource "aws_iam_user_policy" "p" {\n  user   = "u"\n  policy = var.p\n}\n'
FAR = 'module "far" {\n  source  = "acme/thing/aws"\n  version = "1.0.0"\n%s}\n'
RULE = """resource "aws_security_group_rule" "r" {
  security_group_id = %s
  type              = "ingress"
  protocol          = "tcp"
  from_port         = %d
  to_port           = %d
  cidr_blocks       = ["0.0.0.0/0"]
}
"""


def _report(tmp_path, before, after, form="json"):
    for side, files in (("a", before), ("b", after)):
        for name, text in files.items():
            path = tmp_path / side / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    def said(form):
        out = io.StringIO()
        run(["--before", str(tmp_path / "a"), "--after", str(tmp_path / "b"), "--format", form], out)
        return out.getvalue()
    if form == "pr":
        return said(form)
    result = json.loads(said(form))
    return result if form == "sarif" else {**result, "headline": said("pr").splitlines()[4]}


def test_a_module_that_can_no_longer_be_read_is_not_called_removed(tmp_path):
    root = CALL % "./m"
    result = _report(tmp_path, {"main.tf": root, "m/main.tf": MODULE},
                     {"main.tf": root + RULE % ("module.sg.no_such_output", 443, 443), "m/main.tf": MODULE})
    assert result["decision"] == "REVIEW REQUIRED"
    assert "removed" not in result["headline"] and "prevent_destroy" not in result["headline"]
    assert "module.sg: what is in this module can no longer be compared: the module is used as a whole, or an output of it is not found" in result["headline"]
    assert not result["new_findings"]


def test_a_module_that_is_really_gone_is_still_named(tmp_path):
    result = _report(tmp_path, {"main.tf": UNREAD + CALL % "./m", "m/main.tf": MODULE}, {"main.tf": UNREAD, "m/main.tf": MODULE})
    assert result["decision"] == "REVIEW REQUIRED" and "module.sg.aws_sqs_queue.q was removed" in result["headline"]


def test_only_names_are_listed_as_not_checked(tmp_path):
    before = UNREAD + FAR % "" + 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n'
    after = before + 'variable "x" {\n  default = 1\n}\n'
    result = _report(tmp_path, {"main.tf": before}, {"main.tf": after})
    assert result["decision"] == "SAFE TO MERGE"
    assert result["headline"].endswith("not checked: aws_iam_user_policy, module.far.")
    sarif = _report(tmp_path, {}, {}, "sarif")
    assert {entry["level"] for entry in sarif["runs"][0]["results"]} == {"note"}   # GitHub shows a warning as an alert


@pytest.mark.parametrize("port, says", [
    (2049, "Sensitive port 2049 is open to the internet on aws_security_group_rule.r."),
    (7777, "aws_security_group.g opens port 7777/tcp to the whole internet (0.0.0.0/0)."),
    (443, "Look at one place before merging (network): aws_security_group_rule.r: is new."),
])
def test_an_open_port_is_named_although_something_else_is_not_read(tmp_path, port, says):
    before = UNREAD + 'resource "aws_security_group" "g" {\n  name = "g"\n}\n'
    result = _report(tmp_path, {"main.tf": before}, {"main.tf": before + RULE % ("aws_security_group.g.id", port, port)})
    assert result["decision"] == "REVIEW REQUIRED" and result["headline"].startswith(says)


def test_the_whole_internet_in_the_input_of_a_module_that_is_not_read(tmp_path):
    rules = '  rules = [{ port = 5432, cidr = "%s" }]\n'
    result = _report(tmp_path, {"main.tf": FAR % rules % "10.0.0.0/8"}, {"main.tf": FAR % rules % "0.0.0.0/0"})
    assert "module.far: rules now holds 0.0.0.0/0, the whole internet" in result["headline"]


def test_a_public_bucket_gets_advice_although_something_else_is_not_read(tmp_path):
    before = UNREAD + 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
    after = before + 'resource "aws_s3_bucket_acl" "a" {\n  bucket = aws_s3_bucket.b.id\n  acl    = "public-read"\n}\n'
    text = _report(tmp_path, {"main.tf": before}, {"main.tf": after}, "pr")
    assert "Remove public bucket access before merging. Also review the unchecked items below." in text


def test_a_module_above_the_folder_is_named_by_its_own_path(tmp_path):
    def git(*words):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *words], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "live").mkdir()
    (tmp_path / "modules" / "m").mkdir(parents=True)
    (tmp_path / "live" / "main.tf").write_text(CALL % "../modules/m", encoding="utf-8")
    git("init", "-q", "-b", "main")
    for text in (MODULE, MODULE.replace('"q"\n', '"other"\n') + 'resource "aws_sqs_queue" "z" {\n  name = "z"\n}\n'):
        (tmp_path / "modules" / "m" / "main.tf").write_text(text, encoding="utf-8")
        git("add", "-A")
        git("commit", "-q", "-m", "x")
    out = io.StringIO()
    run(["--repo", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live", "--format", "pr"], out)
    assert "../modules/m/main.tf: 1 line removed, 4 lines added" in out.getvalue()
    assert ".blastradius-above" not in out.getvalue()
