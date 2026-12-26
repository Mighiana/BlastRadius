"""Everyday edits beside parts that are not read: a module with a version range, a switched policy, a new server image."""

import json

import pytest

from blastradius.report import build_pr_comment
from blastradius.security.decision import Decision, decide
from tests.test_program_versions import _files
from tests.test_variables_followed import _repo_result

CODE = "MODULE_VERSION_NOT_FIXED"
VPC = "terraform-aws-modules/vpc/aws"
BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n  tags = {\n    Name = "a"\n  }\n}\n'
TAGGED = BUCKET.replace('Name = "a"', 'Name  = "a"\n    Owner = "t"')
LOG = 'resource "aws_cloudwatch_log_group" "g" {\n  name = "x"\n}\n'


def _module(version="~> 5.0", name="vpc", more="", source=VPC):
    return f'module "{name}" {{\n  source  = "{source}"\n  version = "{version}"\n{more}}}\n'


def _answer(tmp_path, before, after):
    diff = _files(tmp_path, before, after)
    return decide(diff), diff


@pytest.mark.parametrize("after", [TAGGED, BUCKET + LOG, BUCKET], ids=["tag", "log-group", "nothing"])
def test_a_harmless_edit_beside_a_module_with_a_version_range(tmp_path, after):
    result, diff = _answer(tmp_path, _module() + BUCKET, _module() + after)
    assert result.decision is Decision.SAFE
    assert "A module without an exact version can change by itself." in result.headline
    note, = (d for d in diff.after.diagnostics if d.code == CODE)
    assert "module.vpc" in note.message and not note.blocks_analysis
    assert result.headline in build_pr_comment(diff, result).replace("\\", "").split("<details>")[0]


@pytest.mark.parametrize("version", ["5.1.0", "= 5.1.0", "5.1", "v5.1.0"])
def test_an_exact_version_needs_no_note(tmp_path, version):
    result, diff = _answer(tmp_path, _module(version) + BUCKET, _module(version) + TAGGED)
    assert result.decision is Decision.SAFE and CODE not in [d.code for d in diff.after.diagnostics]


@pytest.mark.parametrize("version, safe", [("~> 5.0", True), (">= 5.0", False)])
def test_a_module_that_a_local_module_calls(tmp_path, version, safe):
    before, after = ({"infra/main.tf": 'module "net" {\n  source = "./net"\n}\n' + text, "infra/net/main.tf": _module(version)}
                     for text in (BUCKET, TAGGED))
    result = _repo_result(tmp_path, before, after)
    assert result["decision"] == ("SAFE TO MERGE" if safe else "REVIEW REQUIRED")
    assert ("newer version of module.net.module.vpc, with" in json.dumps(result)) is safe


@pytest.mark.parametrize("before, after", [
    (_module(), _module("~> 5.1")),
    (_module(), _module(name="network")),
    (_module(), _module(source="terraform-aws-modules/iam/aws")),
    (_module(more='  cidr = "10.0.0.0/16"\n'), _module(more='  cidr = "0.0.0.0/0"\n')),
    (_module(more='  cidr = var.c\n') + 'variable "c" {\n  default = "a"\n}\n', _module(more='  cidr = var.c\n') + 'variable "c" {\n  default = "b"\n}\n'),
    (_module(more='  policies = "../docs"\n'), _module(more='  policies = "../docs"\n')),
    (_module() + 'terraform {\n  required_version = ">= 1.5"\n}\n', _module() + 'terraform {\n  required_version = ">= 1.9"\n}\n'),
], ids=["range", "name", "source", "input", "input-behind-a-variable", "folder", "terraform-version"])
def test_a_change_of_the_module_itself_needs_review(tmp_path, before, after):
    assert _answer(tmp_path, before + BUCKET, after + TAGGED)[0].decision is Decision.REVIEW


@pytest.mark.parametrize("path, old, new, safe", [
    (None, "", "", True),
    ("README.md", "a", "b", True),
    ("src/app.py", "print(1)", "print(2)", True),
    (".github/workflows/deploy.yml", "run: terraform init", "run: terraform init -upgrade", False),
    ("deploy.sh", "terraform init", "rm -r .terraform; terraform init", False),
    ("Makefile", "init:\n\t./tf.sh init", "init:\n\t./tf.sh init -upgrade", False),
    ("atlantis.yaml", "version: 3", "version: 3\nworkflows: {}", False),
    (".terraform-version", "1.5.0", "1.9.0", False),
    (".github/workflows/test.yml", "run: pip install x", "run: pip install --upgrade x", True),
    ("infra/.terraform/modules/vpc/main.tf", "# a", "# b", False),
    ("infra/policy.json", "{}", '{"a": 1}', False),
], ids=["alone", "readme", "code", "workflow", "script", "makefile", "atlantis", "terraform-version", "another-upgrade", "copied-module", "file-beside-it"])
@pytest.mark.parametrize("version", ["~> 5.0", ">= 5.1, < 6.0"])
def test_what_else_the_change_touches(tmp_path, path, old, new, safe, version):
    before, after = ({"infra/main.tf": _module(version) + text} for text in (BUCKET, TAGGED))
    if path:
        before[path], after[path] = old, new
    result = _repo_result(tmp_path, before, after)
    assert result["decision"] == ("SAFE TO MERGE" if safe else "REVIEW REQUIRED")
    assert (CODE in json.dumps(result)) is safe


POLICY = '''variable "with_policy" {
  default = false
}
variable "k" {
  default = "x"
}
resource "aws_s3_bucket_policy" "p" {
  count  = var.with_policy ? 1 : 0
  bucket = aws_s3_bucket.b.id
  policy = data.aws_iam_policy_document.d.json
}
data "aws_iam_policy_document" "d" {
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["${aws_s3_bucket.b.arn}/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}
'''


def test_a_tag_beside_a_policy_that_is_switched_by_a_count(tmp_path):
    assert _answer(tmp_path, POLICY + BUCKET, POLICY + TAGGED)[0].decision is Decision.SAFE


DOCUMENT = 'data "aws_iam_policy_document" "d" {\n'


@pytest.mark.parametrize("old, new", [
    ("aws:SecureTransport", "s3:ExistingObjectTag/Owner"),
    ('"aws:SecureTransport"', "var.k"),
    ("aws:SecureTransport", "aws:${var.k}/Owner"),
    (DOCUMENT, DOCUMENT + "  source_policy_documents = [var.k]\n"),
    (DOCUMENT, DOCUMENT + '  dynamic "statement" {\n    for_each = var.k\n    content {\n      actions = ["*"]\n    }\n  }\n'),
    ("    condition {", '    dynamic "condition" {\n      for_each = var.k\n      content {\n        test = "Bool"\n      }\n    }\n    condition {'),
    ("data.aws_iam_policy_document.d.json", "var.k"),
    ("data.aws_iam_policy_document.d.json", 'file("policy.json")'),
], ids=["tag", "key-from-a-variable", "part-of-a-key", "other-documents", "statements", "conditions", "variable", "file"])
def test_a_policy_that_can_choose_by_tag_or_is_not_seen(tmp_path, old, new):
    assert old in POLICY
    text = POLICY.replace(old, new)
    assert _answer(tmp_path, text + BUCKET, text + TAGGED)[0].decision is Decision.REVIEW


def _template(image, kind="aws_launch_template", more=""):
    return f'resource "{kind}" "l" {{\n  image_id      = {image}\n  instance_type = "t3.micro"\n}}\n{more}'


VARIABLE = 'variable "ami" {\n  default = "ami-0%d"\n}\n'
FOUND = 'data "aws_ami" "x" {\n  owners = ["%s"]\n}\n'


@pytest.mark.parametrize("before, after, safe", [
    (_template('"ami-01"'), _template('"ami-02"'), True),
    (_template('"ami-01"', "aws_launch_configuration"), _template('"ami-02"', "aws_launch_configuration"), True),
    (_template("var.ami", more=VARIABLE % 1), _template("var.ami", more=VARIABLE % 2), True),
    (_template('"ami-01"'), _template("data.aws_ami.x.id", more=FOUND % "self"), False),
    (_template("data.aws_ami.x.id", more=FOUND % "self"), _template("data.aws_ami.x.id", more=FOUND % "*"), False),
], ids=["template", "configuration", "variable", "looked-up", "another-owner"])
def test_a_new_image_for_new_servers(tmp_path, before, after, safe):
    result, _ = _answer(tmp_path, _module("5.1.0") + before, _module("5.1.0") + after)
    assert result.decision is (Decision.SAFE if safe else Decision.REVIEW)
    assert ("What the new program does is not checked." in result.headline) is safe


@pytest.mark.parametrize("old, new, safe", [
    ("", "  enable_deletion_protection = true\n", True),
    ("  enable_deletion_protection = false\n", "  enable_deletion_protection = true\n", True),
    ("  enable_deletion_protection = true\n", "", False),
    ("  enable_deletion_protection = true\n", "  enable_deletion_protection = false\n", False),
    ("", "  enable_deletion_protection = var.on\n", False),
])
def test_a_load_balancer_that_cannot_be_deleted_by_mistake(tmp_path, old, new, safe):
    text = 'resource "aws_lb" "l" {\n  internal = true\n%s}\n'
    assert _answer(tmp_path, text % old, text % new)[0].decision is (Decision.SAFE if safe else Decision.REVIEW)
