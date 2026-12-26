"""Harmless edits that needed a review for no reason, and similar edits that still need one."""

from pathlib import Path

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.terraform_parser import parse_directory
from blastradius.security.decision import Decision, decide

ROOT = Path(__file__).resolve().parents[1]
SAFE_TF = (ROOT / "examples" / "safe" / "main.tf").read_text(encoding="utf-8")
NAME = 'Name = "web-server"'
LB = '\nresource "aws_lb" "front" {\n  name = "front"\n}\n'


def _answer(tmp_path: Path, before: str, after: str, same_files: object = True) -> Decision:
    sides = []
    for side, text in (("before", before), ("after", after)):
        folder = tmp_path / side
        folder.mkdir()
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), side))
    return decide(compare(*sides, same_files=same_files)).decision


def _retag(text: str, value: str = '"web-2"') -> str:
    return text.replace(NAME, f"Name = {value}")


def _policy(condition_key: str = "", actions: str = '"s3:GetObject"', resource: str = '"${aws_s3_bucket.missing.arn}/*"') -> str:
    condition = (f'    condition {{\n      test     = "StringEquals"\n      variable = "{condition_key}"\n'
                 '      values   = ["a"]\n    }\n') if condition_key else ""
    return (f'\ndata "aws_iam_policy_document" "d" {{\n  statement {{\n    actions   = [{actions}]\n'
            f'    resources = [{resource}]\n{condition}  }}\n}}\n'
            'resource "aws_iam_policy" "p" {\n  name   = "p"\n  policy = data.aws_iam_policy_document.d.json\n}\n')


def _instances(selector: str) -> str:
    return f'\ndata "aws_instances" "found" {{\n  {selector}\n}}\n'


MODULE = '\nmodule "m" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
LOGS = '\nresource "aws_cloudwatch_log_group" "g" {\n  name              = "g"\n  retention_in_days = %s\n}\n'
TABLE = ('\nresource "aws_dynamodb_table" "t" {\n  name         = "t"\n  billing_mode = "PAY_PER_REQUEST"\n  hash_key     = "id"\n'
         '  attribute {\n    name = "id"\n    type = "S"\n  }\n%s}\n')
HOPS = '\n  metadata_options {\n    http_put_response_hop_limit = %s\n  }\n'


def _instance(text: str, inside: str) -> str:
    start = 'resource "aws_instance" "web_server" {'
    return text.replace(start, start + inside)


# Reader of tags | the changed key is another one -> SAFE
TAG_SAFE = {
    "data-source-other-key": _instances('instance_tags = {\n    Team = "a"\n  }'),
    "filter-other-key": _instances('filter {\n    name   = "tag:Team"\n    values = ["a"]\n  }'),
    "condition-other-key": _policy("aws:ResourceTag/Team"),
    "request-tag-other-key": _policy("aws:RequestTag/Team"),
    "write-permission": _policy(actions='"ec2:CreateTags", "ec2:DeleteTags"', resource='"*"'),
    "a-word-with-the-letters": '\nresource "aws_sqs_queue" "q" {\n  name = "stage-queue"\n}\n',
    "tags-of-an-unchanged-resource": '\nresource "aws_sqs_queue" "q" {\n  name = "q"\n  tags = { Team = "a" }\n}\n'
                                     'output "team" {\n  value = aws_sqs_queue.q.tags["Team"]\n}\n',
    "other-key-of-the-same-resource": 'output "team" {\n  value = aws_instance.web_server.tags["Team"]\n}\n',
}
# The changed key, a key that is not known, or a reader of all keys -> REVIEW
TAG_REVIEW = {
    "data-source-same-key": _instances('instance_tags = {\n    Name = "web-server"\n  }'),
    "data-source-from-variable": _instances("instance_tags = var.wanted") + 'variable "wanted" {\n  type = map(string)\n}\n',
    "filter-same-key": _instances('filter {\n    name   = "tag:Name"\n    values = ["web-server"]\n  }'),
    "filter-any-key": _instances('filter {\n    name   = "tag-key"\n    values = ["Name"]\n  }'),
    "condition-same-key": _policy("aws:ResourceTag/Name"),
    "condition-same-key-lower-case": _policy("aws:resourcetag/name"),
    "condition-all-keys": _policy("aws:TagKeys"),
    "condition-key-from-a-variable": _policy("aws:ResourceTag/${var.k}") + 'variable "k" {\n  default = "Team"\n}\n',
    "read-permission": _policy(actions='"tag:GetResources"', resource='"*"'),
    "same-key-of-the-resource": 'output "name" {\n  value = aws_instance.web_server.tags["Name"]\n}\n',
    "all-tags-of-the-resource": 'output "all" {\n  value = aws_instance.web_server.tags\n}\n',
    "tags-of-a-data-source": 'output "all" {\n  value = data.aws_instance.x.tags\n}\ndata "aws_instance" "x" {\n  instance_id = "i-1"\n}\n',
    "unversioned-module": MODULE,
}


@pytest.mark.parametrize("name", sorted(TAG_SAFE))
def test_a_reader_of_another_tag_key_does_not_matter(tmp_path, name):
    extra = TAG_SAFE[name] + LB
    assert _answer(tmp_path, SAFE_TF + extra, _retag(SAFE_TF) + extra) is Decision.SAFE


@pytest.mark.parametrize("name", sorted(TAG_REVIEW))
def test_a_reader_of_the_changed_or_an_unknown_tag_key_needs_review(tmp_path, name):
    extra = TAG_REVIEW[name] + LB
    assert _answer(tmp_path, SAFE_TF + extra, _retag(SAFE_TF) + extra) is Decision.REVIEW


def test_a_new_key_that_is_not_known_needs_review_beside_any_reader(tmp_path):
    extra = TAG_SAFE["condition-other-key"] + LB + 'variable "k" {\n  default = "Team"\n}\n'
    after = SAFE_TF.replace(NAME, NAME + "\n    (var.k) = \"a\"")
    assert _answer(tmp_path, SAFE_TF + extra, after + extra) is Decision.REVIEW


@pytest.mark.parametrize("change, expected", [
    ("", Decision.SAFE), ("other-key", Decision.SAFE), ("same-key", Decision.REVIEW), ("policy-from-a-variable", Decision.REVIEW)])
def test_a_policy_gap_beside_a_tag_change(tmp_path, change, expected):
    """The policy names a bucket that is not in the files. A tag can only matter in a condition on its key."""
    extra = {"": _policy(), "other-key": _policy("aws:ResourceTag/Team"), "same-key": _policy("aws:ResourceTag/Name"),
             "policy-from-a-variable": _policy(resource='"${var.bucket}/*"') + 'variable "bucket" {}\n'}[change]
    assert _answer(tmp_path, SAFE_TF + extra, _retag(SAFE_TF) + extra) is expected


SETTING_CASES = {
    # Changed in place, nothing reads them.
    "kms-description": ('resource "aws_kms_key" "k" {\n  description = "a"\n}\n', 'resource "aws_kms_key" "k" {\n  description = "b"\n}\n',
                        Decision.SAFE),
    "role-description": ('resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = "{}"\n  description = "a"\n}\n',
                         'resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = "{}"\n  description = "b"\n}\n', Decision.SAFE),
    "kms-description-and-rotation-off": (
        'resource "aws_kms_key" "k" {\n  description = "a"\n  enable_key_rotation = true\n}\n',
        'resource "aws_kms_key" "k" {\n  description = "b"\n  enable_key_rotation = false\n}\n', Decision.REVIEW),
    "role-description-and-trust": (
        'resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = "{}"\n  description = "a"\n}\n',
        'resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = var.trust\n  description = "b"\n}\nvariable "trust" {}\n',
        Decision.REVIEW),
    # The older names of the load balancer types.
    "alb-idle-timeout": ('resource "aws_alb" "a" {\n  name = "a"\n  internal = true\n  idle_timeout = 60\n}\n',
                         'resource "aws_alb" "a" {\n  name = "a"\n  internal = true\n  idle_timeout = 90\n}\n', Decision.SAFE),
    "alb-idle-timeout-from-a-variable": ('resource "aws_alb" "a" {\n  name = "a"\n  internal = true\n  idle_timeout = 60\n}\n',
                                         'resource "aws_alb" "a" {\n  name = "a"\n  internal = true\n  idle_timeout = var.t\n}\n'
                                         'variable "t" {}\n', Decision.REVIEW),
    "alb-made-public": ('resource "aws_alb" "a" {\n  name = "a"\n  internal = true\n}\n',
                        'resource "aws_alb" "a" {\n  name = "a"\n  internal = false\n}\n', Decision.REVIEW),
    # Numbers that a file writes as text, and defaults.
    "retention-as-text": (LOGS % '"7"', LOGS % '"30"', Decision.SAFE),
    "shorter-retention-as-text": (LOGS % '"30"', LOGS % '"7"', Decision.REVIEW),
    "retention-not-a-number": (LOGS % '"7"', LOGS % '"30d"', Decision.REVIEW),
    "retention-from-a-local": (LOGS % "local.days" + 'locals {\n  days = 7\n}\n', LOGS % "local.days" + 'locals {\n  days = 30\n}\n',
                               Decision.SAFE),
    "shorter-retention-from-a-local": (LOGS % "local.days" + 'locals {\n  days = 30\n}\n',
                                       LOGS % "local.days" + 'locals {\n  days = 7\n}\n', Decision.REVIEW),
    "retention-default-as-text": (LOGS % "var.days" + 'variable "days" {\n  default = "7"\n}\n',
                                  LOGS % "var.days" + 'variable "days" {\n  default = "30"\n}\n', Decision.SAFE),
    "variable-with-the-name-of-the-setting": (
        LOGS % 7 + 'variable "retention_in_days" {\n  default = 7\n}\noutput "days" {\n  value = var.retention_in_days\n}\n',
        LOGS % 30 + 'variable "retention_in_days" {\n  default = 7\n}\noutput "days" {\n  value = var.retention_in_days\n}\n',
        Decision.SAFE),
    "a-reader-of-the-setting": (LOGS % 7 + 'output "days" {\n  value = aws_cloudwatch_log_group.g.retention_in_days\n}\n',
                                LOGS % 30 + 'output "days" {\n  value = aws_cloudwatch_log_group.g.retention_in_days\n}\n',
                                Decision.REVIEW),
    # A new table that is empty and private.
    "new-table": ("", TABLE % "", Decision.SAFE),
    "new-table-with-a-stream": ("", TABLE % '  stream_enabled   = true\n  stream_view_type = "NEW_IMAGE"\n', Decision.REVIEW),
    "new-table-from-a-backup": ("", TABLE % '  restore_source_name = "old"\n', Decision.REVIEW),
    "new-table-with-a-copy": ("", TABLE % '  replica {\n    region_name = "eu-west-1"\n  }\n', Decision.REVIEW),
    "new-table-with-a-policy": ("", TABLE % "" + 'resource "aws_dynamodb_resource_policy" "p" {\n  resource_arn = aws_dynamodb_table.t.arn\n'
                                '  policy = "{}"\n}\n', Decision.REVIEW),
    "new-table-with-count": ("", TABLE.replace('  name ', '  count = var.n\n  name ') % "" + 'variable "n" {}\n', Decision.REVIEW),
    "table-removed": (TABLE % "", "", Decision.REVIEW),
}


@pytest.mark.parametrize("name", sorted(SETTING_CASES))
def test_settings(tmp_path, name):
    before, after, expected = SETTING_CASES[name]
    assert _answer(tmp_path, SAFE_TF + LB + before, SAFE_TF + LB + after) is expected


@pytest.mark.parametrize("before, after, same_files, expected", [
    (LOGS % 7, LOGS % 30, True, Decision.SAFE),
    (LOGS % 7, LOGS % 30, None, Decision.REVIEW),              # a file can differ
    (LOGS % 7, LOGS % 30, False, Decision.REVIEW),
    ("", "", None, Decision.REVIEW),
    (LOGS % 7, LOGS % 7 + 'resource "aws_sqs_queue" "q" {\n  name = "q"\n  tags = { A = "a" }\n}\n', True, Decision.REVIEW),
])
def test_a_module_without_a_version(tmp_path, before, after, same_files, expected):
    """It can load a new major version at any time. A change that cannot reach it does not change that."""
    assert _answer(tmp_path, SAFE_TF + MODULE + before, SAFE_TF + MODULE + after, same_files) is expected


def test_a_module_without_a_version_that_gets_the_change(tmp_path):
    call = MODULE.replace("aws\"\n", "aws\"\n  name = aws_cloudwatch_log_group.g.retention_in_days\n")
    assert _answer(tmp_path, SAFE_TF + call + LOGS % 7, SAFE_TF + call + LOGS % 30) is Decision.REVIEW


@pytest.mark.parametrize("before, after, expected", [
    ("", HOPS % 5, Decision.REVIEW), (HOPS % 1, HOPS % 5, Decision.REVIEW), (HOPS % 1, HOPS % '"2"', Decision.REVIEW),
    (HOPS % 1, HOPS % "var.hops", Decision.REVIEW), (HOPS % 5, HOPS % 1, Decision.REVIEW), (HOPS % 5, HOPS % 2, Decision.SAFE),
    (HOPS % 2, HOPS % 2, Decision.SAFE),
])
def test_the_hop_limit_of_the_instance_metadata(tmp_path, before, after, expected):
    """More hops let a container on the server reach the credentials of its role."""
    extra = 'variable "hops" {}\n'
    assert _answer(tmp_path, _instance(SAFE_TF, before) + extra, _instance(SAFE_TF, after) + extra) is expected


OWN = '\nresource "aws_instance" "w" {\n  ami           = "ami-12345678"\n  instance_type = "t3.micro"\n  tags = %s\n}\n'
TAGS_VAR = 'variable "tags" {\n  type    = map(string)\n  default = {}\n}\n'
ATTACH = ('\nresource "aws_iam_role_policy_attachment" "x" {\n  role       = aws_iam_role.app.name\n'
          '  policy_arn = aws_instance.w.tags["Team"] == "b" ? "arn:aws:iam::aws:policy/AdministratorAccess"'
          ' : "arn:aws:iam::aws:policy/ReadOnlyAccess"\n}\n')
ROLE = 'resource "aws_iam_role" "app" {'
PROVIDER = 'provider "aws" {'


def _condition(key: str, value: str) -> str:
    return _policy().replace('"s3:GetObject"]', '"s3:GetObject"]').replace(
        '  }\n}\nresource "aws_iam_policy"',
        f'    condition {{\n      test     = "StringEquals"\n      variable = "{key}"\n      values   = ["{value}"]\n    }}\n'
        '  }\n}\nresource "aws_iam_policy"')


@pytest.mark.parametrize("name", ["copied-into-tags", "copied-into-default-tags", "merge-order", "layer-order",
                                  "chosen-by-tag-with-a-gap", "chosen-by-tag"])
def test_a_tag_that_something_else_uses_needs_review(tmp_path, name):
    """The tag reaches a policy condition through a copy, a later layer of `merge`, or a choice in an expression."""
    if name == "copied-into-tags":
        text = SAFE_TF.replace(ROLE, ROLE + '\n  tags = { Team = aws_instance.web_server.tags["Name"] }') + _condition(
            "aws:PrincipalTag/Team", "new") + LB
        before, after = text.replace(NAME, 'Name = "old"'), text.replace(NAME, 'Name = "new"')
    elif name == "copied-into-default-tags":
        text = SAFE_TF.replace(PROVIDER, PROVIDER + '\n  default_tags {\n    tags = { Team = aws_instance.web_server.tags["Name"] }\n  }'
                               ) + _condition("aws:ResourceTag/Team", "new") + LB
        before, after = text.replace(NAME, 'Name = "old"'), text.replace(NAME, 'Name = "new"')
    elif name in ("merge-order", "layer-order"):
        layers = (('merge({ Name = "a" }, { Name = "b" })', 'merge({ Name = "b" }, { Name = "a" })') if name == "merge-order"
                  else ('merge(var.tags, { Name = "a" })', 'merge({ Name = "a" }, var.tags)'))
        extra = TAGS_VAR + _condition("aws:ResourceTag/Name", "a") + LB
        before, after = (SAFE_TF + OWN % side + extra for side in layers)
    else:
        extra = ATTACH + (LB if name == "chosen-by-tag-with-a-gap" else "")
        before, after = (SAFE_TF + OWN % f'{{ Team = "{team}" }}' + extra for team in "ab")
    assert _answer(tmp_path, before, after) is Decision.REVIEW


@pytest.mark.parametrize("before, after", [
    ('{\n    Name = "a"\n    Team = "b"\n  }', '{\n    Team = "b"\n    Name = "a"\n  }'),
    ('merge(var.tags, { Name = "a", Team = "x" })', 'merge(var.tags, { Name = "a", Team = "y" })'),
    ('merge({ Name = "a" }, { Team = "x" })', 'merge({ Team = "x" }, { Name = "a" })'),
])
def test_tags_whose_read_key_keeps_its_value(tmp_path, before, after):
    extra = TAGS_VAR + _condition("aws:ResourceTag/Name", "a") + LB
    assert _answer(tmp_path, SAFE_TF + OWN % before + extra, SAFE_TF + OWN % after + extra) is Decision.SAFE


_GROUP = ('resource "aws_security_group" "adm" {\n  %s\n  vpc_id = %s\n  ingress {\n    from_port = 22\n    to_port = 22\n'
          '    protocol = "tcp"\n    cidr_blocks = ["%s"]\n    description = "%s"\n  }\n}\n')


def _group_notes(tmp_path: Path, before: str, after: str) -> tuple[Decision, list[str]]:
    sides = []
    for side, text in (("before", before), ("after", after)):
        folder = tmp_path / side
        folder.mkdir()
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), side))
    diff = compare(*sides, same_files=True)
    return decide(diff).decision, [d.message for d in diff.after.diagnostics if d.code == "GROUP_REPLACED" and not d.blocks_analysis]


@pytest.mark.parametrize(("before", "after", "setting", "expected"), [
    (('name = "adm"\n  description = "a"', '"vpc-1"', "10.0.0.0/8", "r"), ('name = "adm"\n  description = "b"', '"vpc-1"', "10.0.0.0/8", "r"),
     "description", Decision.SAFE),
    (('name = "adm"', '"vpc-1"', "10.0.0.0/8", "r"), ('name = "ops"', '"vpc-1"', "10.0.0.0/8", "r"), "name", Decision.SAFE),
    (('name_prefix = "a-"', '"vpc-1"', "10.0.0.0/8", "r"), ('name_prefix = "b-"', '"vpc-1"', "10.0.0.0/8", "r"), "name_prefix", Decision.SAFE),
    (('name = "adm"', '"vpc-1"', "10.0.0.0/8", "r"), ('name = "adm"', '"vpc-2"', "10.0.0.0/8", "r"), "vpc_id", Decision.SAFE),
    (('name = "adm"\n  description = "a"', '"vpc-1"', "10.0.0.0/8", "r"), ('name = "adm"\n  description = "b"', '"vpc-1"', "0.0.0.0/0", "r"),
     "description", Decision.REVIEW),
    (('name = "adm"', '"vpc-1"', "10.0.0.0/8", "r"), ('name = "adm"\n  description = "Managed by Terraform"', '"vpc-1"', "10.0.0.0/8", "r"),
     None, Decision.SAFE),
    (('name = "adm"', '"vpc-1"', "10.0.0.0/8", "r"), ('name = "adm"', '"vpc-1"', "10.0.0.0/8", "s"), None, Decision.SAFE),
], ids=["description", "name", "name-prefix", "vpc", "description-and-open", "default-description", "rule-description"])
def test_a_replaced_security_group_gets_a_note(tmp_path, before, after, setting, expected):
    decision, notes = _group_notes(tmp_path, _GROUP % before, _GROUP % after)
    assert decision is expected
    assert notes == ([f"aws_security_group.adm is replaced because its {setting} changed. "
                      "Deleting the old group fails or waits while servers still use it."] if setting else [])
