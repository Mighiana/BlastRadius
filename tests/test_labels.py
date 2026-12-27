"""Names and texts that only people read ask nothing. Everything around them still does."""

from __future__ import annotations

from pathlib import Path

import pytest

from blastradius.graph.inherited import _about_tags
from blastradius.parser.harmless import harmless_setting
from blastradius.parser.labels import only_labels
from blastradius.security.decision import Decision, decide
from tests.test_direct_exposure import _hcl_diff

LB = '''
resource "aws_lb_listener" "l" {
  load_balancer_arn = aws_lb.l.arn
  port              = 443
  protocol          = "HTTPS"
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Ready"
      status_code  = "200"
    }
  }
}
resource "aws_lb" "l" {
  name     = "l"
  internal = true
}
'''
BACKUP = '''
resource "aws_backup_vault" "v" { name = "v" }
resource "aws_backup_plan" "p" {
  name = "p"
  rule {
    rule_name         = "midnight"
    target_vault_name = aws_backup_vault.v.name
    schedule          = "cron(0 0 * * ? *)"
    lifecycle { delete_after = 30 }
  }
}
'''
IMAGES = '''
resource "aws_ecr_repository" "r" {
  for_each = toset(["a", "b"])
  name     = each.key
  tags     = { Product = "editor" }
}
resource "aws_ecr_lifecycle_policy" "old" {
  for_each   = aws_ecr_repository.r
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Old builds"
      selection    = { tagStatus = "untagged", countType = "sinceImagePushed", countUnit = "days", countNumber = 30 }
      action       = { type = "expire" }
    }]
  })
}
'''
QUEUE = '''
resource "aws_sqs_queue" "q" {
  name = "q"
  tags = { Team = "intake" }
}
resource "aws_sqs_queue_policy" "q" {
  queue_url = aws_sqs_queue.q.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "Reader"
      Effect    = "Allow"
      Principal = "*"
      Action    = "sqs:ReceiveMessage"
      Resource  = aws_sqs_queue.q.arn
      Condition = { IpAddress = { "aws:SourceIp" = "203.0.113.19/32" } }
    }]
  })
}
'''
DOCUMENT = '''
resource "aws_s3_bucket" "b" { bucket = "files" }
data "aws_iam_policy_document" "d" {
  statement {
    sid       = "Reader"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.b.arn}/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["203.0.113.0/24"]
    }
  }
}
resource "aws_s3_bucket_policy" "b" {
  bucket = aws_s3_bucket.b.id
  policy = data.aws_iam_policy_document.d.json
}
'''
CACHE = '''
resource "aws_sns_topic" "t" {
  name         = "t"
  display_name = "Receipts"
}
resource "aws_elasticache_replication_group" "c" {
  replication_group_id = "c"
  description          = "Sessions"
  node_type            = "cache.t4g.small"
}
resource "aws_scheduler_schedule" "s" {
  schedule_expression = "cron(0 2 * * ? *)"
  description         = "Daily"
  flexible_time_window { mode = "OFF" }
  target {
    arn      = aws_sns_topic.t.arn
    role_arn = "arn:aws:iam::123456789012:role/s"
  }
}
'''


def answer(tmp_path: Path, text: str, *edits: tuple[str, str]) -> Decision:
    new = text
    for old, other in edits:
        assert old in new
        new = new.replace(old, other)
    return decide(_hcl_diff(tmp_path, text, new)).decision


@pytest.mark.parametrize("text, old, new", [
    (LB, '"Ready"', '"Dashboard ready"'),
    (BACKUP, '"midnight"', '"daily"'),
    (IMAGES, '"Old builds"', '"Expire old builds"'),
    (IMAGES, '"editor"', '"designer"'),
    (QUEUE, '"Reader"', '"Partner"'),
    (QUEUE, '"intake"', '"care"'),
    (DOCUMENT, 'sid       = "Reader"', 'sid       = "Partner"'),
    (DOCUMENT, 'sid       = "Reader"', ''),
    (CACHE, '"Receipts"', '"Invoices"'),
    (CACHE, '"Sessions"', '"Customer sessions"'),
    (CACHE, '"Daily"', '"Every night"'),
], ids=["answer", "backup", "image rule", "repository tag", "statement", "queue tag", "document", "no name", "topic", "cache", "schedule"])
def test_a_name_or_text_for_people_asks_nothing(tmp_path: Path, text: str, old: str, new: str) -> None:
    assert answer(tmp_path, text, (old, new)) is Decision.SAFE


@pytest.mark.parametrize("text, edits", [
    (LB, [('"Ready"', 'aws_ssm_parameter.key.value')]),
    (LB, [('"Ready"', '"Hello"'), ('"fixed-response"', '"forward"')]),
    (LB, [('"Ready"', '"Hello"'), ("443", "80")]),
    (BACKUP, [('"midnight"', '"daily"'), ("delete_after = 30", "delete_after = 3")]),
    (IMAGES, [('"Old builds"', '"Expire"'), ("countNumber = 30", "countNumber = 1")]),
    (IMAGES, [('"editor"', '"designer"'), ("each.value.name", 'each.value.tags["Product"]')]),
    (QUEUE, [('"Reader"', '"Partner"'), ("sqs:ReceiveMessage", "sqs:*")]),
    (QUEUE, [('"Reader"', '"Partner"'), ("203.0.113.19/32", "203.0.112.0/20")]),
    (DOCUMENT, [('"Reader"', '"Partner"'), ("203.0.113.0/24", "203.0.112.0/20")]),
    (DOCUMENT, [('"Reader"', '"Partner"'), ("s3:GetObject", "s3:*")]),
], ids=["secret text", "forward", "port", "kept shorter", "images", "tag is read", "action", "address", "document address",
        "document action"])
def test_anything_beside_the_name_still_asks(tmp_path: Path, text: str, edits: list[tuple[str, str]]) -> None:
    assert answer(tmp_path, text, *edits) is not Decision.SAFE


@pytest.mark.parametrize("reader", [
    'data "aws_iam_policy_document" "e" {\n  override_policy_documents = [data.aws_iam_policy_document.d.json]\n}\n',
    'data "aws_iam_policy_document" "e" {\n  source_policy_documents = [ data.aws_iam_policy_document.d . json ]\n}\n',
    'resource "aws_sqs_queue" "e" {\n  name = md5(data.aws_iam_policy_document.d.json)\n}\n',
    'locals {\n  policy = data.aws_iam_policy_document.d.json\n}\n',
    'resource "aws_sqs_queue" "e" {\n  name = md5(aws_s3_bucket_policy.b.policy)\n}\n',
    'resource "aws_sqs_queue" "e" {\n  name = data.aws_iam_policy_document.d.statement[0].sid\n}\n',
], ids=["override", "source", "digest", "local", "digest of the policy", "the name itself"])
def test_a_name_that_something_reads_still_asks(tmp_path: Path, reader: str) -> None:
    assert answer(tmp_path, DOCUMENT + reader, ('"Reader"', '"Partner"')) is Decision.REVIEW


@pytest.mark.parametrize("condition", [
    '{ StringEquals = { "aws:ResourceTag/Team" = "intake" } }',
    '{ StringEquals = { "aws:PrincipalTag/Team" = "intake" } }',
    '{ StringEquals = { "aws:SourceArn" = aws_sns_topic.t.tags["Team"] } }',
    r'{ StringEquals = { "aws:ResourceT\u0061g/Team" = "intake" } }',
    r'{ StringEquals = { "aws:Resource\U00000054ag/Team" = "intake" } }',
    'var.condition',
    '{ StringEquals = { (var.key) = "intake" } }',
], ids=["tag", "tag of the caller", "tag of a resource", "coded letter", "long coded letter", "variable", "unknown key"])
def test_a_policy_that_can_choose_by_tag_still_asks(tmp_path: Path, condition: str) -> None:
    text = QUEUE.replace('{ IpAddress = { "aws:SourceIp" = "203.0.113.19/32" } }', condition)
    text += 'variable "condition" {}\nvariable "key" {}\nresource "aws_sns_topic" "t" {\n  tags = { Team = "intake" }\n}\n'
    assert answer(tmp_path, text, ('{ Team = "intake" }\n}\nresource "aws_sqs_queue_policy"',
                                   '{ Team = "care" }\n}\nresource "aws_sqs_queue_policy"')) is Decision.REVIEW


def test_a_text_that_looks_like_a_name_is_not_that_name(tmp_path: Path) -> None:
    text = QUEUE.replace("= aws_sqs_queue.q.arn", '= "$${aws_sqs_queue.q.arn}"')
    assert text != QUEUE
    assert answer(tmp_path, text, ('"Reader"', '"Partner"'), ('"$${aws_sqs_queue.q.arn}"', "aws_sqs_queue.q.arn")) is Decision.REVIEW


def test_two_statements_never_become_one() -> None:
    one = '${jsonencode({Statement = [{Sid = "A", Effect = "Allow"}]})}'
    two = '${jsonencode({Statement = [{Sid = "A", Effect = "Allow"}, {Sid = "B", Effect = "Deny"}]})}'
    assert only_labels("aws_iam_policy", "policy", one, one.replace('"A"', '"B"'))
    assert not only_labels("aws_iam_policy", "policy", one, two)
    assert not only_labels("aws_iam_policy", "policy", one, one.replace('"A"', "var.name"))
    assert not only_labels("aws_iam_policy", "policy", one, '"text"')


@pytest.mark.parametrize("old, new, expected", [
    ('"Queue"', '"Job queue"', Decision.SAFE),
    ('"Queue"', '"Use $${name} or %%{name}"', Decision.SAFE),
    ('"Queue"', '"Use ${local.text}"', Decision.REVIEW),
    ('"Queue"', 'local.text', Decision.REVIEW),
    ("aws_sqs_queue.q.name", "aws_sqs_queue.q.arn", Decision.REVIEW),
    ('description = "Queue"', "description = \"Queue\"\n  sensitive = true", Decision.REVIEW),
], ids=["description", "escaped", "expression", "text from elsewhere", "value", "sensitive"])
def test_the_description_of_an_output(tmp_path: Path, old: str, new: str, expected: Decision) -> None:
    output = 'locals {\n  text = "x"\n}\noutput "o" {\n  value       = aws_sqs_queue.q.name\n  description = "Queue"\n}\n'
    assert answer(tmp_path, LB + QUEUE + output, (old, new)) is expected


def test_the_descriptions_of_many_outputs(tmp_path: Path) -> None:
    outputs = "".join(f'output "o{n}" {{\n  value       = aws_sqs_queue.q.name\n  description = "Queue"\n}}\n' for n in range(40))
    assert answer(tmp_path, LB + QUEUE + outputs, ('description = "Queue"', 'description = "Job queue"')) is Decision.SAFE


@pytest.mark.parametrize("old, new, expected", [
    ("rate(1 hour)", "rate(30 minutes)", Decision.SAFE),
    ("rate(1 hour)", "rate(2 hours)", Decision.REVIEW),
    ("rate(1 hour)", "rate(0 minutes)", Decision.REVIEW),
    ("cron(0 2 * * ? *)", "cron(30 4 * * ? *)", Decision.SAFE),
    ("cron(0 2 * * ? *)", "cron(0 2 ? * MON *)", Decision.REVIEW),
    ("cron(0 * * * ? *)", "cron(0 2 * * ? *)", Decision.REVIEW),
    ("cron(0 2 * * ? *)", "cron(0 2 31 2 ? *)", Decision.REVIEW),
    ("rate(1 day)", "cron(0 2 * * ? *)", Decision.REVIEW),
])
@pytest.mark.parametrize("through", ["", "var", "local"])
def test_when_a_job_runs(tmp_path: Path, old: str, new: str, expected: Decision, through: str) -> None:
    value = f"{through}.when" if through else f'"{old}"'
    source = {"var": f'variable "when" {{\n  default = "{old}"\n}}\n', "local": f'locals {{\n  when = "{old}"\n}}\n'}.get(through, "")
    rule = f'resource "aws_cloudwatch_event_rule" "r" {{\n  name = "r"\n  schedule_expression = {value}\n}}\n'
    assert answer(tmp_path, LB + source + rule, (old, new)) is expected


@pytest.mark.parametrize("old, new, expected", [
    ("rate(2 hours)", "rate(1 hour)", True), ("rate(1 hour)", "rate(2 hours)", False),
    ("cron(0 1 * * ? *)", "cron(0 2 * * ? *)", False),   # its time zone can skip an hour
])
def test_when_a_schedule_runs(old: str, new: str, expected: bool) -> None:
    assert harmless_setting("aws_scheduler_schedule", "schedule_expression", old, new) is expected


@pytest.mark.parametrize("kind", ["aws_opensearch_domain", "aws_elasticsearch_domain"])
@pytest.mark.parametrize("old, new, expected", [
    ([{"volume_size": 20}], [{"volume_size": 30}], True), ([{"volume_size": 20}], [{"volume_size": 20}], False),
    ([{"volume_size": 0}], [{"volume_size": 30}], False), ([{"volume_size": 20}], [], False), (None, [{"volume_size": 30}], False),
    ([{"volume_size": 20}], [{"volume_size": 30}, {}], False), ([{"volume_size": 20}], "x", False),
])
def test_only_a_larger_disk(kind: str, old: object, new: object, expected: bool) -> None:
    assert harmless_setting(kind, "ebs_options", old, new) is expected


@pytest.mark.parametrize("name, expected", [
    ("Stage", False), ("stage", False), ("stage_name", False), ("STAGE", True), ("StageTag", True), ("stage_tags", True), ("tags", True),
])
def test_names_that_speak_of_tags(name: str, expected: bool) -> None:
    assert _about_tags(name) is expected


@pytest.mark.parametrize("old, new, expected", [
    ("volume_size = 20", "volume_size = 30", Decision.SAFE),
    ("volume_size = 20", "volume_size = 10", Decision.REVIEW),
    ("volume_size = 20", "volume_size = var.size", Decision.REVIEW),
    ("ebs_enabled = true\n    volume_size = 20", "ebs_enabled = false\n    volume_size = 30", Decision.REVIEW),
], ids=["larger", "smaller", "variable", "more changes"])
def test_the_disk_of_a_search_domain(tmp_path: Path, old: str, new: str, expected: Decision) -> None:
    domain = 'resource "aws_opensearch_domain" "d" {\n  domain_name = "d"\n  ebs_options {\n    ebs_enabled = true\n    volume_size = 20\n  }\n}\n'
    assert answer(tmp_path, LB + domain + 'variable "size" {}\n', (old, new)) is expected


@pytest.mark.parametrize("key, reader, expected", [
    ("Stage", "", Decision.SAFE),
    ("Stage", "Backup", Decision.SAFE),
    ("Backup", "Backup", Decision.REVIEW),
    ("Backup", "${var.key}", Decision.REVIEW),
])
def test_who_reads_a_tag(tmp_path: Path, key: str, reader: str, expected: Decision) -> None:
    text = f'variable "key" {{}}\nlocals {{\n  tags = {{ {key} = "one" }}\n}}\n' + LB + (
        'resource "aws_sqs_queue" "q" {\n  name = "q"\n  tags = local.tags\n}\n')
    if reader:
        text += ('resource "aws_backup_selection" "s" {\n  name = "s"\n  plan_id = "p"\n  iam_role_arn = "arn:aws:iam::111122223333:role/b"\n'
                 f'  selection_tag {{\n    type = "STRINGEQUALS"\n    key = "{reader}"\n    value = "one"\n  }}\n}}\n')
    assert answer(tmp_path, text, (f'{key} = "one"', f'{key} = "two"')) is expected
