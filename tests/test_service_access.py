"""An AWS service counts as your own, but it works for every customer: more rights or a lost condition needs a person."""

import json

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.terraform_parser import parse_directory
from blastradius.security.decision import Decision, decide

ARN = "arn:aws:events:eu-west-1:111122223333:rule/x"
BY_ARN = {"ArnLike": {"aws:SourceArn": ARN}}


def _allow(action, service="events.amazonaws.com", condition=None, resource="*"):
    statement = {"Effect": "Allow", "Principal": {"Service": service}, "Action": action, "Resource": resource}
    return {**statement, **({"Condition": condition} if condition else {})}


def _config(kind, *statements, name="x"):
    document = json.dumps({"Version": "2012-10-17", "Statement": list(statements)})
    attribute = "assume_role_policy" if kind == "aws_iam_role" else "policy"
    more = "  bucket = aws_s3_bucket.b.id\n" if kind == "aws_s3_bucket_policy" else ""
    more += "  secret_arn = aws_secretsmanager_secret.s.arn\n" if kind == "aws_secretsmanager_secret_policy" else ""
    beside = {"aws_s3_bucket_policy": 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n',
              "aws_secretsmanager_secret_policy": 'resource "aws_secretsmanager_secret" "s" {\n  name = "s"\n}\n'}.get(kind, "")
    return f'{beside}resource "{kind}" "{name}" {{\n{more}  {attribute} = <<EOF\n{document}\nEOF\n}}\n'


def _diff(tmp_path, before, after):
    sides = []
    for name, text in (("a", before), ("b", after)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(tmp_path / name))))
    return compare(*sides)


def _titles(diff):
    return [finding.title for finding in diff.new_findings]


KINDS = {"aws_sns_topic": "sns:Publish", "aws_kms_key": "kms:Decrypt", "aws_s3_bucket_policy": "s3:PutObject",
         "aws_secretsmanager_secret_policy": "secretsmanager:GetSecretValue", "aws_iam_role": "sts:AssumeRole"}


@pytest.mark.parametrize("kind", KINDS)
def test_a_condition_that_is_gone(tmp_path, kind):
    diff = _diff(tmp_path, _config(kind, _allow(KINDS[kind], condition=BY_ARN)), _config(kind, _allow(KINDS[kind])))
    assert decide(diff).decision is Decision.REVIEW
    assert [title.partition(": ")[2] for title in _titles(diff)] == [
        "the AWS service events.amazonaws.com is no longer limited by aws:SourceArn"]


@pytest.mark.parametrize("kind", [kind for kind in KINDS if kind != "aws_iam_role"])
def test_more_actions(tmp_path, kind):
    diff = _diff(tmp_path, _config(kind, _allow(KINDS[kind])), _config(kind, _allow("*")))
    assert decide(diff).decision is Decision.REVIEW
    assert "events.amazonaws.com may do more than before (*)" in " ".join(_titles(diff))


OTHER_ARN = {"ArnLike": {"aws:SourceArn": "arn:aws:events:eu-west-1:999988887777:rule/x"}}
WIDER_ARN = {"ArnLike": {"aws:SourceArn": "arn:aws:events:*:*:*"}}
TWO = {**BY_ARN, "StringEquals": {"aws:SourceAccount": "111122223333"}}


@pytest.mark.parametrize("before, after, asked", [
    ([_allow("sns:Publish", condition=BY_ARN)], [_allow("sns:Publish", condition=OTHER_ARN)], True),
    ([_allow("sns:Publish", condition=BY_ARN)], [_allow("sns:Publish", condition=WIDER_ARN)], True),
    ([_allow("sns:Publish", condition=BY_ARN)], [_allow("sns:Publish", condition={"ArnLikeIfExists": BY_ARN["ArnLike"]})], True),
    ([_allow("sns:Publish", condition=BY_ARN)], [_allow("sns:Publish", condition=BY_ARN), _allow("sns:Publish")], True),
    ([_allow("sns:Publish", condition=TWO)], [_allow("sns:Publish", condition=BY_ARN)], True),
    ([_allow("sns:Publish", condition={"StringEquals": {"aws:SourceArn": "a*"}})],
     [_allow("sns:Publish", condition={"StringLike": {"aws:SourceArn": "a*"}})], True),
    ([_allow("sns:Publish", condition=BY_ARN), _allow("sns:GetTopicAttributes")], [_allow(["sns:Publish", "sns:GetTopicAttributes"])], True),
    ([_allow("sns:Publish")], [_allow(["sns:Publish", "sns:DeleteTopic"])], True),
    # the same or less
    ([_allow("sns:Publish", condition=WIDER_ARN)], [_allow("sns:Publish", condition=BY_ARN)], False),
    ([_allow("sns:Publish")], [_allow("sns:Publish", condition=BY_ARN)], False),
    ([_allow("sns:Publish", condition=BY_ARN)], [_allow("sns:Publish", condition=TWO)], False),
    ([_allow("sns:Publish", condition=BY_ARN)], [_allow("sns:Publish", condition={"ArnEquals": BY_ARN["ArnLike"]})], False),
    ([_allow("sns:*")], [_allow("sns:Publish")], False),
    ([_allow(["sns:Publish", "sns:Subscribe"])], [_allow("sns:Subscribe"), _allow("sns:Publish")], False),
    ([_allow("sns:Publish")], [], False),
    # another service, for the first time
    ([_allow("sns:Publish")], [_allow("sns:Publish"), _allow("sns:Publish", "s3.amazonaws.com")], False),
], ids=range(16))
def test_what_a_service_may_do_now(tmp_path, before, after, asked):
    own = {"Effect": "Allow", "Principal": {"Service": "ses.amazonaws.com"}, "Action": "sns:Publish", "Resource": "*"}
    diff = _diff(tmp_path, _config("aws_sns_topic", own, *before), _config("aws_sns_topic", own, *after))
    assert bool(_titles(diff)) is asked
    assert decide(diff).decision is (Decision.REVIEW if asked else Decision.SAFE)


@pytest.mark.parametrize("condition, title", [
    (OTHER_ARN, "is limited by another value of aws:SourceArn"),
    (WIDER_ARN, "is limited by another value of aws:SourceArn"),
    ({"ArnLike": {"aws:SourceArn": [ARN, OTHER_ARN["ArnLike"]["aws:SourceArn"]]}}, "is limited by another value of aws:SourceArn"),
    ({"ArnLike": {"aws:SourceArn": "*"}}, "is no longer limited by aws:SourceArn"),
    ({"ArnLikeIfExists": BY_ARN["ArnLike"]}, "is no longer limited by aws:SourceArn"),
    ({"StringEquals": {"aws:SourceAccount": "111122223333"}}, "is no longer limited by aws:SourceArn"),
    ({"ArnEquals": {"aws:SourceArn": "*"}}, "is no longer limited by aws:SourceArn"),
], ids=["another", "a-wildcard", "one-more", "everything", "if-exists", "another-key", "everything-with-equals"])
def test_a_changed_condition_is_not_called_removed(tmp_path, condition, title):
    diff = _diff(tmp_path, _config("aws_sns_topic", _allow("sns:Publish", condition=BY_ARN)),
                 _config("aws_sns_topic", _allow("sns:Publish", condition=condition)))
    assert _titles(diff) == [f"aws_sns_topic.x: the AWS service events.amazonaws.com {title}"]
    assert decide(diff).decision is Decision.REVIEW


def test_a_condition_with_a_reference(tmp_path):
    text = """resource "aws_cloudfront_distribution" "d" {
  enabled = true
}
resource "aws_kms_key" "k" {
  policy = data.aws_iam_policy_document.p.json
}
data "aws_iam_policy_document" "p" {
  statement {
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }
%s  }
}
"""
    condition = """    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudfront_distribution.d.arn]
    }
"""
    diff = _diff(tmp_path, text % condition, text % "")
    assert _titles(diff) == ["aws_kms_key.k: the AWS service cloudfront.amazonaws.com is no longer limited by aws:SourceArn"]


@pytest.mark.parametrize("condition, asked", [(None, True), (BY_ARN, False)])
def test_every_distribution_of_cloudfront(tmp_path, condition, asked):
    own = _allow("s3:PutObject", "logging.s3.amazonaws.com")
    diff = _diff(tmp_path, _config("aws_s3_bucket_policy", own), _config(
        "aws_s3_bucket_policy", own, _allow("s3:GetObject", "cloudfront.amazonaws.com", condition)))
    assert any("every CloudFront distribution" in title for title in _titles(diff)) is asked


def test_more_of_a_bucket(tmp_path):
    parts = [_config("aws_s3_bucket_policy", _allow("s3:PutObject", resource=f"arn:aws:s3:::b/{end}")) for end in ("logs/*", "*")]
    assert "use more of the bucket than before" in " ".join(_titles(_diff(tmp_path, *parts)))
    (tmp_path / "2").mkdir()
    assert not _titles(_diff(tmp_path / "2", *reversed(parts)))


def test_a_new_policy_is_no_change_of_an_old_one(tmp_path):
    new = _config("aws_sns_topic", _allow("sns:Publish"), name="y")
    assert not _titles(_diff(tmp_path, _config("aws_sns_topic", _allow("sns:Publish")), _config("aws_sns_topic", _allow("sns:Publish")) + new))


def test_a_policy_that_could_not_be_read_before(tmp_path):
    before = 'resource "aws_sns_topic" "x" {\n  policy = file("p.json")\n}\n'
    diff = _diff(tmp_path, before, _config("aws_sns_topic", _allow("sns:Publish")))
    assert _titles(diff) == ["aws_sns_topic.x: the AWS service events.amazonaws.com is let in without a condition"]


def test_a_star_in_string_equals_is_only_a_character(tmp_path):
    was, now = ({"StringEquals": {"aws:SourceAccount": value}} for value in ("111122223333", "*"))
    diff = _diff(tmp_path, _config("aws_sns_topic", _allow("sns:Publish", condition=was)), _config("aws_sns_topic", _allow("sns:Publish", condition=now)))
    assert _titles(diff) == ["aws_sns_topic.x: the AWS service events.amazonaws.com is limited by another value of aws:SourceAccount"]
