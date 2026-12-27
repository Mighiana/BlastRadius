"""Who may newly read a bucket that is marked as sensitive, or more of it than before."""

import pytest

from blastradius.security.decision import Decision, decide
from tests.test_direct_exposure import _hcl_diff

MARK = '  tags = { Classification = "sensitive" }\n'
BUCKET = 'resource "aws_s3_bucket" "%s" {\n  bucket = "acme-%s"\n%s}\n'
ROLE = '''resource "aws_iam_role" "r" {
  assume_role_policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
'''
POLICY = '''resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.r.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = %s, Resource = %s%s }] })
}
'''
BASE = BUCKET % ("data", "data", MARK) + BUCKET % ("plain", "plain", "") + ROLE
EXPORTS, ALL, PLAIN = '"${aws_s3_bucket.data.arn}/exports/*"', '"${aws_s3_bucket.data.arn}/*"', '"${aws_s3_bucket.plain.arn}/*"'
READ = '"s3:GetObject"'
HOME = ', Condition = { StringEquals = { "aws:SourceVpce" = "vpce-1" } }'


def judge(tmp_path, before, after):
    diff = _hcl_diff(tmp_path, before, after)
    return decide(diff).decision, [f.title for f in diff.new_findings if f.kind == "sensitive_data_read"]


@pytest.mark.parametrize("before,after,title", [
    (POLICY % (READ, EXPORTS, ""), POLICY % (READ, ALL, ""), "may read more of aws_s3_bucket.data"),
    (POLICY % (READ, PLAIN, ""), POLICY % (READ, ALL, ""), "may read aws_s3_bucket.data"),
    ("", POLICY % (READ, ALL, ""), "may read aws_s3_bucket.data"),
    (POLICY % (READ, ALL, HOME), POLICY % (READ, ALL, ""), "may read more of aws_s3_bucket.data"),
    (POLICY % (READ, PLAIN, ""), POLICY % (READ, '"arn:aws:s3:::acme-data/*"', ""), "may read aws_s3_bucket.data"),
    (POLICY % (READ, PLAIN, ""), POLICY % (READ, '"arn:aws:s3:::acme-d*"', ""), "may read aws_s3_bucket.data"),
    (POLICY % (READ, ALL, ""), POLICY % (f'[{READ}, "s3:GetObjectVersion"]', ALL, ""), "may read more of aws_s3_bucket.data"),
], ids=["whole bucket", "another bucket", "new policy", "condition removed", "written name", "name pattern", "older versions"])
def test_more_access_needs_review(tmp_path, before, after, title):
    decision, titles = judge(tmp_path, BASE + before, BASE + after)
    assert decision is Decision.REVIEW and len(titles) == 1 and title in titles[0]


@pytest.mark.parametrize("before,after", [
    (POLICY % (READ, ALL, ""), POLICY % (READ, EXPORTS, "")),
    (POLICY % (READ, EXPORTS, ""), POLICY % (READ, PLAIN, "")),
    (POLICY % (READ, ALL, ""), POLICY % (READ, '"arn:aws:s3:::acme-data/*"', "")),
    (POLICY % ('"s3:*"', ALL, ""), POLICY % (READ, ALL, "")),
    (POLICY % (f'[{READ}, "s3:GetObjectVersion"]', ALL, ""), POLICY % (f'["S3:getobjectversion", {READ}]', ALL, "")),
    (POLICY % (READ, PLAIN, ""), POLICY % (f'[{READ}, "s3:ListBucket"]', '["${aws_s3_bucket.plain.arn}", "${aws_s3_bucket.plain.arn}/*"]', "")),
], ids=["fewer objects", "ordinary bucket", "same bucket", "fewer actions", "written another way", "list"])
def test_the_same_or_less_access_is_fine(tmp_path, before, after):
    assert judge(tmp_path, BASE + before, BASE + after) == (Decision.SAFE, [])


def test_a_new_condition_is_not_more_access(tmp_path):
    # The answer is REVIEW all the same: conditions are not evaluated.
    assert judge(tmp_path, BASE + POLICY % (READ, ALL, ""), BASE + POLICY % (READ, ALL, HOME)) == (Decision.REVIEW, [])


def test_a_new_bucket_is_not_more_access(tmp_path):
    new = BUCKET % ("new", "new", MARK)
    assert judge(tmp_path, BASE, BASE + new + POLICY % (READ, '"${aws_s3_bucket.new.arn}/*"', "")) == (Decision.SAFE, [])


def test_new_names_are_not_more_access(tmp_path):
    before = BASE + POLICY % (READ, ALL, "")
    after = before.replace("aws_iam_role.r.id", "aws_iam_role.s.id").replace('"aws_iam_role" "r"', '"aws_iam_role" "s"').replace(
        "aws_s3_bucket.data.arn", "aws_s3_bucket.moved.arn").replace('"aws_s3_bucket" "data"', '"aws_s3_bucket" "moved"')
    moved = "".join(f"moved {{\n  from = {a}\n  to   = {b}\n}}\n" for a, b in (
        ("aws_iam_role.r", "aws_iam_role.s"), ("aws_s3_bucket.data", "aws_s3_bucket.moved")))
    assert judge(tmp_path, before, after + moved)[1] == []


def test_marking_a_bucket_is_not_more_access(tmp_path):
    text = BASE + POLICY % (READ, ALL, "")
    assert judge(tmp_path, text.replace(MARK, ""), text)[1] == []


@pytest.mark.parametrize("bucket,answer", [(ALL, Decision.REVIEW), (PLAIN, Decision.SAFE)], ids=["sensitive", "ordinary"])
@pytest.mark.parametrize("action", ["s3:DeleteObject", "s3:PutObject"])
def test_a_private_server_may_change_the_data(tmp_path, action, bucket, answer):
    server = ('resource "aws_iam_instance_profile" "i" {\n  role = aws_iam_role.r.name\n}\n'
              'resource "aws_instance" "i" {\n  ami = "ami-1"\n  associate_public_ip_address = false\n'
              '  iam_instance_profile = aws_iam_instance_profile.i.name\n}\n')
    base = BASE.replace("lambda.amazonaws.com", "ec2.amazonaws.com") + server
    before, after = (base + POLICY % (actions, bucket, "") for actions in (READ, f'[{READ}, "{action}"]'))
    diff = _hcl_diff(tmp_path, before, after)
    assert decide(diff).decision is answer
    assert any("were not checked" in d.message for d in diff.after.diagnostics) is (answer is Decision.SAFE)
