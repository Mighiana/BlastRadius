"""A condition that every caller meets is no condition."""

import json

import pytest

from blastradius.parser.values import evaluate_policy_document
from blastradius.security.decision import Decision, decide
from tests.test_direct_exposure import _hcl_diff

BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "acme-b"\n  tags = { Sensitive = "true" }\n}\n'
POLICY = '''resource "aws_s3_bucket_policy" "b" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "${aws_s3_bucket.b.arn}/*"%s }]
  })
}
'''
FROM = ', Condition = { IpAddress = { "aws:SourceIp" = %s } }'
EVERY = ["0.0.0.0/0", "::/0"]
OFFICE = FROM % '"192.0.2.0/24"'


@pytest.mark.parametrize("ranges", ['"0.0.0.0/0"', '["192.0.2.0/24", "0.0.0.0/0"]', '["0.0.0.0/1", "128.0.0.0/1"]', '"::/0"'])
def test_every_address_is_everyone(tmp_path, ranges):
    diff = _hcl_diff(tmp_path, BUCKET + POLICY % OFFICE, BUCKET + POLICY % (FROM % ranges))
    assert decide(diff).decision is Decision.BLOCK


def test_the_same_access_written_in_two_ways(tmp_path):
    for side in "ab":
        (tmp_path / side).mkdir()
    everyone, no_condition = BUCKET + POLICY % (FROM % '["0.0.0.0/0", "::/0"]'), BUCKET + POLICY % ""
    assert decide(_hcl_diff(tmp_path / "a", everyone, no_condition)).decision is Decision.SAFE
    assert decide(_hcl_diff(tmp_path / "b", no_condition, everyone)).decision is Decision.SAFE


@pytest.mark.parametrize("before,after,answer", [
    ('"::/0"', '"0.0.0.0/0"', Decision.BLOCK), ('"0.0.0.0/0"', '["::/0", "0.0.0.0/0"]', Decision.BLOCK),
    ('["::/0", "0.0.0.0/0"]', '"0.0.0.0/0"', Decision.REVIEW), ('"0.0.0.0/0"', '["0.0.0.0/1", "128.0.0.0/1"]', Decision.REVIEW),
], ids=["another version", "both versions", "one version", "same"])
def test_ip_versions(tmp_path, before, after, answer):
    diff = _hcl_diff(tmp_path, BUCKET + POLICY % (FROM % before), BUCKET + POLICY % (FROM % after))
    assert decide(diff).decision is answer and bool(diff.new_attack_paths) is (answer is Decision.BLOCK)


def test_one_version_does_not_hide_the_other(tmp_path):
    diff = _hcl_diff(tmp_path, BUCKET + POLICY % (FROM % '"::/0"'), BUCKET + POLICY % "")
    assert decide(diff).decision is Decision.BLOCK


def test_the_order_of_statements_does_not_matter(tmp_path):
    one = '{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "${aws_s3_bucket.b.arn}/*"%s }'
    v4, v6 = (one % (FROM % ranges) for ranges in ('"0.0.0.0/0"', '"::/0"'))
    text = BUCKET + 'resource "aws_s3_bucket_policy" "b" {\n  bucket = aws_s3_bucket.b.id\n  policy = jsonencode({ Statement = [%s] })\n}\n'
    for number, (before, after, new) in enumerate((((v4, v6), (v6, v4), 0), ((v6, v4), (v4, v6), 0), ((v4,), (v4, v6), 1), ((v6, v4), (v4,), 0))):
        (tmp_path / str(number)).mkdir()
        assert len(_hcl_diff(tmp_path / str(number), text % ", ".join(before), text % ", ".join(after)).new_attack_paths) == new


def test_a_removed_condition(tmp_path):
    for name, bucket, expected in (("a", BUCKET, Decision.BLOCK), ("b", BUCKET.replace("Sensitive", "Team"), Decision.REVIEW)):
        (tmp_path / name).mkdir()
        diff = _hcl_diff(tmp_path / name, bucket + POLICY % OFFICE, bucket + POLICY % "")
        assert decide(diff).decision is expected and diff.newly_exposed == ["aws_s3_bucket.b"]


def test_a_real_range_stays_a_condition(tmp_path):
    other = FROM % '"198.51.100.0/24"'
    diff = _hcl_diff(tmp_path, BUCKET + POLICY % OFFICE, BUCKET + POLICY % other)
    assert decide(diff).decision is Decision.REVIEW and diff.new_attack_paths == []


def test_open_access_beside_limited_access(tmp_path):
    """The statement without a condition decides, whichever comes first."""
    second = POLICY.replace('" "b" {', '" "c" {')
    limited, both = BUCKET + POLICY % OFFICE, BUCKET + POLICY % OFFICE + second % ""
    (tmp_path / "a").mkdir()
    assert decide(_hcl_diff(tmp_path / "a", limited, both)).decision is Decision.BLOCK
    (tmp_path / "b").mkdir()
    assert _hcl_diff(tmp_path / "b", both, BUCKET + second % "" + POLICY % OFFICE).new_attack_paths == []


@pytest.mark.parametrize("effect,condition,left", [
    ("Allow", {"IpAddress": {"aws:SourceIp": EVERY}}, None),
    ("Allow", {"IpAddress": {"AWS:sourceIP": ["::/1", "8000::/1", "0.0.0.0/0"]}}, None),
    ("Allow", {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}, {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}),
    ("Allow", {"IpAddress": {"aws:SourceIp": EVERY, "aws:VpcSourceIp": "10.0.0.0/8"}}, {"IpAddress": {"aws:VpcSourceIp": "10.0.0.0/8"}}),
    ("Allow", {"IpAddress": {"aws:SourceIp": EVERY}, "Bool": {"aws:SecureTransport": "true"}}, {"Bool": {"aws:SecureTransport": "true"}}),
    ("Allow", {"NotIpAddress": {"aws:SourceIp": EVERY}}, {"NotIpAddress": {"aws:SourceIp": EVERY}}),
    ("Allow", {"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}}, {"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}}),
    ("Allow", {"IpAddress": {"aws:SourceIp": "${var.x}"}}, {"IpAddress": {"aws:SourceIp": "${var.x}"}}),
    ("Allow", {"IpAddress": {"aws:SourceIp": []}}, {"IpAddress": {"aws:SourceIp": []}}),
    ("Deny", {"IpAddress": {"aws:SourceIp": EVERY}}, {"IpAddress": {"aws:SourceIp": EVERY}}),
])
@pytest.mark.parametrize("several", [False, True])
def test_only_this_condition_goes(effect, condition, left, several):
    statement = {"Effect": effect, "Action": "s3:GetObject", "Resource": "*", "Condition": condition}
    other = {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}
    policy = {"Statement": [other, statement, statement] if several else statement}
    for raw in (policy, json.dumps(policy)):
        found = evaluate_policy_document(raw)[0]["Statement"]
        rows = found[1:] if several else [found]
        assert all(row.get("Condition") == left and row["Effect"] == effect for row in rows)
        assert not several or found[0] == other and len(found) == 3
