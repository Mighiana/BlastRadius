"""Compare changes to who can use a role or resource."""

import json

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.terraform_parser import parse_directory
from blastradius.security.decision import Decision, decide
from blastradius.security.exposures import exposure_findings

A, B = "111122223333", "444455556666"
ACCOUNT = {"Principal": {"AWS": A}}
ACTIONS = {
    "aws_iam_role": "sts:AssumeRole",
    "aws_kms_key": "kms:Decrypt",
    "aws_sns_topic": "sns:Publish",
    "aws_sqs_queue": "sqs:SendMessage",
}


def result(path, kind, changes):
    attribute = "assume_role_policy" if kind == "aws_iam_role" else "policy"
    base = {"Effect": "Allow", "Principal": "*", "Action": ACTIONS[kind]}
    if kind != "aws_iam_role":
        base["Resource"] = "*"
    document = json.dumps({"Statement": [base | change for change in changes]})
    (path / "main.tf").write_text(
        f'resource "{kind}" "test" {{\n  {attribute} = <<DOC\n{document}\nDOC\n}}\n',
        encoding="utf-8",
    )
    return analyze(build_graph(parse_directory(path)))


def condition(op, key, *values):
    return {"Condition": {op: {key: list(values)}}}


def decision(tmp_path, kind, before, after):
    return decide(compare(result(tmp_path, kind, before), result(tmp_path, kind, after))).decision


ORG = condition("StringEquals", "aws:PrincipalOrgID", "o-abcdefghij")
ONE = condition("StringEquals", "aws:PrincipalAccount", A)
BOTH = condition("StringEquals", "aws:PrincipalAccount", A, B)
APPS = condition("ArnLike", "aws:PrincipalArn", f"arn:aws:iam::{A}:role/App*")
APP1 = condition("ArnLike", "aws:PrincipalArn", f"arn:aws:iam::{A}:role/App1")
TWO = {"Principal": {"AWS": [A, B]}}

# The second version allows only what the first one already allowed.
NARROWER = {
    "everyone to one account": ([{}], [ACCOUNT]),
    "everyone to two accounts": ([{}], [TWO]),
    "everyone to one role": ([{}], [{"Principal": {"AWS": f"arn:aws:iam::{A}:role/App1"}}]),
    "everyone to an organization": ([{}], [ORG]),
    "two accounts to one": ([TWO], [ACCOUNT]),
    "one account of a longer list": ([BOTH], [ONE]),
    "a narrower role pattern": ([APPS], [APP1]),
    "one more condition": ([ONE], [{"Condition": ONE["Condition"] | {"StringLike": ORG["Condition"]["StringEquals"]}}]),
    "one of two statements": ([ACCOUNT, {"Principal": {"AWS": B}}], [ACCOUNT]),
}
# The second version allows something new, or something that cannot be compared.
WIDER = {
    "a second account": ([ACCOUNT], [TWO]),
    "another account": ([ACCOUNT], [{"Principal": {"AWS": B}}]),
    "account to organization": ([ACCOUNT], [ORG]),
    "account to everyone": ([ACCOUNT], [{}]),
    "condition removed": ([ONE], [{}]),
    "condition with one more account": ([ONE], [BOTH]),
    "a wider role pattern": ([APP1], [APPS]),
    "a role with other upper case letters": (
        [APPS], [condition("ArnLike", "aws:PrincipalArn", f"arn:aws:iam::{A}:role/app1")]),
    "a wildcard does not span two address parts": (
        [condition("ArnLike", "aws:PrincipalArn", f"arn:aws:iam:*:{A}:role/x")],
        [condition("ArnLike", "aws:PrincipalArn", f"arn:aws:iam::{B}:role/a:{A}:role/x")]),
    "organization to a named account": ([ORG], [ACCOUNT]),
    "one statement narrower, another one new": ([ONE], [ONE, {"Principal": {"AWS": B}}]),
    "another operator": ([ONE], [condition("StringLike", "aws:PrincipalAccount", A)]),
    "a condition that is not understood": ([{}], [condition("StringNotEquals", "aws:PrincipalAccount", A)]),
}


@pytest.mark.parametrize("kind", ACTIONS)
@pytest.mark.parametrize("name", NARROWER)
def test_narrower_access_is_not_new(tmp_path, kind, name):
    assert decision(tmp_path, kind, *NARROWER[name]) is Decision.SAFE


@pytest.mark.parametrize("kind", ACTIONS)
@pytest.mark.parametrize("name", WIDER)
def test_wider_or_unclear_access_is_reported(tmp_path, kind, name):
    assert decision(tmp_path, kind, *WIDER[name]) is not Decision.SAFE


@pytest.mark.parametrize("kind", ACTIONS)
def test_more_actions_are_reported(tmp_path, kind):
    service = ACTIONS[kind].split(":")[0]
    assert decision(tmp_path, kind, [{}], [ACCOUNT | {"Action": f"{service}:*"}]) is not Decision.SAFE
    # Everyone keeps one action while one account gets another.
    other = {"aws_iam_role": "sts:TagSession", "aws_kms_key": "kms:PutKeyPolicy",
             "aws_sns_topic": "sns:Subscribe", "aws_sqs_queue": "sqs:DeleteMessage"}[kind]
    assert decision(tmp_path, kind, [{}], [{}, ACCOUNT | {"Action": other}]) is not Decision.SAFE


@pytest.mark.parametrize("kind", ["aws_sns_topic", "aws_sqs_queue"])
def test_another_resource_is_reported(tmp_path, kind):
    service = kind.split("_")[1]
    one, two = ({"Resource": f"arn:aws:{service}:eu-west-1:{A}:{name}"} for name in ("one", "two"))
    assert decision(tmp_path, kind, [one], [ACCOUNT | two]) is not Decision.SAFE


@pytest.mark.parametrize("kind", ACTIONS)
def test_a_removed_or_changed_deny_keeps_the_review(tmp_path, kind):
    deny = {"Effect": "Deny", "Principal": {"AWS": B}}
    assert decision(tmp_path, kind, [{}, deny], [ACCOUNT]) is not Decision.SAFE
    assert decision(tmp_path, kind, [{}, deny], [{}]) is not Decision.SAFE


@pytest.mark.parametrize("kind", ACTIONS)
def test_only_one_direction_can_be_safe(tmp_path, kind):
    shapes = {"everyone": [{}], "one account": [ACCOUNT], "two accounts": [TWO], "organization": [ORG],
              "condition one": [ONE], "condition both": [BOTH], "roles": [APPS], "role": [APP1]}
    parsed = {name: result(tmp_path, kind, shape) for name, shape in shapes.items()}
    for x in parsed:
        for y in parsed:
            if x < y:
                safe = [decide(compare(parsed[a], parsed[b])).decision is Decision.SAFE for a, b in ((x, y), (y, x))]
                assert safe.count(True) <= 1, (x, y)


@pytest.mark.parametrize("kind", ACTIONS)
def test_remaining_public_access_stays_visible(tmp_path, kind):
    after = result(tmp_path, kind, [{}, ACCOUNT])
    assert decide(compare(result(tmp_path, kind, [{}]), after)).decision is Decision.SAFE
    assert any(f.severity.rank >= 2 for f in exposure_findings(parse_directory(tmp_path)))
