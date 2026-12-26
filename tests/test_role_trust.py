"""Who may assume an IAM role: the shared audience evaluator and the trust findings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastradius import cli
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph, edge_of
from blastradius.parser.models import INTERNET_ID, Relationship
from blastradius.parser.plan_parser import parse_plan_file
from blastradius.parser.terraform_parser import parse_directory
from blastradius.policy import PolicyError, load_policy_data
from blastradius.security.decision import Decision, decide
from blastradius.security.resource_policy import (
    OWN_ACCOUNT, TRUST_ACTIONS, Audience, evaluate_audience, widest,
)

OWN, OTHER, THIRD = "123456789012", "111122223333", "444455556666"
ORG = "o-abcdef1234"
GITHUB = f"arn:aws:iam::{OWN}:oidc-provider/token.actions.githubusercontent.com"
SUB = "token.actions.githubusercontent.com:sub"
VPC = 'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'


def allow(principal, action="sts:AssumeRole", condition=None, **more) -> dict:
    statement = {"Effect": "Allow", "Principal": principal, "Action": action, **more}
    if condition:
        statement["Condition"] = condition
    return statement


def audience(*statements, own=()) -> list[Audience]:
    return [a.audience for a in evaluate_audience({"Statement": list(statements)}, TRUST_ACTIONS, own)]


def one(statement, own=()) -> Audience:
    (result,) = audience(statement, own=own)
    return result


# --- the evaluator ----------------------------------------------------------

@pytest.mark.parametrize("principal, expected", [
    ("*", Audience.PUBLIC),
    ({"AWS": "*"}, Audience.PUBLIC),
    ({"AWS": [f"arn:aws:iam::{OWN}:root", "*"]}, Audience.PUBLIC),
    ({"Service": "ec2.amazonaws.com"}, Audience.OWN),
    ({"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]}, Audience.OWN),
    ({"AWS": OTHER}, Audience.EXTERNAL),
    ({"AWS": f"arn:aws:iam::{OTHER}:root"}, Audience.EXTERNAL),
    ({"AWS": f"arn:aws:iam::{OTHER}:role/deploy"}, Audience.EXTERNAL),
    ({"AWS": f"arn:aws:iam::{OTHER}:user/alice"}, Audience.EXTERNAL),
    ({"AWS": f"arn:aws:iam::{OTHER}:role/*"}, Audience.UNKNOWN),
    ({"AWS": "arn:aws:iam::*:root"}, Audience.UNKNOWN),
    ({"AWS": "${var.partner}"}, Audience.UNKNOWN),
    ({"AWS": "${aws_iam_role.elsewhere.arn}"}, Audience.UNKNOWN),
    ({"AWS": []}, Audience.UNKNOWN),
    ({"CanonicalUser": "abc"}, Audience.UNKNOWN),
    ({"Federated": "cognito-identity.amazonaws.com"}, Audience.UNKNOWN),
    ({"Federated": f"arn:aws:iam::{OWN}:saml-provider/corp"}, Audience.UNKNOWN),
    (None, Audience.UNKNOWN),
    ("everyone", Audience.UNKNOWN),
    ({}, Audience.UNKNOWN),
])
def test_principals(principal, expected):
    statement = allow(principal)
    if principal is None:
        del statement["Principal"]
    assert one(statement) is expected


def test_a_literal_account_is_own_only_when_listed():
    root = allow({"AWS": f"arn:aws:iam::{OWN}:root"})
    assert one(root) is Audience.EXTERNAL
    assert one(root, own=[OWN]) is Audience.OWN
    assert one(allow({"AWS": OWN_ACCOUNT})) is Audience.OWN
    assert one(allow({"AWS": f"arn:aws:iam::{OWN_ACCOUNT}:root"})) is Audience.OWN


def test_a_role_in_the_same_input_is_own():
    statement = allow({"AWS": "${aws_iam_role.app.arn}"})
    (result,) = evaluate_audience({"Statement": [statement]}, TRUST_ACTIONS, (), ["aws_iam_role.app"])
    assert result.audience is Audience.OWN


def test_actions():
    assert one(allow("*", action="s3:GetObject")) is Audience.NONE
    assert one(allow("*", action="STS:assumerole")) is Audience.PUBLIC
    assert one(allow("*", action="sts:*")) is Audience.PUBLIC
    assert one(allow("*", action="*")) is Audience.PUBLIC
    assert one(allow("*", action=["s3:GetObject", "sts:AssumeRoleWithWebIdentity"])) is Audience.PUBLIC
    not_action = allow("*")
    not_action["NotAction"] = not_action.pop("Action")
    assert one(not_action) is Audience.UNKNOWN
    assert one({"Effect": "Allow", "NotPrincipal": {"AWS": OTHER}, "Action": "sts:AssumeRole"}) is Audience.UNKNOWN


def test_one_entry_per_allow_statement_and_deny_changes_nothing():
    statements = [allow("*"), allow({"AWS": OTHER}), allow({"Service": "ec2.amazonaws.com"}),
                  {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}]
    assert audience(*statements) == [Audience.PUBLIC, Audience.EXTERNAL, Audience.OWN]
    assert audience({"Effect": "Maybe"}, "text") == [Audience.UNKNOWN, Audience.UNKNOWN]
    assert evaluate_audience(None, TRUST_ACTIONS, ()) == []


def test_order_of_audiences():
    order = [Audience.PUBLIC, Audience.UNKNOWN, Audience.EXTERNAL, Audience.RESTRICTED, Audience.OWN, Audience.NONE]
    for index, wider in enumerate(order):
        for narrower in order[index:]:
            assert widest([narrower, wider]) is wider
    assert widest([]) is Audience.NONE


@pytest.mark.parametrize("condition, expected", [
    ({"StringEquals": {"aws:PrincipalOrgID": ORG}}, Audience.RESTRICTED),
    ({"StringLike": {"aws:PrincipalOrgID": [ORG, "o-zzzzzzzzzz"]}}, Audience.RESTRICTED),
    ({"StringEquals": {"aws:PrincipalAccount": OTHER}}, Audience.RESTRICTED),
    ({"StringEquals": {"aws:PrincipalAccount": [OWN, OTHER]}}, Audience.RESTRICTED),
    ({"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{OTHER}:role/*"}}, Audience.RESTRICTED),
    ({"ArnEquals": {"aws:SourceArn": f"arn:aws:sns:eu-west-1:{OTHER}:topic"}}, Audience.RESTRICTED),
    ({"StringEquals": {"aws:SourceAccount": OTHER}}, Audience.RESTRICTED),
    ({"StringEquals": {"kms:CallerAccount": OTHER}}, Audience.RESTRICTED),
    ({"StringEquals": {"aws:PrincipalAccount": OWN_ACCOUNT}}, Audience.OWN),
    ({"StringEquals": {"aws:PrincipalOrgID": "*"}}, Audience.PUBLIC),
    ({"StringLike": {"aws:PrincipalAccount": "*"}}, Audience.PUBLIC),
    ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/deploy"}}, Audience.PUBLIC),
    ({"ArnLike": {"aws:PrincipalArn": "*"}}, Audience.PUBLIC),
    ({"StringEquals": {"aws:PrincipalAccount": [OTHER, "*"]}}, Audience.PUBLIC),
    ({"StringEquals": {"sts:ExternalId": "secret"}}, Audience.UNKNOWN),
    ({"StringEqualsIfExists": {"aws:PrincipalOrgID": ORG}}, Audience.UNKNOWN),
    ({"StringNotEquals": {"aws:PrincipalAccount": OTHER}}, Audience.UNKNOWN),
    ({"Null": {"aws:PrincipalOrgID": "false"}}, Audience.UNKNOWN),
    ({"ForAnyValue:StringEquals": {"aws:PrincipalOrgID": ORG}}, Audience.UNKNOWN),
    ({"ForAllValues:StringLike": {"aws:PrincipalOrgPaths": f"{ORG}/*"}}, Audience.UNKNOWN),
    ({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, Audience.UNKNOWN),
    ({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, Audience.UNKNOWN),
    ({"StringEquals": {"kms:ViaService": "s3.eu-west-1.amazonaws.com"}}, Audience.UNKNOWN),
    ({"StringEquals": {"aws:SourceOwner": OTHER}}, Audience.RESTRICTED),
    ({"StringEquals": {"AWS:SourceOwner": OWN_ACCOUNT}}, Audience.OWN),
    ({"StringEquals": {"aws:PrincipalOrgID": "my-org"}}, Audience.UNKNOWN),
    ({"StringEquals": {"aws:PrincipalAccount": "${var.account}"}}, Audience.UNKNOWN),
    ({"StringEquals": {"aws:PrincipalOrgID": ORG}, "StringEquals2": {"x": "y"}}, Audience.UNKNOWN),
    ({"StringEquals": {"aws:PrincipalOrgID": []}}, Audience.UNKNOWN),
    ({"StringEquals": "aws:PrincipalOrgID"}, Audience.UNKNOWN),
    ("text", Audience.UNKNOWN),
])
def test_conditions_on_an_open_principal(condition, expected):
    assert one(allow("*", condition=condition)) is expected


def test_conditions_never_turn_a_named_account_into_own():
    condition = {"StringEquals": {"aws:PrincipalAccount": OWN_ACCOUNT}}
    assert one(allow({"AWS": OTHER}, condition=condition)) is Audience.EXTERNAL
    assert one(allow("*", condition={"StringEquals": {"aws:PrincipalAccount": OWN}}), own=[OWN]) is Audience.OWN
    assert one(allow("*", condition={"StringEquals": {"aws:PrincipalAccount": OWN}})) is Audience.RESTRICTED


def test_parties_and_bounded_reason():
    (result,) = evaluate_audience({"Statement": [allow("*", condition={
        "StringEquals": {"aws:PrincipalOrgID": ORG, "aws:PrincipalAccount": [OTHER, OWN]}})]}, TRUST_ACTIONS, [OWN])
    assert result.audience is Audience.RESTRICTED and set(result.parties) == {ORG, OTHER}
    (result,) = evaluate_audience({"Statement": [allow({"AWS": "x" * 5000})]}, TRUST_ACTIONS, ())
    assert len(result.reason) < 100 and all(len(p) <= 120 for p in result.principals)


@pytest.mark.parametrize("condition, expected", [
    (None, Audience.PUBLIC),
    ({"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}, Audience.PUBLIC),
    ({"StringLike": {SUB: "*"}}, Audience.PUBLIC),
    ({"StringLike": {SUB: "repo:*"}}, Audience.PUBLIC),
    ({"StringLike": {SUB: ["repo:acme/app:*", "repo:*"]}}, Audience.PUBLIC),
    ({"StringLike": {SUB: "repo:acme/*"}}, Audience.RESTRICTED),
    ({"StringEquals": {SUB: "repo:acme/app:ref:refs/heads/main"}}, Audience.RESTRICTED),
    ({"StringLike": {SUB: "repo:ac*/app:*"}}, Audience.UNKNOWN),
    ({"StringLike": {SUB: "repo:*/app:*"}}, Audience.UNKNOWN),
    ({"StringLike": {SUB: "organization:acme"}}, Audience.UNKNOWN),
    ({"StringNotLike": {SUB: "repo:evil/*"}}, Audience.UNKNOWN),
    ({"StringLike": {SUB: "repo:acme/*"}, "IpAddress": {"aws:SourceIp": "1.2.3.4/32"}}, Audience.UNKNOWN),
])
def test_github_actions(condition, expected):
    statement = allow({"Federated": GITHUB}, "sts:AssumeRoleWithWebIdentity", condition)
    assert one(statement) is expected


OPEN_JSON = json.dumps({"Statement": [allow({"AWS": "*"})]})
EC2_JSON = json.dumps({"Statement": [allow({"Service": "ec2.amazonaws.com"})]})


# --- Terraform source forms -------------------------------------------------

def role_block(expression: str, name: str = "x") -> str:
    return f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n  assume_role_policy = {expression}\n}}\n'


def encoded(principal: str, extra: str = "") -> str:
    return ('jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", '
            f'Principal = {principal}, Action = "sts:AssumeRole"{extra} }}] }})')


def document(body: str, name: str = "t") -> str:
    return f'data "aws_iam_policy_document" "{name}" {{\n{body}\n}}\n'


def statement(principals: str, more: str = "") -> str:
    return f'  statement {{\n    actions = ["sts:AssumeRole"]\n    {principals}\n    {more}\n  }}'


DATA = "data.aws_iam_policy_document.t.json"
ANY = 'principals {\n      type = "*"\n      identifiers = ["*"]\n    }'
ANY_AWS = 'principals {\n      type = "AWS"\n      identifiers = ["*"]\n    }'
SERVICE = 'principals {\n      type = "Service"\n      identifiers = ["ec2.amazonaws.com"]\n    }'
CALLER = 'data "aws_caller_identity" "me" {}\n'
OPEN = encoded('{ AWS = "*" }')
EC2 = encoded('{ Service = "ec2.amazonaws.com" }')


def _config(tmp_path, text: str, name: str = "c"):
    directory = tmp_path / name
    directory.mkdir(exist_ok=True)
    (directory / "main.tf").write_text(text, encoding="utf-8")
    return parse_directory(directory)


def _result(tmp_path, text: str, name: str = "c"):
    return analyze(build_graph(_config(tmp_path, text, name)))


def _diff(tmp_path, before: str, after: str):
    return compare(_result(tmp_path, before, "before"), _result(tmp_path, after, "after"))


def _kinds(result) -> list[str]:
    return sorted(f.kind for f in result.graph.graph["exposures"] if "role_trust" in f.kind)


def _codes(result) -> list[str]:
    return sorted({d.code for d in result.diagnostics if d.blocks_analysis})


HEREDOC = '<<EOF\n{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}\nEOF'
LITERAL = json.dumps(json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                                                "Action": "sts:AssumeRole"}]}))


@pytest.mark.parametrize("text, kinds, codes", [
    (role_block(HEREDOC), ["public_role_trust"], []),
    (role_block(LITERAL), ["public_role_trust"], []),
    (role_block(OPEN), ["public_role_trust"], []),
    (role_block(DATA) + document(statement(ANY)), ["public_role_trust"], []),
    (role_block(DATA) + document(statement(ANY_AWS)), ["public_role_trust"], []),
    (role_block(DATA) + document(statement(SERVICE)), [], []),
    (role_block(DATA) + document(statement(ANY, 'effect = "Deny"') + "\n" + statement(SERVICE)), [],
     ["IAM_DENY_NOT_EVALUATED"]),
    (role_block(DATA) + document(statement(ANY, 'condition {\n      test = "StringEquals"\n      '
                                                'variable = "aws:PrincipalOrgID"\n      values = ["%s"]\n    }' % ORG)),
     ["restricted_role_trust"], []),
    (role_block(DATA) + document(statement(
        'principals {\n      type = "AWS"\n      identifiers = ["arn:aws:iam::%s:root"]\n    }' % OTHER)),
     ["external_role_trust"], []),
    (role_block(DATA) + CALLER + document(statement(
        'principals {\n      type = "AWS"\n      identifiers = [data.aws_caller_identity.me.account_id]\n    }')),
     [], []),
    (role_block(DATA) + document(statement(SERVICE) + '\n  source_policy_documents = [data.x.y.json]'), [],
     ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(DATA) + document(statement(SERVICE) + '\n  override_policy_documents = ["{}"]'), [],
     ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(DATA) + document('  dynamic "statement" {\n    for_each = var.x\n    content {\n'
                                 '      actions = ["sts:AssumeRole"]\n    }\n  }'), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(DATA) + document(statement(
        'principals {\n      type = "AWS"\n      identifiers = var.partners\n    }')), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(DATA) + document(statement(SERVICE, "not_actions = [\"sts:TagSession\"]").replace(
        'actions = ["sts:AssumeRole"]\n', "")), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(DATA), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block("data.aws_iam_policy_document.t.minified_json") + document(statement(SERVICE)), [],
     ["TRUST_POLICY_UNRESOLVED"]),
    (role_block("var.trust"), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block("local.trust") + f"locals {{\n  trust = {OPEN}\n}}\n", ["public_role_trust"], []),
    (role_block("module.trust.json"), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block('file("trust.json")'), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block('templatefile("trust.json", {})'), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block('jsonencode({ Statement = [] })'), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block('"not json"'), [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(encoded('{ AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }')) + CALLER, [], []),
    (role_block(encoded("{ AWS = data.aws_caller_identity.me.account_id }")) + CALLER, [], []),
    (role_block(encoded('{ AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }'))
     + 'data "aws_caller_identity" "me" {\n  provider = aws.other\n}\n', [], ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(encoded('{ AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }')), [],
     ["TRUST_POLICY_UNRESOLVED"]),
    (role_block(encoded("{ AWS = aws_iam_role.other.arn }")) + role_block(EC2, "other"), [], []),
    (role_block(encoded("{ AWS = aws_iam_role.missing.arn }")), [], ["TRUST_POLICY_UNRESOLVED"]),
], ids=[f"form{i}" for i in range(30)])
def test_source_forms(tmp_path, text, kinds, codes):
    result = _result(tmp_path, text)
    assert (_kinds(result), _codes(result)) == (kinds, codes)


def test_a_dangerous_variable_default_counts_and_a_safe_one_stays_an_assumption(tmp_path):
    variable = 'variable "trust" {\n  default = %s\n}\n'
    text = role_block("var.trust")
    assert _kinds(_result(tmp_path, text + variable % LITERAL, "open")) == ["public_role_trust"]
    safe = _result(tmp_path, text + variable % json.dumps(EC2_JSON), "safe")
    assert _kinds(safe) == [] and "VARIABLE_DEFAULT_ASSUMED" in {d.code for d in safe.diagnostics}
    # Inside jsonencode a variable is not filled in: the trust stays unreadable.
    inside = _result(tmp_path, role_block(encoded("{ AWS = var.who }")) + 'variable "who" {\n  default = "*"\n}\n', "in")
    assert _codes(inside) == ["TRUST_POLICY_UNRESOLVED"]


def test_a_default_inside_a_policy_document_stays_an_assumption(tmp_path):
    text = (role_block(DATA) + 'variable "who" {\n  default = "ec2.amazonaws.com"\n}\n' + document(statement(
        'principals {\n      type = "Service"\n      identifiers = [var.who]\n    }')))
    result = _result(tmp_path, text)
    assert _kinds(result) == [] and _codes(result) == ["VARIABLE_DEFAULT_ASSUMED"]
    assert decide(_diff(tmp_path, VPC, VPC + text)).decision is Decision.REVIEW
    assert decide(_diff(tmp_path, VPC + text, VPC.replace("10.0.0.0/16", "10.1.0.0/16") + text)).decision is Decision.SAFE


def test_a_role_on_another_provider_has_no_known_own_account(tmp_path):
    aliased = role_block(encoded('{ AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }')).replace(
        'name = "x"', 'name = "x"\n  provider = aws.other') + CALLER
    assert _codes(_result(tmp_path, aliased, "caller")) == ["TRUST_POLICY_UNRESOLVED"]
    other = role_block(encoded("{ AWS = aws_iam_role.other.arn }")).replace(
        'name = "x"', 'name = "x"\n  provider = aws.other') + role_block(EC2, "other")
    assert _codes(_result(tmp_path, other, "role")) == ["TRUST_POLICY_UNRESOLVED"]
    same = other.replace('name = "other"', 'name = "other"\n  provider = aws.other')
    assert _codes(_result(tmp_path, same, "same")) == []
    assert _codes(_result(tmp_path, other.replace("aws.other", "aws"), "default")) == []
    reverse = role_block(encoded("{ AWS = aws_iam_role.other.arn }")) + role_block(EC2, "other").replace(
        'name = "other"', 'name = "other"\n  provider = aws.other')
    assert _codes(_result(tmp_path, reverse, "reverse")) == ["TRUST_POLICY_UNRESOLVED"]


# --- findings, gate and graph -----------------------------------------------

def test_public_trust_blocks_with_its_own_headline_and_a_graph_link(tmp_path):
    diff = _diff(tmp_path, VPC + role_block(EC2), VPC + role_block(OPEN))
    decision = decide(diff)
    assert decision.decision is Decision.BLOCK
    text = " ".join([decision.headline, *(str(r) for r in decision.reasons)])
    assert "anyone with AWS credentials" in text and "database" not in text.lower()
    edge = edge_of(diff.after.graph, INTERNET_ID, "aws_iam_role.x")
    assert edge.relationship is Relationship.PUBLIC_TRUST
    assert [(e.source, e.target) for e in diff.new_edges] == [(INTERNET_ID, "aws_iam_role.x")]
    assert diff.after.score <= 60


def test_public_trust_reaches_what_the_role_can_read(tmp_path):
    bucket = ('resource "aws_s3_bucket" "data" {\n  bucket = "data"\n  tags = { Sensitive = "true" }\n}\n'
              'resource "aws_iam_role_policy" "read" {\n  role = aws_iam_role.x.id\n  policy = jsonencode({ '
              'Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", '
              'Resource = "${aws_s3_bucket.data.arn}/*" }] })\n}\n')
    diff = _diff(tmp_path, bucket + role_block(EC2), bucket + role_block(OPEN))
    assert [p.nodes[:2] for p in diff.new_attack_paths] == [[INTERNET_ID, "aws_iam_role.x"]]
    assert decide(diff).decision is Decision.BLOCK


@pytest.mark.parametrize("expression, kind", [
    (encoded('{ AWS = "arn:aws:iam::%s:root" }' % OTHER), "external_role_trust"),
    (encoded('{ AWS = "*" }', ', Condition = { StringEquals = { "aws:PrincipalOrgID" = "%s" } }' % ORG),
     "restricted_role_trust"),
], ids=["external", "restricted"])
def test_external_and_restricted_need_review_until_the_policy_trusts_them(tmp_path, expression, kind):
    diff = _diff(tmp_path, VPC + role_block(EC2), VPC + role_block(expression))
    assert [f.kind for f in diff.new_findings] == [kind]
    assert decide(diff).decision is Decision.REVIEW
    other = load_policy_data({"trust": {"trusted_accounts": [THIRD], "trusted_organizations": ["o-zzzzzzzzzz"]}})
    assert decide(diff, other).decision is Decision.REVIEW
    trusted = load_policy_data({"trust": {"trusted_accounts": [OTHER], "trusted_organizations": [ORG]}})
    decision = decide(diff, trusted)
    assert decision.decision is Decision.SAFE
    assert [f.kind for f in diff.new_findings] == [kind]
    assert any("Trusted by policy" in note for note in decision.policy_notes)


@pytest.mark.parametrize("before, after", [
    (encoded('{ AWS = "arn:aws:iam::%s:role/deploy" }' % OTHER), encoded('{ AWS = "arn:aws:iam::%s:root" }' % OTHER)),
    (encoded('{ Federated = "%s" }' % GITHUB, ', Condition = { StringLike = { "%s" = "repo:acme/app:*" } }' % SUB),
     encoded('{ Federated = "%s" }' % GITHUB, ', Condition = { StringLike = { "%s" = "repo:acme/*" } }' % SUB)),
    (encoded('{ AWS = "*" }', ', Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::%s:role/ci" } }' % OTHER),
     encoded('{ AWS = "*" }', ', Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::%s:role/*" } }' % OTHER)),
], ids=["role-to-root", "github-repo-to-owner", "arn-to-wildcard"])
def test_a_wider_grant_to_the_same_party_is_a_new_finding(tmp_path, before, after):
    same = _diff(tmp_path, VPC + role_block(before), VPC.replace("10.0.0.0/16", "10.1.0.0/16") + role_block(before))
    assert not same.new_findings and decide(same).decision is Decision.SAFE
    wider = _diff(tmp_path, VPC + role_block(before), VPC + role_block(after))
    assert len(wider.new_findings) == 1 and decide(wider).decision is Decision.REVIEW


def _github(*subjects: str) -> str:
    values = ", ".join(f'"{s}"' for s in subjects)
    return encoded('{ Federated = "%s" }' % GITHUB, ', Condition = { StringLike = { "%s" = [%s] } }' % (SUB, values))


def _arn(value: str) -> str:
    return encoded('{ AWS = "*" }', ', Condition = { ArnLike = { "aws:PrincipalArn" = "%s" } }' % value)


@pytest.mark.parametrize("before, after", [
    (_github("repo:mine/app:*"), _github("repo:attacker/app:*")),
    (_github("repo:mine/app:*"), _github("repo:mine/app:*", "repo:attacker/x:*")),
    (_github("repo:mine/app:ref:refs/heads/main"), _github("repo:mine/*")),
    (_arn(f"arn:aws:iam::{OTHER}:role/ci"), _arn(f"arn:aws:iam::{OTHER}:*")),
    (encoded('{ AWS = "arn:aws:iam::%s:role/ci" }' % OTHER), encoded('{ AWS = "arn:aws:iam::%s:root" }' % OTHER)),
], ids=["3-other-owner", "4-added-repo", "5-branch-to-owner", "6-arn-widened", "7-role-to-root"])
def test_review_cases_3_to_7_a_changed_party_is_a_new_finding(tmp_path, before, after):
    diff = _diff(tmp_path, VPC + role_block(before), VPC + role_block(after))
    assert diff.new_findings and decide(diff).decision is Decision.REVIEW


def test_the_github_owner_and_repository_are_in_the_title(tmp_path):
    result = _result(tmp_path, role_block(_github("repo:attacker/x:*")))
    assert "repo:attacker/x:*" in result.graph.graph["exposures"][0].title


def test_condition_values_are_shown_as_plain_text(tmp_path):
    result = _result(tmp_path, role_block(_github("repo:mine/x:[click](http://evil.example)<b>@team")))
    title = result.graph.graph["exposures"][0].title
    assert not set("[]()<>@`|#_\\") & set(title.split("condition", 1)[1][2:-1])


def test_review_case_8_trusting_one_principal_does_not_accept_the_others(tmp_path):
    mixed = encoded('{ AWS = "%s", Federated = "%s" }' % (OTHER, GITHUB),
                    ', Condition = { StringLike = { "%s" = "repo:attacker/x:*" } }' % SUB)
    diff = _diff(tmp_path, VPC + role_block(EC2), VPC + role_block(mixed))
    assert decide(diff, load_policy_data({"trust": {"trusted_accounts": [OTHER]}})).decision is Decision.REVIEW


def test_review_case_9_condition_blocks_for_the_same_key_add_up(tmp_path):
    def block(value):
        return 'condition {\n      test = "StringEquals"\n      variable = "aws:PrincipalOrgID"\n' \
               f'      values = ["{value}"]\n    }}\n    '
    text = role_block(DATA) + document(statement(ANY_AWS, block("o-bbbbbbbbbb") + block("o-aaaaaaaaaa")))
    diff = _diff(tmp_path, VPC + role_block(EC2), VPC + text)
    assert set(diff.new_findings[0].parties) == {"o-aaaaaaaaaa", "o-bbbbbbbbbb"}
    only_second = load_policy_data({"trust": {"trusted_organizations": ["o-aaaaaaaaaa"]}})
    assert decide(diff, only_second).decision is Decision.REVIEW


def test_own_accounts_in_the_policy_also_stop_the_review(tmp_path):
    diff = _diff(tmp_path, VPC + role_block(EC2),
                 VPC + role_block(encoded('{ AWS = "arn:aws:iam::%s:root" }' % OWN)))
    assert decide(diff).decision is Decision.REVIEW
    assert decide(diff, load_policy_data({"trust": {"own_accounts": [OWN]}})).decision is Decision.SAFE


def test_trusted_entries_never_change_public_or_unknown(tmp_path):
    everything = load_policy_data({"trust": {"own_accounts": [OWN], "trusted_accounts": [OTHER],
                                             "trusted_organizations": [ORG]}})
    public = _diff(tmp_path, VPC + role_block(EC2), VPC + role_block(OPEN))
    assert decide(public, everything).decision is Decision.BLOCK
    unknown = _diff(tmp_path, VPC + role_block(EC2), VPC + role_block(encoded(
        '{ AWS = "*" }', ', Condition = { StringEquals = { "sts:ExternalId" = "x" } }')))
    assert decide(unknown, everything).decision is Decision.REVIEW


def test_two_accounts_need_both_trusted(tmp_path):
    expression = encoded('{ AWS = ["arn:aws:iam::%s:root", "arn:aws:iam::%s:root"] }' % (OTHER, THIRD))
    diff = _diff(tmp_path, VPC + role_block(EC2), VPC + role_block(expression))
    assert len(diff.new_findings) == 2
    assert decide(diff, load_policy_data({"trust": {"trusted_accounts": [OTHER]}})).decision is Decision.REVIEW
    both = load_policy_data({"trust": {"trusted_accounts": [OTHER, THIRD]}})
    assert decide(diff, both).decision is Decision.SAFE


def test_existing_public_trust_is_shown_but_does_not_block_another_edit(tmp_path):
    before = VPC + role_block(OPEN)
    diff = _diff(tmp_path, before, before.replace("10.0.0.0/16", "10.1.0.0/16"))
    assert not diff.new_findings and decide(diff).decision is Decision.SAFE
    assert _kinds(diff.after) == ["public_role_trust"]


# --- avoiding new noise (1.5) -----------------------------------------------

UNREADABLE = role_block("local.trust") + 'locals {\n  trust = local.flag ? "a" : "b"\n  flag = true\n}\n'
FROM_VARIABLE = role_block("var.trust") + 'variable "trust" {\n  type = string\n}\n'


def test_an_untouched_unreadable_trust_does_not_block_another_edit(tmp_path):
    diff = _diff(tmp_path, VPC + UNREADABLE, VPC.replace("10.0.0.0/16", "10.1.0.0/16") + UNREADABLE)
    assert decide(diff).decision is Decision.SAFE and diff.complete
    assert "TRUST_POLICY_UNRESOLVED" in {d.code for d in diff.after.diagnostics}


@pytest.mark.parametrize("after", [
    VPC + UNREADABLE.replace("flag = true", "flag = false"),
    VPC + role_block("local.trust") + 'locals {\n  trust = "a"\n}\n',
    VPC + UNREADABLE + role_block(EC2, "new"),
    VPC + UNREADABLE + role_block("local.trust", "second"),
], ids=["definition-changed", "expression-changed", "new-node", "new-unreadable-role"])
def test_a_touched_unreadable_trust_needs_review(tmp_path, after):
    diff = _diff(tmp_path, VPC + UNREADABLE, after)
    assert decide(diff).decision is Decision.REVIEW


def test_a_changed_definition_behind_a_chain_needs_review(tmp_path):
    def text(value: str) -> str:
        return VPC + role_block("local.trust") + f'locals {{\n  trust = local.inner\n  inner = "{value}"\n}}\n'
    assert decide(_diff(tmp_path, text("a"), text("a"))).decision is Decision.SAFE
    assert decide(_diff(tmp_path, text("a"), text("b"))).decision is Decision.REVIEW


@pytest.mark.parametrize("expression", [
    'file("${path.module}/trust.json")', 'templatefile("trust.json", {})', "local.trust",
    "data.local_file.trust.content",
], ids=["file", "templatefile", "local-file", "data-local-file"])
def test_a_trust_read_from_outside_the_compared_files_always_needs_review(tmp_path, expression):
    """Review cases 1 and 2: the text is identical, but what it reads may not be."""
    text = (VPC + role_block(expression) + 'locals {\n  trust = file("trust.json")\n}\n'
            'data "local_file" "trust" {\n  filename = "trust.json"\n}\n')
    assert decide(_diff(tmp_path, text, text)).decision is Decision.REVIEW


def test_a_trust_from_a_variable_needs_review_only_when_something_else_can_reach_it(tmp_path):
    text = VPC + role_block("var.trust") + 'variable "trust" {\n  type = string\n}\n'
    assert decide(_diff(tmp_path, text, text)).decision is Decision.SAFE
    assert decide(_diff(tmp_path, text, text.replace("type = string", 'default = "{}"'))).decision is Decision.REVIEW


def test_git_mode_reviews_a_change_to_a_trust_file(tmp_path, capsys):
    """Review case 1 end to end: only trust.json and an unrelated .tf file change."""
    import subprocess

    def git(*args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                       cwd=str(tmp_path), check=True, capture_output=True)

    def trust(principal):
        return json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})

    git("init", "-q", "-b", "main", ".")
    (tmp_path / "main.tf").write_text(VPC + role_block('file("${path.module}/trust.json")'), encoding="utf-8")
    (tmp_path / "trust.json").write_text(trust({"Service": "ec2.amazonaws.com"}), encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "baseline")
    git("checkout", "-q", "-b", "feature")
    (tmp_path / "trust.json").write_text(trust("*"), encoding="utf-8")
    (tmp_path / "main.tf").write_text(
        VPC.replace("10.0.0.0/16", "10.1.0.0/16") + role_block('file("${path.module}/trust.json")'), encoding="utf-8")
    git("commit", "-qam", "open the trust")
    code = cli.run(["--repo", str(tmp_path), "--base", "main", "--head", "feature", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 0 and report["decision"] == "REVIEW REQUIRED", report["decision"]
    assert "TRUST_POLICY_UNRESOLVED" in json.dumps(report)


def test_a_trust_built_from_a_module_output_always_needs_review(tmp_path):
    text = VPC + role_block("module.trust.json") + 'module "trust" {\n  source = "acme/trust/aws"\n}\n'
    assert decide(_diff(tmp_path, text, text)).decision is Decision.REVIEW


# --- plans ------------------------------------------------------------------

def _plan(tmp_path, resources: list[dict], name: str = "plan.json"):
    changes = [{
        "address": r["address"], "mode": "managed", "type": "aws_iam_role", "name": r.get("name", "x"),
        **({"module_address": r["module"]} if r.get("module") else {}),
        **({"index": r["index"]} if "index" in r else {}),
        "change": {"actions": ["create"], "before": None, "after": r.get("after", {}),
                   "after_unknown": r.get("unknown", {})},
    } for r in resources]
    path = tmp_path / name
    path.write_text(json.dumps({"format_version": "1.2", "resource_changes": changes}), encoding="utf-8")
    return path




@pytest.mark.parametrize("resource, kinds, codes", [
    ({"address": "aws_iam_role.x", "after": {"assume_role_policy": OPEN_JSON}}, ["public_role_trust"], []),
    ({"address": "aws_iam_role.x", "after": {"assume_role_policy": EC2_JSON}}, [], []),
    ({"address": "aws_iam_role.x", "unknown": {"assume_role_policy": True}}, [], ["TRUST_POLICY_UNRESOLVED"]),
    ({"address": "module.app.aws_iam_role.x", "module": "module.app", "after": {"assume_role_policy": OPEN_JSON}},
     ["public_role_trust"], []),
    ({"address": "aws_iam_role.x[0]", "index": 0, "after": {"assume_role_policy": OPEN_JSON}},
     ["public_role_trust"], []),
    ({"address": 'aws_iam_role.x["a"]', "index": "a", "unknown": {"assume_role_policy": True}}, [],
     ["TRUST_POLICY_UNRESOLVED"]),
    ({"address": "module.app.aws_iam_role.x", "module": "module.app", "unknown": {"assume_role_policy": True}}, [],
     ["TRUST_POLICY_UNRESOLVED"]),
], ids=["open", "service", "unknown", "module-open", "indexed-open", "indexed-unknown", "module-unknown"])
def test_plans(tmp_path, resource, kinds, codes):
    path = _plan(tmp_path, [resource])
    before, after = parse_plan_file(path, "before"), parse_plan_file(path)
    result = analyze(build_graph(after))
    assert _kinds(result) == kinds
    assert [c for c in _codes(result) if c == "TRUST_POLICY_UNRESOLVED"] == codes
    decision = decide(compare(analyze(build_graph(before)), result))
    assert decision.decision is (Decision.BLOCK if kinds else Decision.REVIEW if codes else decision.decision)
    if not kinds and not codes:
        assert "TRUST_POLICY_UNRESOLVED" not in {d.code for d in result.diagnostics}


def test_a_plan_does_not_treat_any_literal_account_as_own(tmp_path):
    documents = json.dumps({"Statement": [allow({"AWS": f"arn:aws:iam::{OWN}:root"})]})
    after = parse_plan_file(_plan(tmp_path, [{"address": "aws_iam_role.x", "after": {
        "assume_role_policy": documents, "arn": f"arn:aws:iam::{OWN}:role/x"}}]))
    assert _kinds(analyze(build_graph(after))) == ["external_role_trust"]


# --- the policy file --------------------------------------------------------

@pytest.mark.parametrize("trust", [
    {"own_accounts": ["*"]}, {"own_accounts": [123456789012]}, {"own_accounts": ["12345678901"]},
    {"own_accounts": ["1234567890123"]}, {"own_accounts": "123456789012"}, {"trusted_accounts": ["12345678901*"]},
    {"trusted_accounts": [f"arn:aws:iam::{OWN}:root"]}, {"trusted_organizations": ["o-*"]},
    {"trusted_organizations": ["*"]}, {"trusted_organizations": [OWN]}, {"trusted_organizations": ["O-ABCDEF1234"]},
    {"trusted_roles": []}, ["123456789012"], "all",
], ids=[f"bad{i}" for i in range(14)])
def test_invalid_trust_sections_are_rejected(trust):
    with pytest.raises(PolicyError):
        load_policy_data({"trust": trust})


def test_valid_trust_section():
    policy = load_policy_data({"trust": {"own_accounts": [OWN, OWN], "trusted_accounts": [OTHER],
                                         "trusted_organizations": [ORG]}})
    assert (policy.own_accounts, policy.trusted_accounts, policy.trusted_organizations) == ((OWN,), (OTHER,), (ORG,))
    assert load_policy_data({"trust": {}}).own_accounts == ()
    assert load_policy_data({}).trusted_accounts == ()


def test_cli_rejects_an_invalid_trust_section_with_exit_2(tmp_path, capsys):
    examples = Path(__file__).resolve().parents[1] / "examples"
    policy = tmp_path / "blastradius.yml"
    policy.write_text('version: 1\ntrust:\n  trusted_accounts: ["*"]\n', encoding="utf-8")
    code = cli.run(["--before", str(examples / "safe"), "--after", str(examples / "safe"), "--policy", str(policy)])
    assert code == 2
    capsys.readouterr()


# --- second review of step 3 ------------------------------------------------

@pytest.mark.parametrize("line", [
    'actions = toset(["sts:AssumeRole"])',
    'actions = concat(["sts:AssumeRole"], [])',
    'actions = [format("sts:%s", "AssumeRole")]',
    'actions = [lower("sts:AssumeRole")]',
    'actions = ["sts:AssumeRole"]\n    effect = lower("Allow")',
], ids=["toset", "concat", "format", "lower", "effect"])
def test_a_computed_action_or_effect_does_not_hide_public_trust(tmp_path, line):
    body = f'  statement {{\n    {line}\n    principals {{\n      type = "AWS"\n      identifiers = ["*"]\n    }}\n  }}'
    diff = _diff(tmp_path, VPC, VPC + role_block(DATA) + document(body))
    assert decide(diff).decision is not Decision.SAFE and not diff.complete


@pytest.mark.parametrize("statement, expected", [
    (allow("*", 'toset(["sts:AssumeRole"])'), Audience.UNKNOWN),
    (allow("*", "sts:Assume Role"), Audience.UNKNOWN),
    (allow("*", "sts:AssumeRole"), Audience.PUBLIC),
    (allow("*", "*"), Audience.PUBLIC),
    (allow("*", "s3:GetObject"), Audience.NONE),
    (allow({"Service": 'lower("ec2.amazonaws.com")'}), Audience.UNKNOWN),
    (allow({"Service": "ec2.amazonaws.com.cn"}), Audience.OWN),
    (allow("*", condition={'lower("StringEquals")': {"aws:PrincipalOrgID": ORG}}), Audience.UNKNOWN),
    (allow("*", condition={"StringEquals": {'lower("aws:PrincipalOrgID")': ORG}}), Audience.UNKNOWN),
    (allow({"AWS": OTHER}, condition={"StringEquals": {"aws:PrincipalTag/Cost Center": "x"}}), Audience.EXTERNAL),
    (allow("*", condition={"StringEquals": {"aws:Principal Tag": "x"}}), Audience.UNKNOWN),
], ids=["call", "space", "action", "star", "other", "service-call", "service-cn", "operator", "key", "tag-key",
        "key-space"])
def test_values_are_used_only_when_they_look_right(statement, expected):
    assert one(statement) is expected


@pytest.mark.parametrize("block", [
    'principals {\n      type = lower("AWS")\n      identifiers = ["*"]\n    }',
    'principals {\n      type = "AWS"\n      identifiers = [format("%s", "*")]\n    }',
    'principals {\n      type = "AWS"\n      identifiers = ["*"]\n    }\n    condition {\n      test = "StringEquals"\n'
    '      variable = "aws:PrincipalOrgID"\n      values = [lower("o-abcdef1234")]\n    }',
    'principals {\n      type = "AWS"\n      identifiers = ["*"]\n    }\n    condition {\n      test = title("stringEquals")\n'
    '      variable = "aws:PrincipalOrgID"\n      values = ["o-abcdef1234"]\n    }',
], ids=["type", "identifier", "condition-value", "condition-test"])
def test_computed_document_values_need_review(tmp_path, block):
    diff = _diff(tmp_path, VPC, VPC + role_block(DATA) + document(statement(block)))
    assert decide(diff).decision is not Decision.SAFE and not diff.complete


@pytest.mark.parametrize("spelling", [
    "${local.p}", "${local . p}", '${local["p"]}', "${(local).p}", "${local./*c*/p}",
], ids=["plain", "spaces", "index", "parentheses", "comment"])
def test_any_spelling_of_a_changed_local_needs_review(tmp_path, spelling):
    def text(value: str) -> str:
        trust = ('<<EOT\n{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":'
                 + '{"AWS":"' + spelling + '"},"Action":"sts:AssumeRole"}]}\nEOT')
        return VPC + role_block(trust) + f'locals {{\n  p = "{value}"\n}}\n'
    assert decide(_diff(tmp_path, text(f"arn:aws:iam::{OWN}:root"), text("*"))).decision is not Decision.SAFE


@pytest.mark.parametrize("value, fine", [
    ("${local.p}", True), ('"x-${local.p}-${aws_iam_role.a.arn}"', True),
    ("${jsonencode({ Statement = [{ Effect = \"Allow\", Principal = { AWS = local.p } }] })}", True),
    ('"a $${local[0]} b"', True), ('"literal"', True), (5, True),
    ("${local . p}", False), ('${local["p"]}', False), ("${(local).p}", False), ("${local./*c*/p}", False),
    ('"x-${lookup(local.m, "p")}"', False), ("${local.a ? each.value : local.c}", False), ("${local.a ? local.b : \"c\"}", True),
    ('${jsonencode({ a = "${local["p"]}" })}', False), ("${local.p", False),
    ({"a": ["${local.p}", "${each.value}"]}, False),
])
def test_only_recognized_references_count_as_read(value, fine):
    from blastradius.security.resource_policy import references_recognized
    assert references_recognized(value) is fine


CONDITIONED = ', Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/Deploy" } }'


def test_removing_a_limit_from_trust_that_already_counts_as_public_is_new(tmp_path):
    before = VPC + role_block(encoded('"*"', CONDITIONED))
    diff = _diff(tmp_path, before, VPC + role_block(OPEN))
    assert [f.kind for f in diff.new_findings] == ["public_role_trust"]
    assert decide(diff).decision is Decision.BLOCK
    same = _diff(tmp_path, before, before.replace("10.0.0.0/16", "10.1.0.0/16"))
    assert not same.new_findings and decide(same).decision is Decision.SAFE
    assert _kinds(same.after) == ["public_role_trust"]


def test_a_literal_question_mark_in_a_document_is_a_wildcard_not_an_expression(tmp_path):
    body = ('  statement {\n    actions = ["sts:Assume?ole"]\n    principals {\n      type = "AWS"\n'
            '      identifiers = ["*"]\n    }\n  }')
    diff = _diff(tmp_path, VPC, VPC + role_block(DATA) + document(body))
    assert decide(diff).decision is Decision.BLOCK
    conditional = body.replace('["sts:Assume?ole"]', '[true ? "sts:AssumeRole" : "sts:TagSession"]')
    assert decide(_diff(tmp_path, VPC, VPC + role_block(DATA) + document(conditional))).decision is Decision.REVIEW


def test_the_order_of_condition_values_does_not_make_a_finding_new(tmp_path):
    def text(first: str, second: str) -> str:
        return VPC + role_block(encoded('"*"', ', Condition = { ArnLike = { "aws:PrincipalArn" = '
                                        f'["arn:aws:iam::*:role/{first}", "arn:aws:iam::*:role/{second}"] }} }}'))
    diff = _diff(tmp_path, text("A", "B"), text("B", "A"))
    assert not diff.new_findings and decide(diff).decision is Decision.SAFE
