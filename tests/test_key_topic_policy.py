"""KMS key and SNS topic resource policies (accuracy step 4)."""

from __future__ import annotations

import json

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.plan_parser import parse_plan_file
from blastradius.parser.terraform_parser import parse_directory
from blastradius.policy import load_policy_data
from blastradius.security.decision import Decision, decide
from blastradius.security.resource_policy import KMS_ACTIONS, SNS_ACTIONS, Audience, evaluate_audience, widest

OWN, OTHER = "123456789012", "111122223333"
VPC = 'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'
CALLER = 'data "aws_caller_identity" "current" {}\n'
ANYONE, ROOT_OTHER = '"*"', '{ AWS = "arn:aws:iam::%s:root" }' % OTHER
ROOT_OWN = '{ AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }'


def policy(principal: str, action: str = '"kms:*"', extra: str = "") -> str:
    return ('jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", '
            f'Principal = {principal}, Action = {action}, Resource = "*"{extra} }}] }})')


def key(expression: str | None = None, name: str = "k", more: str = "") -> str:
    line = f"  policy = {expression}\n" if expression is not None else ""
    return f'resource "aws_kms_key" "{name}" {{\n  description = "data"\n{line}{more}}}\n'


def topic(expression: str | None = None, name: str = "t", more: str = "") -> str:
    line = f"  policy = {expression}\n" if expression is not None else ""
    return f'resource "aws_sns_topic" "{name}" {{\n  name = "{name}"\n{line}{more}}}\n'


def key_policy(expression: str, target: str = "aws_kms_key.k.id", name: str = "k") -> str:
    return f'resource "aws_kms_key_policy" "{name}" {{\n  key_id = {target}\n  policy = {expression}\n}}\n'


def topic_policy(expression: str, target: str = "aws_sns_topic.t.arn", name: str = "t") -> str:
    return f'resource "aws_sns_topic_policy" "{name}" {{\n  arn = {target}\n  policy = {expression}\n}}\n'


def _result(tmp_path, text: str, name: str = "c"):
    directory = tmp_path / name
    directory.mkdir(exist_ok=True)
    (directory / "main.tf").write_text(text, encoding="utf-8")
    return analyze(build_graph(parse_directory(directory)))


def _diff(tmp_path, before: str, after: str):
    return compare(_result(tmp_path, before, "before"), _result(tmp_path, after, "after"))


def _kinds(result) -> list[str]:
    return sorted(f.kind for f in result.graph.graph["exposures"] if f.kind.endswith(("kms_policy", "sns_policy")))


def _codes(result, blocking: bool = True) -> list[str]:
    return sorted({d.code for d in result.diagnostics if d.blocks_analysis or not blocking})


def _added(tmp_path, text: str):
    diff = _diff(tmp_path, VPC, VPC + text)
    return decide(diff).decision, _kinds(diff.after), _codes(diff.after)


SNS = '"sns:Publish"'
SOURCE_OWNER = ', Condition = { StringEquals = { "AWS:SourceOwner" = data.aws_caller_identity.current.account_id } }'
ORG = ', Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-abcdef1234" } }'
VIA = ', Condition = { StringEquals = { "kms:ViaService" = "s3.eu-west-1.amazonaws.com" } }'


# --- action relevance
@pytest.mark.parametrize("action, expected", [
    ("kms:Decrypt", Audience.PUBLIC), ("kms:ReEncryptFrom", Audience.PUBLIC), ("kms:ReEncrypt*", Audience.PUBLIC),
    ("kms:GenerateDataKey", Audience.PUBLIC), ("kms:GenerateDataKey*", Audience.PUBLIC),
    ("kms:GenerateDataKeyPairWithoutPlaintext", Audience.PUBLIC), ("kms:CreateGrant", Audience.PUBLIC),
    ("kms:PutKeyPolicy", Audience.PUBLIC), ("kms:ScheduleKeyDeletion", Audience.PUBLIC),
    ("kms:DisableKey", Audience.PUBLIC), ("kms:*", Audience.PUBLIC), ("*", Audience.PUBLIC),
    ("KMS:decrypt", Audience.PUBLIC), ("kms:De*", Audience.PUBLIC),
    ("kms:DescribeKey", Audience.NONE), ("kms:ListGrants", Audience.NONE), ("kms:GetKeyPolicy", Audience.NONE),
    ("kms:Encrypt", Audience.NONE), ("sns:Publish", Audience.NONE),
])
def test_kms_actions(action, expected):
    document = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": action, "Resource": "*"}]}
    assert widest(a.audience for a in evaluate_audience(document, KMS_ACTIONS)) is expected


@pytest.mark.parametrize("action, expected", [
    ("sns:Subscribe", Audience.PUBLIC), ("sns:Publish", Audience.PUBLIC), ("SNS:Publish", Audience.PUBLIC),
    ("sns:AddPermission", Audience.PUBLIC), ("sns:SetTopicAttributes", Audience.PUBLIC),
    ("sns:DeleteTopic", Audience.PUBLIC), ("sns:*", Audience.PUBLIC), ("*", Audience.PUBLIC),
    ("sns:GetTopicAttributes", Audience.NONE), ("sns:ListSubscriptionsByTopic", Audience.NONE),
    ("kms:Decrypt", Audience.NONE),
])
def test_sns_actions(action, expected):
    document = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": action, "Resource": "*"}]}
    assert widest(a.audience for a in evaluate_audience(document, SNS_ACTIONS)) is expected


# --- the gate
@pytest.mark.parametrize("text, decision, kinds, codes", [
    (key(), Decision.SAFE, [], []),
    (topic(), Decision.SAFE, [], []),
    (key(policy(ANYONE)), Decision.BLOCK, ["public_kms_policy"], []),
    (key(policy('{ AWS = "*" }', '"kms:Decrypt"')), Decision.BLOCK, ["public_kms_policy"], []),
    (key(policy(ANYONE, '"kms:DescribeKey"')), Decision.REVIEW, ["open_kms_policy"], []),
    (key(policy(ROOT_OTHER)), Decision.REVIEW, ["external_kms_policy"], []),
    (key(policy('{ AWS = "arn:aws:iam::%s:root" }' % OWN)), Decision.REVIEW, ["external_kms_policy"], []),
    (key(policy(ROOT_OTHER, '"kms:DescribeKey"')), Decision.REVIEW, ["external_kms_policy"], []),
    (key(policy(ANYONE, extra=ORG)), Decision.REVIEW, ["restricted_kms_policy"], []),
    (key(policy(ANYONE, extra=VIA)), Decision.REVIEW, [], ["RESOURCE_POLICY_UNRESOLVED"]),
    (key(policy(ROOT_OWN)) + CALLER, Decision.SAFE, [], []),
    (key(policy('{ Service = "cloudtrail.amazonaws.com" }', '"kms:GenerateDataKey*"')), Decision.SAFE, [], []),
    (key("var.p") + 'variable "p" {\n  type = string\n}\n', Decision.REVIEW, [], ["RESOURCE_POLICY_UNRESOLVED"]),
    (key("null"), Decision.REVIEW, [], ["RESOURCE_POLICY_UNRESOLVED"]),
    (key('"not json"'), Decision.REVIEW, [], ["RESOURCE_POLICY_UNRESOLVED"]),
    (topic(policy(ANYONE, SNS)), Decision.REVIEW, ["public_sns_policy"], []),
    (topic(policy(ANYONE, '"sns:*"')), Decision.REVIEW, ["public_sns_policy"], []),
    (topic(policy(ANYONE, '"sns:GetTopicAttributes"')), Decision.REVIEW, ["open_sns_policy"], []),
    (topic(policy(ROOT_OTHER, SNS)), Decision.REVIEW, ["external_sns_policy"], []),
    (topic(policy('{ AWS = "*" }', SNS, SOURCE_OWNER)) + CALLER, Decision.SAFE, [], []),
    (topic(policy('{ AWS = "*" }', SNS, ', Condition = { StringEquals = { "AWS:SourceOwner" = "%s" } }' % OTHER)),
     Decision.REVIEW, ["restricted_sns_policy"], []),
    (topic(policy('{ Service = "events.amazonaws.com" }', SNS)), Decision.SAFE, [], []),
    (topic("null"), Decision.REVIEW, [], ["RESOURCE_POLICY_UNRESOLVED"]),
    # separate policy resources
    (key() + key_policy(policy(ANYONE)), Decision.BLOCK, ["public_kms_policy"], []),
    (topic() + topic_policy(policy(ANYONE, SNS)), Decision.REVIEW, ["public_sns_policy"], []),
    (key() + key_policy(policy(ROOT_OWN)) + CALLER, Decision.SAFE, [], []),
    (topic() + topic_policy(policy('{ AWS = "*" }', SNS, SOURCE_OWNER)) + CALLER, Decision.SAFE, [], []),
    (key_policy(policy(ANYONE), '"1234abcd-12ab-34cd-56ef-1234567890ab"'), Decision.BLOCK, ["public_kms_policy"], []),
    (key_policy(policy(ROOT_OWN), '"1234abcd-12ab-34cd-56ef-1234567890ab"') + CALLER, Decision.REVIEW, [],
     ["UNRESOLVED_RELATIONSHIP"]),
    (topic_policy(policy(ROOT_OTHER, SNS), "var.arn") + 'variable "arn" {\n  type = string\n}\n', Decision.REVIEW,
     ["external_sns_policy"], ["UNRESOLVED_RELATIONSHIP"]),
    (key(policy(ROOT_OWN)) + key_policy(policy(ROOT_OWN)) + CALLER, Decision.REVIEW, [], ["AMBIGUOUS_CONTROL"]),
    (key(policy(ROOT_OWN)) + key_policy(policy(ANYONE)) + CALLER, Decision.BLOCK, ["public_kms_policy"],
     ["AMBIGUOUS_CONTROL"]),
    (key() + key_policy(policy(ROOT_OWN)) + key_policy(policy(ROOT_OWN), name="again") + CALLER, Decision.REVIEW, [],
     ["AMBIGUOUS_CONTROL"]),
    # still unsupported
    (key() + 'resource "aws_kms_grant" "g" {\n  name = "g"\n  key_id = aws_kms_key.k.id\n'
     '  grantee_principal = "arn:aws:iam::%s:role/r"\n  operations = ["Decrypt"]\n}\n' % OTHER,
     Decision.REVIEW, [], ["UNSUPPORTED_RESOURCE"]),
    ('resource "aws_kms_replica_key" "r" {\n  primary_key_arn = "arn:aws:kms:us-east-1:%s:key/x"\n}\n' % OWN,
     Decision.REVIEW, [], ["UNSUPPORTED_RESOURCE"]),
    ('resource "aws_kms_external_key" "e" {\n  description = "x"\n}\n', Decision.REVIEW, [], ["UNSUPPORTED_RESOURCE"]),
    (topic() + 'resource "aws_sns_topic_data_protection_policy" "d" {\n  arn = aws_sns_topic.t.arn\n'
     '  policy = "{}"\n}\n', Decision.REVIEW, [], ["UNSUPPORTED_RESOURCE"]),
], ids=[
    "key-no-policy", "topic-no-policy", "key-public", "key-public-decrypt", "key-public-harmless", "key-external",
    "key-literal-own-root", "key-external-harmless", "key-org", "key-via-service", "key-own-root", "key-service",
    "key-variable", "key-null", "key-not-json", "topic-public", "topic-public-star", "topic-public-harmless",
    "topic-external", "topic-source-owner-own", "topic-source-owner-other", "topic-service", "topic-null",
    "separate-key-public", "separate-topic-public", "separate-key-own", "separate-topic-own",
    "unlinked-public", "unlinked-own", "unlinked-external", "inline-and-separate", "inline-and-separate-public",
    "two-separate", "grant", "replica", "external-key", "data-protection",
])
def test_gate(tmp_path, text, decision, kinds, codes):
    assert _added(tmp_path, text) == (decision, kinds, codes)


def test_public_key_has_its_own_headline_and_wording(tmp_path):
    diff = _diff(tmp_path, VPC, VPC + key(policy(ANYONE)))
    decision = decide(diff)
    finding = diff.new_findings[0]
    assert "anyone with AWS credentials" in finding.title and finding.severity.name == "CRITICAL"
    said = " ".join([decision.headline, *decision.policy_notes])
    assert "KMS key" in said and "database" not in said.lower()
    assert diff.after.score < diff.before.score


def test_public_topic_is_high_and_never_blocks(tmp_path):
    diff = _diff(tmp_path, VPC, VPC + topic(policy(ANYONE, '"sns:*"')))
    assert diff.new_findings[0].severity.name == "HIGH" and decide(diff).decision is Decision.REVIEW


def test_policies_add_no_graph_nodes_or_paths(tmp_path):
    diff = _diff(tmp_path, VPC, VPC + key(policy(ANYONE)) + topic(policy(ANYONE, SNS)))
    assert not diff.new_attack_paths
    assert not [n for n in diff.after.graph.nodes if "kms" in str(n) or "sns" in str(n)]


def test_kms_resource_star_is_not_admin_access(tmp_path):
    result = _result(tmp_path, VPC + key(policy(ROOT_OWN)) + CALLER)
    assert not result.graph.graph["exposures"] and not _codes(result)


def test_existing_public_key_is_shown_but_does_not_block_another_edit(tmp_path):
    text = key(policy(ANYONE))
    diff = _diff(tmp_path, VPC + text, VPC.replace("10.0.0.0/16", "10.1.0.0/16") + text)
    assert decide(diff).decision is Decision.SAFE and not diff.new_findings
    assert _kinds(diff.after) == ["public_kms_policy"]


def test_a_wider_grant_is_a_new_finding(tmp_path):
    narrow = key(policy('{ AWS = "arn:aws:iam::%s:role/app" }' % OTHER))
    diff = _diff(tmp_path, VPC + narrow, VPC + key(policy(ROOT_OTHER)))
    assert diff.new_findings and decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("text, kind", [(key(policy(ROOT_OTHER)), "external_kms_policy"),
                                        (topic(policy(ROOT_OTHER, SNS)), "external_sns_policy")], ids=["kms", "sns"])
def test_listing_the_account_stops_the_review_but_keeps_the_finding(tmp_path, text, kind):
    diff = _diff(tmp_path, VPC, VPC + text)
    for name in ("own_accounts", "trusted_accounts"):
        decision = decide(diff, load_policy_data({"trust": {name: [OTHER]}}))
        assert decision.decision is Decision.SAFE and decision.policy_notes
    assert _kinds(diff.after) == [kind]
    assert decide(diff, load_policy_data({"trust": {"trusted_accounts": [OWN]}})).decision is Decision.REVIEW


def test_trusted_entries_never_accept_a_public_policy(tmp_path):
    diff = _diff(tmp_path, VPC, VPC + key(policy(ANYONE)))
    assert decide(diff, load_policy_data({"trust": {"own_accounts": [OTHER]}})).decision is Decision.BLOCK


def test_a_key_on_another_provider_has_no_known_own_account(tmp_path):
    result = _result(tmp_path, key(policy(ROOT_OWN), more="  provider = aws.other\n") + CALLER)
    assert _codes(result) == ["RESOURCE_POLICY_UNRESOLVED"]


def test_deny_is_reported_and_does_not_hide_the_allow(tmp_path):
    text = key('jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "kms:*", Resource = "*" }, '
               '{ Effect = "Deny", Principal = "*", Action = "kms:*", Resource = "*" }] })')
    result = _result(tmp_path, text)
    assert _kinds(result) == ["public_kms_policy"] and "IAM_DENY_NOT_EVALUATED" in _codes(result, blocking=False)


def test_a_policy_on_another_inert_type_is_not_silently_ignored(tmp_path):
    text = 'resource "aws_glacier_vault" "q" {\n  name = "q"\n  policy = %s\n}\n' % policy(ANYONE, '"sqs:*"')
    decision, _, codes = _added(tmp_path, text)
    assert decision is Decision.REVIEW and codes


# --- plans
def _plan(tmp_path, resources, unknown=None):
    changes = [{"address": f"{r['type']}.{r['name']}", "mode": "managed", "type": r["type"], "name": r["name"],
                "change": {"actions": ["create"], "before": None, "after": r["values"],
                           "after_unknown": (unknown or {}).get(f"{r['type']}.{r['name']}", {})}} for r in resources]
    root = [{"address": f"{r['type']}.{r['name']}", "mode": "managed", "type": r["type"], "name": r["name"],
             "values": r["values"]} for r in resources]
    path = tmp_path / "plan.json"
    path.write_text(json.dumps({"format_version": "1.2", "terraform_version": "1.7.0",
                                "planned_values": {"root_module": {"resources": root}},
                                "resource_changes": changes}), encoding="utf-8")
    return analyze(build_graph(parse_plan_file(path)))


def _json(principal, action="kms:*"):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": action, "Resource": "*"}]})


KEY_ARN = f"arn:aws:kms:us-east-1:{OWN}:key/1111"


def test_plan_reads_inline_and_separate_policies(tmp_path):
    inline = _plan(tmp_path, [{"type": "aws_kms_key", "name": "k", "values": {"policy": _json("*")}}])
    assert _kinds(inline) == ["public_kms_policy"] and not _codes(inline)
    separate = _plan(tmp_path, [
        {"type": "aws_kms_key", "name": "k", "values": {"id": "1111", "arn": KEY_ARN, "description": "d"}},
        {"type": "aws_kms_key_policy", "name": "k", "values": {"key_id": "1111", "policy": _json("*")}}])
    assert _kinds(separate) == ["public_kms_policy"] and not _codes(separate)
    assert separate.graph.graph["exposures"][0].subject == "aws_kms_key.k"


def test_plan_with_a_policy_unknown_until_apply_needs_review(tmp_path):
    result = _plan(tmp_path, [{"type": "aws_sns_topic", "name": "t", "values": {"name": "t"}}],
                   {"aws_sns_topic.t": {"policy": True}})
    assert "RESOURCE_POLICY_UNRESOLVED" in _codes(result)


def test_plan_key_without_a_policy_is_quiet(tmp_path):
    result = _plan(tmp_path, [{"type": "aws_kms_key", "name": "k", "values": {"description": "d"}}])
    assert not _kinds(result) and not _codes(result)


# --- review round 1
def _new(tmp_path, before: str, after: str) -> list[str]:
    diff = _diff(tmp_path, VPC + before, VPC + after)
    return sorted(f.kind for f in diff.new_findings)


@pytest.mark.parametrize("before, after, new", [
    ('"kms:Decrypt"', '["kms:Decrypt", "kms:PutKeyPolicy"]', ["public_kms_policy"]),
    ('"kms:Decrypt"', '"kms:*"', ["public_kms_policy"]),
    ('"kms:*"', '"kms:Decrypt"', []),
    ('["kms:Decrypt", "kms:PutKeyPolicy"]', '"kms:Decrypt"', []),
    ('"kms:Decrypt"', '"KMS:decrypt"', []),
])
def test_a_public_key_that_gains_an_action_is_new(tmp_path, before, after, new):
    assert _new(tmp_path, key(policy(ANYONE, before)), key(policy(ANYONE, after))) == new


def test_an_external_grant_that_gains_an_action_is_new(tmp_path):
    partner = '{ AWS = "arn:aws:iam::222233334444:root" }'
    assert _new(tmp_path, key(policy(partner, '"kms:Decrypt"')),
                key(policy(partner, '["kms:Decrypt", "kms:CreateGrant"]'))) == ["external_kms_policy"]
    assert _new(tmp_path, key(policy(partner, '["kms:Decrypt", "kms:CreateGrant"]')),
                key(policy(partner, '"kms:Decrypt"'))) == []


def test_a_public_policy_moved_to_another_unmodeled_key_is_new(tmp_path):
    one = key_policy(policy(ANYONE), '"arn:aws:kms:us-east-1:111122223333:key/1111"')
    two = key_policy(policy(ANYONE), '"arn:aws:kms:us-east-1:111122223333:key/2222"')
    assert _new(tmp_path, one, two) == ["public_kms_policy"]
    assert _new(tmp_path, one, one) == []
    assert decide(_diff(tmp_path, VPC + one, VPC + two)).decision is Decision.BLOCK


@pytest.mark.parametrize("make", [key, topic])
def test_a_policy_from_a_variable_default_needs_review(tmp_path, make):
    document = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},' \
               '"Action":"kms:Decrypt","Resource":"*"}]}'
    variable = 'variable "p" {\n  default = ' + json.dumps(document) + '\n}\n'
    diff = _diff(tmp_path, VPC, VPC + variable + make("var.p"))
    assert decide(diff).decision is Decision.REVIEW
    assert _codes(diff.after) == ["VARIABLE_DEFAULT_ASSUMED"]


@pytest.mark.parametrize("text", [
    key(policy(ANYONE), more="  count = 0\n"),
    topic(policy(ANYONE), more="  count = 0\n"),
    key() + key_policy(policy(ANYONE)).replace("  key_id", "  count = 0\n  key_id"),
])
def test_a_key_or_topic_with_count_zero_is_not_created(tmp_path, text):
    decision, kinds, codes = _added(tmp_path, text)
    assert (decision, kinds, codes) == (Decision.SAFE, [], [])


def test_an_unevaluated_policy_note_does_not_show_the_worker_path(tmp_path):
    result = _result(tmp_path, VPC + 'resource "aws_ssm_parameter" "p" {\n  name = "p"\n  policy = "{}"\n}\n')
    notes = [d for d in result.diagnostics if d.code == "UNSUPPORTED_CONTROL"]
    assert [d.source_file for d in notes] == ["main.tf"]


def _two(first: str, second: str) -> str:
    partner = '{ AWS = "arn:aws:iam::222233334444:root" }'
    return key('jsonencode({ Version = "2012-10-17", Statement = ['
               f'{{ Effect = "Allow", Principal = {partner}, Action = {first}, Resource = "*" }}, '
               f'{{ Effect = "Allow", Principal = {partner}, Action = {second}, Resource = "*" }}] }})')


@pytest.mark.parametrize("before, after, new", [
    (('"kms:Decrypt"', '"kms:CreateGrant"'), ('"kms:CreateGrant"', '"kms:Decrypt"'), []),
    (('"kms:Decrypt"', '"kms:CreateGrant"'), ('["kms:Decrypt", "kms:PutKeyPolicy"]', '"kms:CreateGrant"'),
     ["external_kms_policy"]),
    (('"kms:Decrypt"', '"kms:CreateGrant"'), ('"kms:Decrypt"', '["kms:CreateGrant", "kms:PutKeyPolicy"]'),
     ["external_kms_policy"]),
    (('"kms:GenerateDataKey?*"', '"kms:Decrypt"'), ('"kms:GenerateDataKey?*"', '["kms:Decrypt", "kms:GenerateDataKey*"]'),
     ["external_kms_policy"]),
    (('"kms:GenerateDataKey*"', '"kms:Decrypt"'), ('"kms:GenerateDataKey*"', '["kms:Decrypt", "kms:GenerateDataKey?*"]'), []),
    (('"kms:*"', '"kms:Decrypt"'), ('"kms:*"', '"kms:Re*"'), []),
    (('"kms:Re?ncrypt*"', '"kms:Decrypt"'), ('"kms:ReEncrypt*"', '"kms:Decrypt"'), ["external_kms_policy"]),
])
def test_statements_for_the_same_audience_are_compared_together(tmp_path, before, after, new):
    assert _new(tmp_path, _two(*before), _two(*after)) == new


# --- review by Claude Code: any action for another account or a conditioned audience
PARTNER = '{ AWS = "arn:aws:iam::111111111111:root" }'
ORG_B = ', Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-bbbbbbbbbb" } }'


@pytest.mark.parametrize("text, kind", [
    *[(key(policy(PARTNER, f'"kms:{action}"')), "external_kms_policy")
      for action in ("Sign", "GenerateMac", "DeriveSharedSecret", "ReplicateKey", "Encrypt", "DescribeKey")],
    (key(policy(ANYONE, '"kms:Sign"', ORG_B)), "restricted_kms_policy"),
    (topic(policy(PARTNER, '"sns:RemovePermission"')), "external_sns_policy"),
    (topic(policy(ANYONE, '"sns:GetTopicAttributes"', ORG_B)), "restricted_sns_policy"),
    (key() + key_policy(policy(PARTNER, '"kms:Sign"')), "external_kms_policy"),
])
def test_another_account_or_a_condition_needs_review_for_any_action(tmp_path, text, kind):
    diff = _diff(tmp_path, VPC, VPC + text)
    assert (decide(diff).decision, _kinds(diff.after)) == (Decision.REVIEW, [kind])
    found = next(f for f in diff.new_findings if f.kind == kind)
    assert "decrypt data" not in found.detail and "publish to" not in found.detail
    assert "use the actions the statement lists" in found.detail


def test_the_text_names_data_access_only_when_the_statement_allows_it(tmp_path):
    diff = _diff(tmp_path, VPC, VPC + key(policy(PARTNER, '"kms:Decrypt"')))
    assert "decrypt data" in diff.new_findings[0].detail


def test_trusted_parties_still_settle_any_action(tmp_path):
    from blastradius.policy import load_policy_data
    diff = _diff(tmp_path, VPC, VPC + key(policy(PARTNER, '"kms:Sign"')))
    trusted = load_policy_data({"version": 1, "trust": {"trusted_accounts": ["111111111111"]}})
    assert decide(diff, trusted).decision is Decision.SAFE
    assert decide(diff).decision is Decision.REVIEW


# --- second review of step 3, on key and topic policies ---------------------

@pytest.mark.parametrize("actions", [
    'toset(["kms:Decrypt"])', 'concat(["kms:Decrypt"], [])', '[format("kms:%s", "Decrypt")]', '[lower("kms:Decrypt")]',
], ids=["toset", "concat", "format", "lower"])
def test_a_computed_action_list_on_a_key_needs_review(tmp_path, actions):
    document = ('data "aws_iam_policy_document" "p" {\n  statement {\n'
                f'    actions = {actions}\n    resources = ["*"]\n'
                '    principals {\n      type = "AWS"\n      identifiers = ["*"]\n    }\n  }\n}\n')
    diff = _diff(tmp_path, VPC, VPC + key("data.aws_iam_policy_document.p.json") + document)
    assert decide(diff).decision is not Decision.SAFE and not diff.complete


LIMIT = ', Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/Deploy" } }'


@pytest.mark.parametrize("make, action", [(key, '"kms:*"'), (topic, '"sns:Publish"')], ids=["kms", "sns"])
def test_removing_a_limit_from_a_policy_that_already_counts_as_public_is_new(tmp_path, make, action):
    before = VPC + make(policy(ANYONE, action, LIMIT))
    diff = _diff(tmp_path, before, VPC + make(policy(ANYONE, action)))
    assert len(diff.new_findings) == 1 and decide(diff).decision is not Decision.SAFE
    same = _diff(tmp_path, before, before.replace("10.0.0.0/16", "10.1.0.0/16"))
    assert not same.new_findings and decide(same).decision is Decision.SAFE and len(_kinds(same.after)) == 1


def test_removing_one_of_two_public_grants_is_not_new(tmp_path):
    def text(*statements: str) -> str:
        return VPC + key('jsonencode({ Version = "2012-10-17", Statement = [' + ", ".join(statements) + "] })")
    plain = '{ Effect = "Allow", Principal = "*", Action = "kms:Decrypt", Resource = "*" }'
    limited = '{ Effect = "Allow", Principal = "*", Action = "kms:Encrypt", Resource = "*"' + LIMIT + " }"
    removed = _diff(tmp_path, text(plain, limited), text(limited))
    assert not removed.new_findings and decide(removed).decision is Decision.SAFE
    added = _diff(tmp_path, text(limited), text(plain, limited))
    assert len(added.new_findings) == 1 and decide(added).decision is Decision.BLOCK


def _statements(make, *statements: str) -> str:
    return VPC + make('jsonencode({ Version = "2012-10-17", Statement = [' + ", ".join(statements) + "] })")


def _grant(action: str, extra: str = "") -> str:
    return '{ Effect = "Allow", Principal = "*", Action = "%s", Resource = "*"%s }' % (action, extra)


def test_a_grant_that_everyone_already_has_is_not_new(tmp_path):
    before = _statements(key, _grant("kms:*"))
    diff = _diff(tmp_path, before, _statements(key, _grant("kms:*"), _grant("kms:DescribeKey", LIMIT)))
    assert not diff.new_findings and decide(diff).decision is Decision.SAFE
    removed = _diff(tmp_path, _statements(key, _grant("kms:*"), _grant("kms:DescribeKey", LIMIT)),
                    _statements(key, _grant("kms:DescribeKey", LIMIT)))
    assert not removed.new_findings and decide(removed).decision is Decision.SAFE
    gained = _diff(tmp_path, _statements(key, _grant("kms:*"), _grant("kms:Decrypt", LIMIT)),
                   _statements(key, _grant("kms:*"), '{ Effect = "Allow", Principal = "*", Action = '
                               '["kms:Decrypt", "kms:Encrypt"], Resource = "*"' + LIMIT + " }"))
    assert not gained.new_findings and decide(gained).decision is Decision.SAFE
    more = _diff(tmp_path, _statements(key, _grant("kms:Decrypt")),
                 _statements(key, _grant("kms:Decrypt"), _grant("kms:Encrypt", LIMIT)))
    assert more.new_findings and decide(more).decision is not Decision.SAFE


def test_two_public_grants_on_one_topic_count_once_in_the_score(tmp_path):
    one = _result(tmp_path, _statements(topic, _grant("sns:Publish")), "one")
    two = _result(tmp_path, _statements(topic, _grant("sns:Publish"), _grant("sns:Subscribe", LIMIT)), "two")
    assert len(_kinds(two)) == 2 and one.score == two.score
