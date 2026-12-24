"""Harmless values in plans of applied infrastructure, and the similar ones that must stay."""

import copy
import json

import pytest

from blastradius.security.decision import Decision
from test_plan_modules import load, resources, run

OWNER = {"id": "abc", "type": "CanonicalUser", "permissions": ["FULL_CONTROL"], "uri": ""}
EVERYONE = {"id": "", "type": "Group", "permissions": ["READ"],
            "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}


def unchanged(name="modules_change"):
    """The applied project with nothing to do."""
    document = load(name)
    document["planned_values"] = copy.deepcopy(document["prior_state"]["values"])
    for change in document["resource_changes"]:
        change["change"] = {"actions": ["no-op"], "after_unknown": {}}
    return document


def edit(document, side, kind, **values):
    root = (document["planned_values"] if side == "after" else document["prior_state"]["values"])["root_module"]
    for resource in resources(root):
        if resource["type"] == kind:
            resource["values"].update(copy.deepcopy(values))


@pytest.mark.parametrize("name", ["modules_change", "close_ssh"])
def test_a_plan_without_changes_is_complete(name, tmp_path):
    _, diff, decision = run(unchanged(name), tmp_path)
    assert decision.decision is Decision.SAFE
    assert not [d for d in diff.after.diagnostics if d.blocks_analysis]


def test_closing_a_separate_rule_removes_the_path(tmp_path):
    _, diff, decision = run(load("close_ssh"), tmp_path)
    assert diff.before.attack_paths and not diff.after.attack_paths
    assert decision.decision is Decision.SAFE


def test_a_deleted_rule_no_longer_opens_the_group(tmp_path):
    document = load("close_ssh")
    module = document["planned_values"]["root_module"]
    module["resources"] = [r for r in module["resources"] if r["type"] != "aws_security_group_rule"]
    change = next(c for c in document["resource_changes"] if c["type"] == "aws_security_group_rule")
    change["change"] = {"actions": ["delete"], "after": None}
    _, diff, _ = run(document, tmp_path)
    assert not diff.after.attack_paths
    # Terraform only stops managing it, so the rule still exists in AWS.
    change["change"]["actions"] = ["forget"]
    _, diff, _ = run(document, tmp_path)
    assert diff.after.attack_paths


def test_ranges_of_other_rows_and_changed_groups_stay(tmp_path):
    document = load("close_ssh")
    edit(document, "after", "aws_security_group", ingress=[
        {"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr_blocks": ["0.0.0.0/0"]}])
    assert run(document, tmp_path)[1].after.attack_paths
    document = load("close_ssh")
    next(c for c in document["resource_changes"] if c["type"] == "aws_security_group")["change"]["actions"] = ["update"]
    assert run(document, tmp_path)[1].after.attack_paths


@pytest.mark.parametrize("kind, values", [
    ("aws_s3_bucket", {"grant": [EVERYONE]}),
    ("aws_s3_bucket", {"grant": [OWNER, EVERYONE]}),
    ("aws_s3_bucket", {"grant": [{**OWNER, "id": "another account"}]}),
    ("aws_s3_bucket", {"grant": [OWNER, {**OWNER, "id": "another account"}]}),
    ("aws_s3_bucket", {"policy": json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*"}]})}),
    ("aws_iam_role", {"inline_policy": [{"name": "by hand", "policy": "{}"}]}),
    ("aws_iam_role", {"inline_policy": [{"name": "", "policy": "{\"Statement\": []}"}]}),
    ("aws_iam_role", {"managed_policy_arns": ["arn:aws:iam::123456789012:policy/by-hand"]}),
    ("aws_iam_role", {"permissions_boundary": "arn:aws:iam::123456789012:policy/boundary"}),
])
def test_values_that_say_something_still_need_review(kind, values, tmp_path):
    document = unchanged()
    edit(document, "after", kind, **values)
    _, diff, decision = run(document, tmp_path)
    assert decision.decision is not Decision.SAFE
    assert any(d.blocks_analysis and d.attribute in values for d in diff.after.diagnostics)


@pytest.mark.parametrize("attribute", ["acl", "grant", "policy"])
def test_unknown_bucket_values_still_need_review(attribute, tmp_path):
    document = unchanged()
    for resource in resources(document["planned_values"]["root_module"]):
        if resource["type"] == "aws_s3_bucket":
            resource["values"].pop(attribute, None)
    for change in document["resource_changes"]:
        if change["type"] == "aws_s3_bucket":
            change["change"] = {"actions": ["update"], "after_unknown": {attribute: True}}
    assert run(document, tmp_path)[2].decision is Decision.REVIEW


def test_a_null_acl_without_grants_still_needs_review(tmp_path):
    document = unchanged()
    for side in ("before", "after"):
        edit(document, side, "aws_s3_bucket", acl=None)
    for resource in resources(document["planned_values"]["root_module"]):
        resource["values"].pop("grant", None)
    assert run(document, tmp_path)[2].decision is Decision.REVIEW


def test_a_policy_of_another_role_with_the_same_name_does_not_count(tmp_path):
    document = unchanged()
    for side in ("before", "after"):
        edit(document, side, "aws_iam_role_policy", role="someone-else")
    _, diff, _ = run(document, tmp_path)
    assert any(d.attribute == "inline_policy" and d.blocks_analysis for d in diff.after.diagnostics)


def test_a_broader_inline_policy_with_a_known_name_still_needs_review(tmp_path):
    document = unchanged()
    broad = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    for side in ("before", "after"):
        edit(document, side, "aws_iam_role", inline_policy=[{"name": "read", "policy": broad}])
    assert run(document, tmp_path)[2].decision is Decision.REVIEW


@pytest.mark.parametrize("entry", [{"policy": None}, {"name": "read", "policy": None}, {"name": None, "policy": ""}, "x"])
def test_incomplete_inline_policies_still_need_review(entry, tmp_path):
    document = unchanged()
    for side in ("before", "after"):
        edit(document, side, "aws_iam_role", inline_policy=[entry])
    assert run(document, tmp_path)[2].decision is Decision.REVIEW


def test_an_unchanged_owner_grant_is_noted_and_two_accounts_need_review(tmp_path):
    document = unchanged()
    _, diff, decision = run(document, tmp_path)
    notes = [d for d in diff.after.diagnostics if d.code == "OWNER_GRANT_ASSUMED"]
    assert decision.decision is Decision.SAFE
    assert {d.resource for d in notes} == {'aws_s3_bucket.data["customers"]', 'aws_s3_bucket.data["logs"]'}
    for root in (document["planned_values"], document["prior_state"]["values"]):
        for resource in resources(root["root_module"]):
            if resource["address"] == 'aws_s3_bucket.data["logs"]':
                resource["values"]["grant"] = [{**OWNER, "id": "another account"}]
    assert run(document, tmp_path)[2].decision is Decision.REVIEW


@pytest.mark.parametrize("junk", [{"a": 1}, [["x"]], "x", 7, None, [None], [{"id": ["x"], "type": "CanonicalUser"}]])
def test_malformed_values_do_not_break_the_check(junk, tmp_path):
    for kind, names in (("aws_s3_bucket", ("grant", "policy", "id")), ("aws_security_group", ("ingress", "id")),
                        ("aws_iam_role", ("inline_policy", "managed_policy_arns", "name")),
                        ("aws_iam_role_policy", ("name", "role", "policy"))):
        for name in names:
            document = load("close_ssh")
            for side in ("before", "after"):
                edit(document, side, kind, **{name: junk})
            run(document, tmp_path)
