"""A normal new project must be SAFE with its plan, and nothing risky may hide in what a plan does not know yet.

`new_project.json` is the reduced plan of `new_project.tf`, made by Terraform 1.17 and AWS provider 5.100
against an emulator, before anything exists.
"""

import copy
import json
from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser.plan_defaults import settled_by_files
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import decide

DATA = Path(__file__).parent / "data" / "plans"
FILES = (DATA / "new_project.tf").read_text("utf-8")


def load():
    return json.loads((DATA / "new_project.json").read_text("utf-8"))


def change(plan, address):
    return next(c for c in plan["resource_changes"] if c["address"] == address)


def configured(plan, address):
    found = next(r for r in plan["configuration"]["root_module"]["resources"] if r["address"] == address)
    return found.setdefault("expressions", {})


def planned(plan, address):
    return next(r for r in plan["planned_values"]["root_module"]["resources"] if r["address"] == address)["values"]


def decision(plan, folder=None, files=FILES):
    before, after = parse_plan(plan, "before"), parse_plan(plan, "after")
    if folder is not None:
        (folder / "main.tf").write_text(files, "utf-8")
        after = settled_by_files(after, parse_directory(folder))
    return decide(compare(analyze(build_graph(before), "before"), analyze(build_graph(after), "after"))).decision.value


def test_a_normal_new_project(tmp_path):
    assert decision(load(), tmp_path) == "SAFE TO MERGE"
    # Without the files nobody can see whether a role has a `dynamic "inline_policy"` block.
    assert decision(load()) == "REVIEW REQUIRED"


@pytest.mark.parametrize("groups, expected", [
    ("[aws_security_group.app.id]", "SAFE TO MERGE"), ('[aws_security_group.app.id, "sg-0123456789abcdef0"]', "REVIEW REQUIRED"),
    ("concat([aws_security_group.app.id], var.more)", "REVIEW REQUIRED"),
    ("[aws_security_group.other.id]", "REVIEW REQUIRED"), ("[aws_security_group.app[0].id]", "REVIEW REQUIRED"),
    ("[aws_security_group.app.id, aws_security_group.other.id]", "REVIEW REQUIRED"), ("[aws_security_group.app.id, var.more]", "REVIEW REQUIRED")])
def test_a_group_from_outside_beside_a_new_one(tmp_path, groups, expected):
    """The plan is the same in all cases: it lists only the references of an unknown list."""
    text = FILES.replace("[aws_security_group.app.id]", groups)
    assert groups in text and decision(load(), tmp_path, text) == expected


def test_a_json_file_can_override_the_files(tmp_path):
    (tmp_path / "main.tf").write_text(FILES, "utf-8")
    after = settled_by_files(parse_plan(load(), "after"), parse_directory(tmp_path), {"aws_instance.app"})
    assert {d.resource for d in after.diagnostics if d.blocks_analysis} == {"aws_instance.app"}


@pytest.mark.parametrize("address, attribute", [
    ("aws_kms_key.data", "policy"), ("aws_sqs_queue.jobs", "policy"), ("aws_sns_topic.alerts", "policy"),
    ("aws_s3_bucket.data", "policy"), ("aws_s3_bucket.data", "acl"), ("aws_s3_bucket.data", "grant"),
    ("aws_iam_role.app", "managed_policy_arns"), ("aws_sqs_queue.jobs", "redrive_allow_policy"),
])
def test_an_unknown_setting_that_the_code_sets(tmp_path, address, attribute):
    plan = load()
    assert change(plan, address)["change"]["after_unknown"][attribute] is True
    configured(plan, address)[attribute] = {"references": ["terraform_data.u.id", "terraform_data.u"]}
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


@pytest.mark.parametrize("alter", [
    lambda c: c["change"].update(actions=["update"]),              # not a new resource
    lambda c: c["change"]["after_unknown"].update(policy=[True]),  # only a part is unknown
    lambda c: c["change"]["after"].update(policy=None) or c["change"]["after_unknown"].update(policy=[True]),
])
def test_only_a_new_resource_gets_the_default(tmp_path, alter):
    plan = load()
    alter(change(plan, "aws_kms_key.data"))
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


def test_a_resource_without_configuration_proves_nothing(tmp_path):
    plan = load()
    root = plan["configuration"]["root_module"]
    root["resources"] = [r for r in root["resources"] if r["address"] != "aws_kms_key.data"]
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


@pytest.mark.parametrize("address, attribute", [
    ("aws_instance.app", "vpc_security_group_ids"), ("aws_iam_role_policy.app", "role"),
    ("aws_s3_bucket_public_access_block.data", "bucket"),
])
def test_a_link_that_is_not_certain(tmp_path, address, attribute):
    plan = load()
    configured(plan, address)[attribute]["references"].append("terraform_data.u.id")
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


def test_a_guard_that_may_belong_to_another_bucket(tmp_path):
    plan = load()
    configured(plan, "aws_s3_bucket_public_access_block.data")["bucket"]["references"] += [
        "aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


@pytest.mark.parametrize("groups", [[], ["sg-of-another-project"]])
def test_a_server_without_a_known_group(tmp_path, groups):
    plan = load()
    for values in (change(plan, "aws_instance.app")["change"]["after"], planned(plan, "aws_instance.app")):
        values["vpc_security_group_ids"] = groups
    del change(plan, "aws_instance.app")["change"]["after_unknown"]["vpc_security_group_ids"]
    configured(plan, "aws_instance.app")["vpc_security_group_ids"] = {}
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


def test_incoming_rules_from_an_unknown_list(tmp_path):
    """Terraform shows a `dynamic "ingress"` with unknown content as a list with one entry, never as unset."""
    plan = load()
    group = change(plan, "aws_security_group.app")["change"]
    row = {"ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": False}
    group["after"]["ingress"] = [row]
    planned(plan, "aws_security_group.app")["ingress"] = [row]
    group["after_unknown"]["ingress"] = [{"cidr_blocks": True, "from_port": True, "protocol": True, "to_port": True}]
    configured(plan, "aws_security_group.app").pop("ingress", None)
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


@pytest.mark.parametrize("old, new", [
    ('resource "aws_iam_role" "app" {\n', 'resource "aws_iam_role" "app" {\n  dynamic "inline_policy" {\n'
     '    for_each = local.x\n    content {\n      name = "a"\n      policy = "{}"\n    }\n  }\n'),
    ('resource "aws_iam_role" "app"', 'resource "aws_iam_role" "other"'),
])
def test_the_files_do_not_prove_that_a_role_has_no_inline_policy(tmp_path, old, new):
    assert old in FILES
    assert decision(load(), tmp_path, FILES.replace(old, new)) == "REVIEW REQUIRED"


def test_a_server_may_get_its_role_from_a_launch_template(tmp_path):
    plan = load()
    del configured(plan, "aws_instance.app")["iam_instance_profile"]
    for values in (change(plan, "aws_instance.app")["change"]["after"], planned(plan, "aws_instance.app")):
        values.pop("iam_instance_profile", None)
    change(plan, "aws_instance.app")["change"]["after_unknown"]["iam_instance_profile"] = True
    assert decision(plan, tmp_path) == "SAFE TO MERGE"
    change(plan, "aws_instance.app")["change"]["after"]["launch_template"] = [{"name": "l"}]
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


def test_a_missing_prior_state(tmp_path):
    plan = load()
    assert "prior_state" not in plan
    for name in ("terraform_version", "planned_values"):
        assert decision({k: v for k, v in plan.items() if k != name}, tmp_path) == "REVIEW REQUIRED"
    plan["resource_changes"][0]["change"]["actions"] = ["no-op"]
    assert decision(plan, tmp_path) == "REVIEW REQUIRED"


def test_reducing_twice_changes_nothing():
    once = reduce_plan(load())
    assert reduce_plan(copy.deepcopy(once)) == once


def test_a_removed_table_needs_review(tmp_path):
    sides = []
    for name, text in (("before", FILES + 'resource "aws_dynamodb_table" "t" {\n  name = "t"\n}\n'), ("after", FILES)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.tf").write_text(text, "utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), name))
    assert decide(compare(*sides)).decision.value == "REVIEW REQUIRED"
