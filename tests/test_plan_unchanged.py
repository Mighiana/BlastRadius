"""A resource that the engine does not read asks for review only when the change can touch it.

The plan is a real one (Terraform with the AWS provider): a load balancer and an ECS task
beside buckets, roles and a queue, and one change, a new delay on the queue.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable

import pytest

from blastradius.cli import json_payload
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.plan_parser import UNCHANGED_PARTS, UNCHANGED_PARTS_SETTING, parse_plan
from blastradius.parser.plan_unchanged import unchanged_parts
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import INHERITED_HEADLINE, Decision, decide

PLAN = json.loads((Path(__file__).parent / "data" / "plans" / "untouched_balancer.json").read_text(encoding="utf-8"))
UNREAD = {"aws_lb", "aws_lb_listener", "aws_lb_target_group", "aws_ecs_task_definition"}
Plan = dict[str, Any]


@pytest.fixture(autouse=True)
def switched_on(monkeypatch):
    monkeypatch.setenv(UNCHANGED_PARTS_SETTING, "1")


def entry(plan: Plan, address: str) -> dict[str, Any]:
    return next(c for c in plan["resource_changes"] if c["address"] == address)


def rows(plan: Plan, address: str) -> list[dict[str, Any]]:
    """The settings of one resource everywhere in the plan."""
    change = entry(plan, address)["change"]
    found = [change["before"], change["after"]]
    for side in (plan["prior_state"]["values"], plan["planned_values"]):
        found += [r["values"] for r in side["root_module"]["resources"] if r["address"] == address]
    return found


def everywhere(plan: Plan, address: str, **values: Any) -> None:
    for row in rows(plan, address):
        row.update(copy.deepcopy(values))


def edited(plan: Plan, address: str, **values: Any) -> None:
    """The change gives this resource new settings."""
    change = entry(plan, address)["change"]
    change["actions"] = ["update"]
    planned = next(r for r in plan["planned_values"]["root_module"]["resources"] if r["address"] == address)
    for row in (change["after"], planned["values"]):
        row.update(copy.deepcopy(values))


def quiet(plan: Plan) -> None:
    """Take back the change to the queue."""
    change = entry(plan, "aws_sqs_queue.q")["change"]
    change["actions"], change["after"] = ["no-op"], copy.deepcopy(change["before"])


def diff_of(plan: Plan, inherit: bool = True):
    return compare(*(analyze(build_graph(parse_plan(plan, side)), side) for side in ("before", "after")), inherit=inherit)


def decision(plan: Plan) -> Decision:
    full, reduced = decide(diff_of(plan)).decision, decide(diff_of(reduce_plan(plan))).decision
    assert full is reduced
    return full


def policy(actions: Any, resource: str, condition: Any = None) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource, **({"Condition": condition} if condition else {})}]})


def test_an_unrelated_change_beside_resources_that_are_not_read():
    diff = diff_of(PLAN)
    result = decide(diff)
    assert result.decision is Decision.SAFE
    assert not diff.complete and diff.change_complete
    payload = json_payload(diff, result)
    assert payload["analysis_complete"] is False
    gaps = [d for d in payload["coverage_diagnostics"] if d["blocks_analysis"]]
    assert gaps and all(d["inherited"] for d in gaps)
    assert INHERITED_HEADLINE == result.headline
    assert UNREAD <= unchanged_parts(PLAN)
    assert decide(diff_of(PLAN, inherit=False)).decision is Decision.REVIEW


def test_the_reduced_plan_keeps_the_answer_and_no_settings():
    reduced = reduce_plan(PLAN)
    assert set(reduced[UNCHANGED_PARTS]) == unchanged_parts(PLAN)
    assert reduce_plan(reduced) == reduced
    assert "container_definitions" not in json.dumps(reduced)
    assert decision(PLAN) is Decision.SAFE


def test_a_reduced_plan_without_the_answer_needs_review():
    """One made by an earlier version: the settings that would show a link are gone."""
    reduced = reduce_plan(PLAN)
    del reduced[UNCHANGED_PARTS]
    assert decide(diff_of(reduced)).decision is Decision.REVIEW


def test_the_answer_never_covers_something_that_changes():
    reduced = reduce_plan(PLAN)
    entry(reduced, "aws_lb.front")["change"]["actions"] = ["update"]
    assert decide(diff_of(reduced)).decision is Decision.REVIEW


TASK_ROLE = "arn:aws:iam::123456789012:role/task-role"
QUEUE = entry(PLAN, "aws_sqs_queue.q")["change"]["before"]


def _shares(value: str) -> Callable[[Plan], None]:
    def change(plan: Plan) -> None:
        everywhere(plan, "aws_ecs_task_definition.d", execution_role_arn=value)
        edited(plan, "aws_sqs_queue.q", note=value)
    return change


def _wildcard(actions: Any, resource: str = "*", condition: Any = None) -> Callable[[Plan], None]:
    def change(plan: Plan) -> None:
        text = policy(actions, resource, condition)
        everywhere(plan, "aws_iam_role_policy.task", policy=text)
        everywhere(plan, "aws_iam_role.task", inline_policy=[{"name": "task-read", "policy": text}])
    return change


def _tag_selector(plan: Plan) -> None:
    everywhere(plan, "aws_lb.front", targets=[{"key": "tag:Team", "values": ["a"]}])
    edited(plan, "aws_sqs_queue.q", tags={"Team": "a"}, tags_all={"Team": "a"})


def _hidden_in_text(plan: Plan) -> None:
    everywhere(plan, "aws_ecs_task_definition.d", container_definitions=json.dumps(
        [{"environment": [{"name": "QUEUE", "value": QUEUE["url"]}]}]))


LINKED = {
    "names the queue": lambda p: everywhere(p, "aws_ecs_task_definition.d", container_definitions=QUEUE["arn"]),
    "names the queue inside JSON": _hidden_in_text,
    "names the queue in a command": lambda p: everywhere(p, "aws_ecs_task_definition.d", container_definitions=json.dumps(
        [{"command": ["--queue-name=work-queue"]}])),
    "a plan that does not say it is complete": lambda p: p.pop("complete"),
    "every queue": _wildcard("sqs:*"),
    "queues with a pattern": _wildcard("sqs:SendMessage", "arn:aws:sqs:*:*:work-*"),
    "every action": _wildcard("*"),
    "actions with a wildcard service": _wildcard("s*:*"),
    "shared role of another project": _shares("arn:aws:iam::123456789012:role/shared"),
    "shared key of another project": _shares("key-0123456789abcdef0"),
    "selects by tag": _tag_selector,
    "selects by tag in another setting": lambda p: (
        everywhere(p, "aws_lb.front", ec2_tag_filter=[{"key": "Team"}]), edited(p, "aws_sqs_queue.q", tags_all={"Team": "a"})),
    "a wide policy of AWS": lambda p: everywhere(
        p, "aws_ecs_task_definition.d", execution_role_arn="arn:aws:iam::aws:policy/ReadOnlyAccess"),
    "a balancer that changes": lambda p: edited(p, "aws_lb.front", idle_timeout=90),
    "a balancer that is replaced": lambda p: entry(p, "aws_lb.front")["change"].update(actions=["delete", "create"]),
    "a balancer that moves": lambda p: entry(p, "aws_lb.front").update(previous_address="aws_lb.old"),
    "a balancer that is imported": lambda p: entry(p, "aws_lb.front")["change"].update(importing={"id": "x"}),
    "a balancer without settings": lambda p: [row.clear() for row in rows(p, "aws_lb.front")],
    "a balancer without a planned action": lambda p: p["resource_changes"].remove(entry(p, "aws_lb.front")),
    "work left for a later plan": lambda p: p.update(deferred_changes=[{"reason": "unknown"}]),
    "a targeted plan": lambda p: p.update(complete=False),
    "no configuration": lambda p: p.pop("configuration"),
    "nothing changes": quiet,
}


@pytest.mark.parametrize("name", LINKED)
def test_linked_or_doubtful_needs_review(name):
    plan = copy.deepcopy(PLAN)
    LINKED[name](plan)
    assert not UNREAD <= unchanged_parts(plan)
    assert decision(plan) is Decision.REVIEW


UNRELATED = {
    "permission for another service": _wildcard("s3:*"),
    "permission for another queue": _wildcard("sqs:*", "arn:aws:sqs:*:*:mail-*"),
    "same policy of AWS": _shares("arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"),
    "a policy that only starts a function": lambda p: everywhere(
        p, "aws_ecs_task_definition.d", execution_role_arn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"),
    "a setting whose name only contains the letters": lambda p: (
        everywhere(p, "aws_lb.front", staging=True, etag="E1"), edited(p, "aws_sqs_queue.q", tags_all={"Team": "a"})),
    "an untouched policy with a condition": lambda p: _wildcard("s3:GetObject", "arn:aws:s3:::blast-used-bucket/*", {
        "StringEquals": {"AWS:SourceArn": "arn:aws:cloudfront::123456789012:distribution/E1"}})(p),
    "a tag that nothing selects": lambda p: edited(p, "aws_sqs_queue.q", tags={"Team": "a"}, tags_all={"Team": "a"}),
}


@pytest.mark.parametrize("name", UNRELATED)
def test_unrelated_stays_safe(name):
    plan = copy.deepcopy(PLAN)
    UNRELATED[name](plan)
    assert decision(plan) is Decision.SAFE


def _bucket_policy(plan: Plan, principal: Any, condition: dict[str, Any], effect: str = "Allow") -> None:
    """An unchanged policy on a bucket, and a change to a role that nothing else links to it."""
    text = json.dumps({"Statement": [{"Effect": effect, "Principal": principal, "Action": "s3:GetObject",
                                      "Resource": "arn:aws:s3:::blast-used-bucket/*", "Condition": condition}]})
    row = {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p"}
    values = {"id": "blast-used-bucket", "bucket": "blast-used-bucket", "policy": text}
    plan["resource_changes"].append({**row, "change": {"actions": ["no-op"], "before": values, "after": values}})
    for side in (plan["planned_values"], plan["prior_state"]["values"]):
        side["root_module"]["resources"].append({**row, "values": values})
    quiet(plan)
    edited(plan, "aws_iam_role.job", description="x", tags={"Team": "a"}, tags_all={"Team": "a"})


ROLES = "arn:aws:iam::123456789012:role/"


@pytest.mark.parametrize("principal, condition, effect, expected", [
    ("*", {"StringEquals": {"aws:PrincipalTag/Team": "a"}}, "Allow", Decision.REVIEW),
    ({"AWS": ROLES + "other"}, {"StringEquals": {"aws:PrincipalTag/Team": "a"}}, "Allow", Decision.REVIEW),
    ("*", {"ArnLike": {"aws:PrincipalArn": ROLES + "job-*"}}, "Allow", Decision.REVIEW),
    ("*", {"ArnLike": {"aws:PrincipalArn": ROLES + "job-*"}}, "Deny", Decision.REVIEW),
    ("*", {"StringLike": {"aws:PrincipalArn": "*:role/job-*"}}, "Deny", Decision.REVIEW),
    ("*", {"StringLike": {"aws:PrincipalArn": "*job-r?le"}}, "Deny", Decision.REVIEW),
    ("*", {"StringNotLike": {"aws:PrincipalArn": "*/breakglass-*"}}, "Deny", Decision.REVIEW),
    ({"AWS": "arn:aws:iam::123456789012:root"}, {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, "Allow", Decision.REVIEW),
    ({"AWS": "123456789012"}, {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, "Allow", Decision.REVIEW),
    ("*", {"NumericLessThan": {"s3:TlsVersion": "1.2"}}, "Deny", Decision.SAFE),
    ({"AWS": ["*"]}, {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, "Allow", Decision.REVIEW),
    ("*", {"Bool": {"aws:SecureTransport": "false"}}, "Deny", Decision.SAFE),
    ({"Service": "cloudfront.amazonaws.com"}, {"StringEquals": {"AWS:SourceArn": "arn:aws:cloudfront::1:distribution/E"}},
     "Allow", Decision.SAFE)])
def test_a_changed_role_and_a_policy_with_a_condition(principal, condition, effect, expected):
    plan = copy.deepcopy(PLAN)
    _bucket_policy(plan, principal, condition, effect)
    assert decision(plan) is expected


@pytest.mark.parametrize("name", ["abc", "q", "a.fifo", "a.b-c.fifo"])
@pytest.mark.parametrize("command", ["--queue-name={}", "sqs://{}/first", "x/{}/y", "{}"])
def test_a_short_name_inside_a_command(name, command):
    plan = json.loads(json.dumps(PLAN).replace("work-queue", name))
    everywhere(plan, "aws_ecs_task_definition.d", container_definitions=json.dumps([{"command": [command.format(name)]}]))
    assert decision(plan) is Decision.REVIEW


@pytest.mark.parametrize("pattern", ["*:role/new-*", "*/new-*", "*new-*", "arn:aws:iam::*:role/new-*"])
def test_a_new_role_that_a_condition_names_by_a_pattern(pattern):
    plan = copy.deepcopy(PLAN)
    _bucket_policy(plan, "*", {"StringLike": {"aws:PrincipalArn": pattern}}, "Deny")
    for name in ("new-role", "other"):
        change = entry(plan, "aws_iam_role.job")["change"]
        change.update(actions=["create"], before=None, after_unknown={"arn": True, "id": True})
        change["after"] = {k: v for k, v in change["after"].items() if k not in ("arn", "id", "unique_id")} | {"name": name}
        assert "aws_s3_bucket_policy.p" not in unchanged_parts(plan)
    change["after"].pop("name")
    change["after"]["name_prefix"] = "new-"
    change["after_unknown"]["name"] = True
    assert "aws_s3_bucket_policy.p" not in unchanged_parts(plan)


KEY = "0a1b2c3d-1111-2222-3333-444455556666"
KEY_ARN = "arn:aws:kms:eu-central-1:123456789012:key/" + KEY


@pytest.mark.parametrize("changed, unread", [
    (KEY, KEY_ARN), (KEY_ARN, KEY), (KEY, KEY), (KEY_ARN, KEY_ARN),
    ("alias/shop", "arn:aws:kms:eu-central-1:123456789012:alias/shop"), ("alias/shop", KEY_ARN), (KEY_ARN, "alias/shop"),
    ("arn:aws:kms:eu-central-1:123456789012:alias/shop", KEY_ARN), ("mrk-" + KEY.replace("-", ""), KEY_ARN), (KEY, "nothing"), ("alias/aws/sqs", "nothing")])
def test_a_key_outside_the_project(changed, unread):
    plan = copy.deepcopy(PLAN)
    edited(plan, "aws_sqs_queue.q", kms_master_key_id=changed)
    everywhere(plan, "aws_ecs_task_definition.d", container_definitions=json.dumps([{"environment": [{"value": unread}]}]))
    assert decision(plan) is (Decision.SAFE if changed == "alias/aws/sqs" else Decision.REVIEW)


@pytest.mark.parametrize("used", [KEY, KEY_ARN, "alias/shop", KEY_ARN.replace("key/" + KEY, "alias/shop"), "some-key"])
@pytest.mark.parametrize("actions, resource, expected", [
    ("kms:Decrypt", "*", Decision.REVIEW), ("*", "*", Decision.REVIEW),
    ("kms:Decrypt", KEY_ARN[:-4] + "*", Decision.REVIEW), ("kms:Decrypt", KEY_ARN.replace(KEY, "*"), Decision.REVIEW)])
def test_a_wildcard_permission_for_a_key_outside_the_project(used, actions, resource, expected):
    plan = copy.deepcopy(PLAN)
    edited(plan, "aws_sqs_queue.q", kms_master_key_id=used)
    _wildcard(actions, resource)(plan)
    assert decision(plan) is expected


@pytest.mark.parametrize("used", [KEY, KEY_ARN, "alias/shop", KEY_ARN.replace("key/" + KEY, "alias/shop")])
def test_a_grant_for_a_key_outside_the_project(used):
    plan = copy.deepcopy(PLAN)
    edited(plan, "aws_sqs_queue.q", kms_master_key_id=used)
    values = {"id": KEY_ARN + ":g1", "key_id": KEY_ARN, "operations": ["Decrypt"]}
    plan["resource_changes"].append({"address": "aws_kms_grant.g", "mode": "managed", "type": "aws_kms_grant", "name": "g",
                                     "change": {"actions": ["no-op"], "before": values, "after": values}})
    assert "aws_kms_grant" not in unchanged_parts(plan)
    parameter = {"id": "/shop/a", "name": "/shop/a", "type": "SecureString", "key_id": used, "value": "x", "version": 1}
    row = {"address": "aws_ssm_parameter.p", "mode": "managed", "type": "aws_ssm_parameter", "name": "p"}
    plan["resource_changes"].append({**row, "change": {"actions": ["no-op"], "before": parameter, "after": parameter}})
    assert "aws_kms_grant" not in unchanged_parts(plan)
    quiet(plan)
    plan["resource_changes"][-1]["change"] = {"actions": ["update"], "before": parameter, "after": {**parameter, "version": 2}}
    assert "aws_kms_grant" not in unchanged_parts(plan)


def test_an_alias_below_an_alias_of_the_project_is_outside():
    plan = copy.deepcopy(PLAN)
    values = {"id": "alias/shop", "name": "alias/shop", "target_key_id": "other"}
    plan["resource_changes"].append({"address": "aws_kms_alias.a", "mode": "managed", "type": "aws_kms_alias", "name": "a",
                                     "change": {"actions": ["no-op"], "before": values, "after": values}})
    edited(plan, "aws_sqs_queue.q", kms_master_key_id="alias/shop/orders")
    assert not unchanged_parts(plan)


def test_a_key_of_the_project_is_not_outside():
    plan = copy.deepcopy(PLAN)
    edited(plan, "aws_sqs_queue.q", kms_master_key_id=KEY)
    values = {"id": KEY, "key_id": KEY, "arn": KEY_ARN}
    plan["resource_changes"].append({"address": "aws_kms_key.k", "mode": "managed", "type": "aws_kms_key", "name": "k",
                                     "change": {"actions": ["no-op"], "before": values, "after": values}})
    parts = unchanged_parts(plan)
    assert UNREAD <= parts and "aws_kms_key" not in parts


def test_a_rule_that_moves_to_another_group():
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    values = {"id": "sgrule-1", "type": "ingress", "from_port": 5432, "to_port": 5432, "protocol": "tcp",
              "cidr_blocks": ["10.0.0.0/16"], "security_group_id": "sg-0aaaaaaaaaaaaaaa1"}
    change = {"actions": ["delete", "create"], "before": values, "after": {**values, "description": "x"}, "after_unknown": {}}
    plan["resource_changes"].append({"address": "aws_security_group_rule.r", "mode": "managed",
                                     "type": "aws_security_group_rule", "name": "r", "change": change})
    assert unchanged_parts(plan)
    change["after"]["security_group_id"] = "sg-0bbbbbbbbbbbbbbb2"
    assert not unchanged_parts(plan)


@pytest.mark.parametrize("before, after, safe", [
    ("egress", "ingress", False), ("ingress", "egress", True), ("ingress", "ingress", True)])
def test_a_rule_that_changes_direction(before, after, safe):
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    values = {"id": "sgrule-1", "from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/16"]}
    plan["resource_changes"].append({
        "address": "aws_security_group_rule.r", "mode": "managed", "type": "aws_security_group_rule", "name": "r",
        "change": {"actions": ["delete", "create"], "before": {**values, "type": before, "description": "a"},
                   "after": {**values, "type": after}, "after_unknown": {}}})
    assert bool(unchanged_parts(plan)) is safe


def test_the_arn_of_a_balancer_does_not_name_something_called_app():
    assert decision(json.loads(json.dumps(PLAN).replace("work-queue", "app"))) is Decision.SAFE


@pytest.mark.parametrize("setting", [None, "", "0", "true"])
def test_it_is_off_without_the_setting(monkeypatch, setting):
    ready = reduce_plan(copy.deepcopy(PLAN))
    assert decision(PLAN) is Decision.SAFE and ready[UNCHANGED_PARTS]
    monkeypatch.delenv(UNCHANGED_PARTS_SETTING)
    if setting is not None:
        monkeypatch.setenv(UNCHANGED_PARTS_SETTING, setting)
    assert decision(PLAN) is Decision.REVIEW
    assert decide(diff_of(ready)).decision is Decision.REVIEW   # also for a plan reduced elsewhere


def _rule(**values: Any) -> dict[str, Any]:
    return {"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": [], "ipv6_cidr_blocks": [],
            "prefix_list_ids": [], "security_groups": [], "self": False, "description": "", **values}


@pytest.mark.parametrize("rule", [
    _rule(cidr_blocks=["10.0.0.0/16"]), _rule(ipv6_cidr_blocks=["fd00::/64"]), _rule(prefix_list_ids=["pl-1"])])
def test_a_new_address_range_reaches_what_no_setting_names(rule):
    plan = copy.deepcopy(PLAN)
    group = entry(plan, "aws_security_group.app")["change"]["before"]
    edited(plan, "aws_security_group.app", ingress=[*group["ingress"], rule])
    assert unchanged_parts(plan) == frozenset()
    assert decision(plan) is Decision.REVIEW


@pytest.mark.parametrize("unknown, opens", [
    ({"ingress": [{"cidr_blocks": True}]}, True), ({"ingress": [{"cidr_blocks": [True]}]}, True), ({"ingress": True}, True),
    ({"ingress": [{"security_groups": [True]}]}, False), ({"arn": True}, False)])
def test_an_unknown_address_range_counts_as_open(unknown, opens):
    plan = copy.deepcopy(PLAN)
    edited(plan, "aws_security_group.app", description="x")
    entry(plan, "aws_security_group.app")["change"]["after_unknown"] = unknown
    assert (unchanged_parts(plan) == frozenset()) is opens


def test_an_old_answer_in_a_full_plan_is_not_used():
    plan = copy.deepcopy(PLAN)
    plan[UNCHANGED_PARTS] = sorted(unchanged_parts(plan))
    _hidden_in_text(plan)
    assert decision(plan) is Decision.REVIEW


def test_a_data_source_of_the_same_type_does_not_count_as_a_change():
    plan = copy.deepcopy(PLAN)
    plan["resource_changes"].append({"address": "data.aws_lb.o", "mode": "data", "type": "aws_lb", "name": "o",
                                     "change": {"actions": ["read"], "before": None, "after": {"name": "o"}}})
    assert decision(plan) is Decision.SAFE


def _created(plan: Plan, references: list[str]) -> None:
    """A new queue whose policy is not known yet and refers to these."""
    values = {"name": "new-queue", "delay_seconds": 0}
    plan["resource_changes"].append({"address": "aws_sqs_queue.n", "mode": "managed", "type": "aws_sqs_queue", "name": "n",
                                     "change": {"actions": ["create"], "before": None, "after": values,
                                                "after_unknown": {"id": True, "arn": True, "kms_master_key_id": True}}})
    plan["planned_values"]["root_module"]["resources"].append(
        {"address": "aws_sqs_queue.n", "mode": "managed", "type": "aws_sqs_queue", "name": "n", "values": values})
    plan["configuration"]["root_module"]["resources"].append(
        {"address": "aws_sqs_queue.n", "mode": "managed", "type": "aws_sqs_queue", "name": "n",
         "expressions": {"kms_master_key_id": {"references": references}}})
    quiet(plan)


@pytest.mark.parametrize("references, linked", [
    ([], False), (["aws_s3_bucket.other.id", "aws_s3_bucket.other"], False), (["var.key"], False),
    (["aws_lb.front.arn", "aws_lb.front"], True), (["local.key"], True), (["module.gone.key", "module.gone"], True),
    (["data.aws_lb.x.arn", "data.aws_lb.x"], True),
    (["data.aws_iam_policy_document.x.json", "data.aws_iam_policy_document.x"], True),
    (["data.aws_iam_policy_document.y.json", "data.aws_iam_policy_document.y"], False), (["each.value"], True)])
def test_a_value_known_after_apply_is_followed_through_the_configuration(references, linked):
    plan = copy.deepcopy(PLAN)
    _created(plan, references)
    for kind, name, expressions in (
            ("aws_lb", "x", {"name": {"constant_value": "front-lb"}}),
            ("aws_iam_policy_document", "x", {"statement": [{"resources": {"references": ["aws_lb.front.arn", "aws_lb.front"]}}]}),
            ("aws_iam_policy_document", "y", {"statement": [{"resources": {"constant_value": ["*"]}}]})):
        plan["configuration"]["root_module"]["resources"].append(
            {"address": f"data.{kind}.{name}", "mode": "data", "type": kind, "name": name, "expressions": expressions})
    assert ("aws_lb" in unchanged_parts(plan)) is not linked


LB = {"references": ["aws_lb.front.arn", "aws_lb.front"]}
VAR = {"references": ["var.x"]}


def _output(expression: Any, **call: Any) -> dict[str, Any]:
    return {"o": {"expressions": call, "module": {"resources": [], "outputs": {"a": {"expression": expression}}}}}


@pytest.mark.parametrize("inside, passed, more, linked", [
    (VAR, LB, {}, True),
    (VAR, {"references": ["aws_s3_bucket.other.arn", "aws_s3_bucket.other"]}, {}, False),
    (VAR, {"references": ["module.o.a", "module.o"]}, _output(LB), True),
    (VAR, {"references": ["module.o.a", "module.o"]}, _output({"references": ["var.z"]}, z=LB), True),
    (VAR, {"references": ["module.o"]}, _output(LB), True),
    ({"references": ["local.y"]}, LB, {}, True),
    ({"references": ["count.index"]}, LB, {}, False)])
@pytest.mark.parametrize("address", ["module.m.aws_sqs_queue.n", 'module.m["a"].aws_sqs_queue.n[0]'])
def test_links_through_modules(inside, passed, more, linked, address):
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    row = {"address": "aws_sqs_queue.n", "mode": "managed", "type": "aws_sqs_queue", "name": "n"}
    plan["resource_changes"].append({**row, "address": address, "change": {
        "actions": ["create"], "before": None, "after": {"name": "new-queue"}, "after_unknown": {"policy": True}}})
    plan["configuration"]["root_module"]["module_calls"] = {
        "m": {"expressions": {"x": passed}, "module": {"resources": [{**row, "expressions": {"policy": inside}}]}}, **more}
    assert ("aws_lb" in unchanged_parts(plan)) is not linked


def test_a_setting_called_configuration_is_not_part_of_the_plan_format():
    """An ECS cluster has such a setting, and Terraform lists it among the sensitive ones."""
    plan = copy.deepcopy(PLAN)
    entry(plan, "aws_ecs_cluster.c")["change"].update(before_sensitive={"configuration": []}, after_sensitive={"configuration": []})
    assert decision(plan) is Decision.SAFE


def test_an_open_bucket_is_still_blocked():
    plan = copy.deepcopy(PLAN)
    everyone = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:*",
                                          "Resource": ["arn:aws:s3:::blast-used-bucket/*"]}]})
    values = {"bucket": "blast-used-bucket", "policy": everyone}
    row = {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p"}
    plan["resource_changes"].append({**row, "change": {"actions": ["create"], "before": None, "after": values, "after_unknown": {"id": True}}})
    plan["planned_values"]["root_module"]["resources"].append({**row, "values": values})
    plan["configuration"]["root_module"]["resources"].append({**row, "expressions": {}})
    assert decision(plan) is not Decision.SAFE
