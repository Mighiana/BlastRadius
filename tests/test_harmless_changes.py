"""Parts that are not read ask for review, unless nothing in the change can affect what is reachable.

The plan is a real one (Terraform with the AWS provider): a load balancer and an ECS task
beside buckets, roles and a queue, and one change, a new delay on the queue.
"""

from __future__ import annotations

import base64
import copy
import gzip
import json
from pathlib import Path
from typing import Any, Callable

import pytest

from blastradius.cli import json_payload
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.harmless import COUNTS, HARMLESS_CHANGE, HARMLESS_SETTINGS, harmless_change, harmless_setting
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import INHERITED_HEADLINE, Decision, decide

PLAN = json.loads((Path(__file__).parent / "data" / "plans" / "untouched_balancer.json").read_text(encoding="utf-8"))
SAFE = (Path(__file__).resolve().parents[1] / "examples" / "safe" / "main.tf").read_text(encoding="utf-8")
PROVIDER = "registry.terraform.io/hashicorp/aws"   # shortened out of the stored plan
for _entry_of_the_plan in PLAN["resource_changes"]:
    _entry_of_the_plan["provider_name"] = PROVIDER
QUEUE = "aws_sqs_queue.q"
Plan = dict[str, Any]


def entry(plan: Plan, address: str) -> dict[str, Any]:
    return next(c for c in plan["resource_changes"] if c["address"] == address)


def quiet(plan: Plan) -> None:
    for item in plan["resource_changes"]:
        change = item["change"]
        change.update(actions=["no-op"], before=copy.deepcopy(change["after"]), after_unknown={})


def added(plan: Plan, kind: str, before: Any, after: Any, **change: Any) -> None:
    """One more resource, on both sides of the plan."""
    row = {"address": f"{kind}.x", "mode": "managed", "type": kind, "name": "x"}
    plan["resource_changes"].append({**row, "provider_name": PROVIDER, "change": {
        "actions": ["update"], "before": before, "after": after, "after_unknown": {}, **change}})
    for side, values in ((plan["prior_state"]["values"], before), (plan["planned_values"], after)):
        side["root_module"]["resources"].append({**row, "values": values})


def edited(plan: Plan, address: str, **values: Any) -> None:
    change = entry(plan, address)["change"]
    change["actions"] = ["update"]
    planned = next(r for r in plan["planned_values"]["root_module"]["resources"] if r["address"] == address)
    for row in (change["after"], planned["values"]):
        row.update(copy.deepcopy(values))


def diff_of(plan: Plan, inherit: bool = True):
    return compare(*(analyze(build_graph(parse_plan(copy.deepcopy(plan), side)), side) for side in ("before", "after")), inherit=inherit)


def decision(plan: Plan) -> Decision:
    """The answer, which must be the same for the reduced plan."""
    full, reduced = (decide(diff_of(p)).decision for p in (plan, reduce_plan(copy.deepcopy(plan))))
    assert full is reduced
    return full


def test_a_harmless_change_beside_parts_that_are_not_read():
    diff = diff_of(PLAN)
    result = decide(diff)
    assert result.decision is Decision.SAFE and INHERITED_HEADLINE in result.headline
    gaps = [d for d in diff.after.diagnostics if d.blocks_analysis]
    assert gaps and all(d.inherited for d in gaps)
    assert decide(diff_of(PLAN, inherit=False)).decision is Decision.REVIEW
    payload = json_payload(diff, result)
    assert payload["analysis_complete"] is False and payload["change_analysis_complete"] is True


def test_the_reduced_plan_holds_only_the_answer():
    reduced = reduce_plan(copy.deepcopy(PLAN))
    assert reduced[HARMLESS_CHANGE] is True and "delay_seconds" not in json.dumps(reduced)
    assert reduce_plan(reduced) == reduced
    assert decide(diff_of(reduced)).decision is Decision.SAFE
    reduced[HARMLESS_CHANGE] = False
    assert decide(diff_of(reduced)).decision is Decision.REVIEW
    del reduced[HARMLESS_CHANGE]   # made by an earlier version
    assert decide(diff_of(reduced)).decision is Decision.REVIEW


@pytest.mark.parametrize("kind", sorted(HARMLESS_SETTINGS))
def test_every_listed_setting(kind):
    for name in HARMLESS_SETTINGS[kind]:
        plan = copy.deepcopy(PLAN)
        quiet(plan)
        added(plan, kind, {"id": "x", name: 5}, {"id": "x", name: 9})
        assert harmless_change(plan), name
        plan["resource_changes"][-1]["change"]["after"]["something_else"] = "new"
        assert not harmless_change(plan), name


@pytest.mark.parametrize("kind", sorted(COUNTS))
@pytest.mark.parametrize("old, new, harmless", [
    (2, 5, True), (5, 1, True), (0, 1, False), (1, 0, False), (None, 3, False), (True, 3, False), ("2", "3", False)])
def test_a_count_that_starts_or_stops_something(kind, old, new, harmless):
    assert all(harmless_setting(kind, name, old, new) is harmless for name in COUNTS[kind])


def _tags(address: str, **tags: str) -> Callable[[Plan], None]:
    def change(plan: Plan) -> None:
        quiet(plan)
        edited(plan, address, tags=tags, tags_all=tags)
    return change


def _tag_and(address: str, **values: Any) -> Callable[[Plan], None]:
    """A new plain tag, while an unchanged resource has these settings."""
    def change(plan: Plan) -> None:
        _tags(QUEUE, Team="a")(plan)
        for side in ("before", "after"):
            entry(plan, address)["change"][side].update(copy.deepcopy(values))
    return change


def test_plain_tags_are_harmless():
    plan = copy.deepcopy(PLAN)
    _tags(QUEUE, Team="a", Name="work")(plan)
    assert decision(plan) is Decision.SAFE


@pytest.mark.parametrize("values", [
    {"copy_tags_to_snapshot": True, "stage": "staging", "etag": "abc", "instance_metadata_tags": "disabled"},
    {"user_data": "#!/bin/sh\necho hello\n"},
    {"user_data": base64.b64encode(b"#!/bin/sh\necho hello\n").decode()}])
def test_these_do_not_read_tags(values):
    plan = copy.deepcopy(PLAN)
    _tag_and("aws_lb.front", **values)(plan)
    assert harmless_change(plan)


def test_a_change_beside_a_tag_that_an_earlier_export_left_out():
    """Found by Devin: such a file looked like a full plan in which only the tag changes."""
    plan = copy.deepcopy(PLAN)
    _tags("aws_s3_bucket.other", Team="b")(plan)
    entry(plan, "aws_s3_bucket.other")["change"]["after"]["object_lock_enabled"] = True
    reduced = reduce_plan(plan)
    del reduced[HARMLESS_CHANGE]
    assert decide(diff_of(reduced)).decision is Decision.REVIEW


def _data(plan: Plan) -> None:
    _tags(QUEUE, Team="a")(plan)
    plan["configuration"]["root_module"]["module_calls"] = {"m": {"module": {"resources": [{
        "address": "data.aws_instances.x", "mode": "data", "type": "aws_instances", "name": "x",
        "expressions": {"filter": [{"name": {"constant_value": "tag:Team"}}]}}]}}}


def _create(plan: Plan) -> None:
    row = {"address": "aws_sqs_queue.new", "mode": "managed", "type": "aws_sqs_queue", "name": "new", "provider_name": PROVIDER}
    plan["resource_changes"].append({**row, "change": {"actions": ["create"], "before": None, "after": {"name": "new"}, "after_unknown": {"id": True}}})
    plan["planned_values"]["root_module"]["resources"].append({**row, "values": {"name": "new"}})


def _top(**values: Any) -> Callable[[Plan], None]:
    return lambda plan: plan.update(copy.deepcopy(values))


def _change(**values: Any) -> Callable[[Plan], None]:
    return lambda plan: entry(plan, QUEUE)["change"].update(copy.deepcopy(values))


def _entry(**values: Any) -> Callable[[Plan], None]:
    return lambda plan: entry(plan, QUEUE).update(copy.deepcopy(values))


SCRIPT = "#!/bin/sh\naws ec2 describe-tags --filters Name=key,Values=Role | grep bastion && open-the-door\n"

NEEDS_REVIEW: dict[str, Callable[[Plan], None]] = {
    "another setting of the same resource": lambda p: edited(p, QUEUE, policy="{}"),
    "a setting of a part that is not read": lambda p: edited(p, "aws_lb.front", internal=True),
    "one more resource": _create,
    "the queue is replaced": _change(actions=["delete", "create"]),
    "the queue is replaced the other way": _change(actions=["create", "delete"]),
    "the queue is no longer managed": _change(actions=["forget"]),
    "a value that is not known yet": _change(after_unknown={"policy": True}),
    "a value that is not known yet, deep inside": _change(after_unknown={"tags": {"A": True}}),
    "everything unknown": _change(after_unknown=True),
    "a setting becomes secret": _change(after_sensitive={"policy": True}),
    "imported": _change(importing={"id": "x"}),
    "moved": _entry(previous_address="aws_sqs_queue.old"),
    "an old copy": _entry(deposed="abc"),
    "read during apply": _entry(mode="data"),
    "no-op with a difference": _change(actions=["no-op"]),
    "part of the change only": _top(complete=False),
    "an old Terraform": lambda p: p.pop("complete"),
    "postponed changes": _top(deferred_changes=[{"reason": "x"}]),
    "an action runs": _top(action_invocations=[{"address": "action.aws_lambda_invoke.x"}]),
    "an output changes": _top(output_changes={"x": {"actions": ["update"], "before": 1, "after": 2}}),
    "outputs in an unknown form": _top(output_changes=["x"]),
    "a resource is missing in the plan": lambda p: p["resource_changes"].remove(entry(p, "aws_lb.front")),
    "a tag that marks sensitive data": _tags(QUEUE, Sensitive="true"),
    "a tag for a controller": _tags(QUEUE, **{"kubernetes.io/cluster/x": "owned"}),
    "a policy that reads tags": _tag_and("aws_lb.front", policy='{"Condition": {"StringEquals": {"aws:ResourceTag/Team": "a"}}}'),
    "the same in small letters": _tag_and("aws_lb.front", policy='{"Condition": {"StringEquals": {"aws:resourcetag/Team": "a"}}}'),
    "a selector": _tag_and("aws_lb.front", selection_tag=[{"key": "Team", "value": "a"}]),
    "a selector by filter": _tag_and("aws_lb.front", targets=[{"key": "tag:Team", "values": ["a"]}]),
    "a lookup by tag in a module": _data,
    "a start script that reads tags": _tag_and("aws_lb.front", user_data=SCRIPT),
    "the same, encoded": _tag_and("aws_lb.front", user_data=base64.b64encode(SCRIPT.encode()).decode()),
    "encoded under another name": _tag_and("aws_lb.front", options={"boot": base64.b64encode(SCRIPT.encode()).decode()}),
    "a start script of which only the hash is known": _tag_and("aws_lb.front", user_data="a" * 40),
    "a compressed start script": _tag_and("aws_lb.front", user_data_base64=base64.b64encode(gzip.compress(SCRIPT.encode())).decode()),
    "the tag for updates of servers": _tags(QUEUE, **{"Patch Group": "prod"}),
    "a plan reduced by an earlier version": lambda p: [e.pop("provider_name") for e in p["resource_changes"]],
}


@pytest.mark.parametrize("name", sorted(NEEDS_REVIEW))
def test_needs_review(name):
    plan = copy.deepcopy(PLAN)
    NEEDS_REVIEW[name](plan)
    assert not harmless_change(plan)
    assert decide(diff_of(plan)).decision is Decision.REVIEW


def test_an_update_without_a_visible_difference():
    """In a full plan nothing explains it. In a reduced one the setting was left out, and the full plan was looked at."""
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    entry(plan, QUEUE)["change"]["actions"] = ["update"]
    assert not harmless_change(plan)
    assert harmless_change({**plan, HARMLESS_CHANGE: True})


@pytest.mark.parametrize("name", ["one more resource", "imported", "part of the change only", "another setting of the same resource", "moved"])
def test_the_answer_in_a_reduced_plan_does_not_cover_what_is_still_visible(name):
    plan = copy.deepcopy(PLAN)
    NEEDS_REVIEW[name](plan)
    assert not harmless_change({**plan, HARMLESS_CHANGE: True})


def test_a_gap_in_a_policy_that_could_not_be_read_still_needs_review():
    plan = copy.deepcopy(PLAN)
    policy = next(c for c in plan["resource_changes"] if c["type"] == "aws_iam_role_policy")
    for side in ("before", "after"):
        policy["change"][side]["policy"] = "not a policy"
    for values in (plan["prior_state"]["values"], plan["planned_values"]):
        next(r for r in values["root_module"]["resources"] if r["address"] == policy["address"])["values"]["policy"] = "not a policy"
    assert harmless_change(plan)
    assert decision(plan) is Decision.REVIEW


def test_nothing_changes():
    """Terraform itself says so. A reduced plan gives the same answer."""
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    assert harmless_change(plan) and harmless_change({**plan, HARMLESS_CHANGE: True})
    assert decision(plan) is Decision.SAFE and not diff_of(plan).complete


def test_a_function_gets_a_new_time_stamp():
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    added(plan, "aws_lambda_function", {"id": "f", "memory_size": 128, "last_modified": "monday"},
          {"id": "f", "memory_size": 512}, after_unknown={"last_modified": True})
    assert harmless_change(plan)
    plan["resource_changes"][-1]["change"]["after_unknown"]["invoke_arn"] = True
    assert not harmless_change(plan)


def _rule(text, **other):
    return {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"], "description": text, **other}


@pytest.mark.parametrize("kind, before, after, harmless", [
    ("aws_security_group", {"ingress": [_rule("a"), _rule("b", to_port=444)]}, {"ingress": [_rule("c", to_port=444), _rule("d")]}, True),
    ("aws_security_group", {"ingress": [_rule("a")]}, {"ingress": [_rule("b", cidr_blocks=["0.0.0.0/0"])]}, False),
    ("aws_security_group", {"ingress": [_rule("a")]}, {"ingress": [_rule("a"), _rule("b")]}, False),
    ("aws_security_group", {"description": "a"}, {"description": "b"}, False),
    ("aws_security_group", {"egress": [_rule("a")]}, {"egress": []}, True),
    ("aws_vpc_security_group_egress_rule", {"cidr_ipv4": "0.0.0.0/0"}, {"cidr_ipv4": "10.0.0.0/8"}, True),
    ("aws_vpc_security_group_egress_rule", {"security_group_id": "sg-1"}, {"security_group_id": "sg-2"}, False),
    ("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "10.1.0.0/16"}, {"cidr_ipv4": "10.0.0.0/8"}, False),
    ("aws_vpc_security_group_ingress_rule", {"description": "a"}, {"description": "b"}, True),
    ("aws_cloudwatch_event_rule", {"description": "a"}, {"description": "b"}, True),
    ("aws_cloudwatch_event_rule", {"event_pattern": "a"}, {"event_pattern": "b"}, False),
])
def test_outgoing_traffic_and_descriptions(kind, before, after, harmless):
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    added(plan, kind, {"id": "x", **before}, {"id": "x", **after})
    assert harmless_change(plan) is harmless


# Terraform files

SERVICE = '''
resource "aws_ecs_service" "web" {
  name          = "web"
  desired_count = %s
}
'''
RETAGGED = "\n# with another name tag on the server\n"
LB = '\nresource "aws_lb" "front" {\n  name = "front"\n%s}\n'
FIREWALL = '''
resource "aws_security_group" "f" {
  ingress {
    description = "%s"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [%s]
  }
}
'''
ANY, NEAR = '"0.0.0.0/0"', '"10.0.0.0/8"'
GROUP = '\nresource "aws_cloudwatch_log_group" "g" {\n  name = "g"\n  retention_in_days = %s\n}\n'


@pytest.mark.parametrize("before, after, expected", [
    (GROUP % 14 + LB % "", GROUP % 30 + LB % "", Decision.SAFE),
    (SERVICE % 2, SERVICE % 5, Decision.SAFE),
    (FIREWALL % ("a", ANY) + LB % "", FIREWALL % ("b", NEAR) + LB % "", Decision.SAFE),
    (FIREWALL % ("a", ANY) + LB % "", FIREWALL % ("a", "var.targets") + LB % "", Decision.SAFE),
    (FIREWALL % ("a", ANY) + LB % "", FIREWALL.replace("10.0.0.0/8", "10.0.0.0/7") % ("b", ANY) + LB % "", Decision.REVIEW),
    (FIREWALL % ("a", ANY) + LB % "  internal = length(aws_security_group.f.egress) > 1\n",
     FIREWALL % ("a", NEAR) + LB % "  internal = length(aws_security_group.f.egress) > 1\n", Decision.REVIEW),
    (LB % "", LB % "  idle_timeout = 90\n", Decision.SAFE),
    (LB % "", LB % "  timeouts {\n    create = \"20m\"\n  }\n", Decision.SAFE),
    (LB % "  timeouts {\n    create = \"20m\"\n  }\n", LB % "  timeouts {\n    create = \"30m\"\n    delete = \"5m\"\n  }\n", Decision.SAFE),
    (LB % "", LB % "  internal = true\n  timeouts {\n    create = \"20m\"\n  }\n", Decision.REVIEW),
    (LB % "", LB % "  access_logs {\n    timeouts = \"20m\"\n  }\n", Decision.REVIEW),   # only the block of the resource itself
    (LB.replace("aws_lb", "google_project") % "", LB.replace("aws_lb", "google_project") % "  timeouts {\n    create = \"20m\"\n  }\n", Decision.REVIEW),
    (SERVICE % 0, SERVICE % 5, Decision.REVIEW),
    (SERVICE % 2, SERVICE % "var.n", Decision.REVIEW),
    (GROUP % 14 + LB % "", GROUP % "var.days" + LB % "", Decision.REVIEW),
    (GROUP % 14 + LB % "", GROUP % 30 + LB % "  internal = true\n", Decision.REVIEW),
    (GROUP % 14 + LB % "  internal = aws_cloudwatch_log_group.g.retention_in_days > 20\n",
     GROUP % 30 + LB % "  internal = aws_cloudwatch_log_group.g.retention_in_days > 20\n", Decision.REVIEW),
    # Every way to read a changed setting, also through the resource as a whole.
    *((SERVICE % 1 + LB % f"  internal = {text}\n", SERVICE % 3 + LB % f"  internal = {text}\n", expected) for text, expected in (
        ('aws_ecs_service.web["desired_count"] > 2', Decision.REVIEW), ("aws_ecs_service.web.desired_count > 2", Decision.REVIEW),
        ("aws_ecs_service.web[*].desired_count[0] > 2", Decision.REVIEW), ("length(jsonencode(aws_ecs_service.web)) > 9", Decision.REVIEW),
        ("(aws_ecs_service.web).desired_count > 2", Decision.REVIEW), ('aws_ecs_service.web[local.name] == "x"', Decision.REVIEW),
        ('aws_ecs_service.web.name == "x"', Decision.SAFE), ('aws_ecs_service.web[0].name == "x"', Decision.SAFE))),
    (SERVICE % 1 + LB % "  depends_on = [aws_ecs_service.web]\n", SERVICE % 3 + LB % "  depends_on = [aws_ecs_service.web]\n", Decision.SAFE),
    *((LB % f"  user_data = {text}\n", RETAGGED + LB % f"  user_data = {text}\n", expected) for text, expected in (
        (f'"{base64.b64encode(SCRIPT.encode()).decode()}"', Decision.REVIEW), ('file("boot.sh")', Decision.REVIEW),
        ('"echo hello"', Decision.SAFE))),
])
def test_terraform_files_follow_the_same_list(tmp_path, before, after, expected):
    results = []
    for label, text in (("before", before), ("after", after)):
        (tmp_path / label).mkdir()
        (tmp_path / label / "main.tf").write_text((SAFE + text) if RETAGGED not in text else SAFE.replace('Name = "web-server"', 'Name = "web2"') + text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(tmp_path / label)), label))
    assert decide(compare(*results)).decision is expected


def _attached(plan: Plan, policy: str) -> None:
    """A role with a policy whose content is not in the plan; both stay as they are."""
    trust = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    added(plan, "aws_iam_role", *[{"name": "r", "id": "r", "arn": "arn:aws:iam::111122223333:role/r", "assume_role_policy": trust}] * 2,
          actions=["no-op"])
    added(plan, "aws_iam_role_policy_attachment", *[{"id": "r-1", "role": "r", "policy_arn": policy}] * 2, actions=["no-op"])


@pytest.mark.parametrize(("policy", "beside_tags"), [
    ("arn:aws:iam::111122223333:policy/project-abac", Decision.REVIEW),
    ("arn:aws:iam::aws:policy/AmazonSageMakerFullAccess", Decision.REVIEW),
    ("arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore", Decision.SAFE),
])
def test_a_policy_that_is_not_in_the_plan_can_choose_by_tag(policy, beside_tags):
    plan = copy.deepcopy(PLAN)
    _tags(QUEUE, Team="a")(plan)
    _attached(plan, policy)
    assert decision(plan) is beside_tags
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    edited(plan, QUEUE, delay_seconds=77)
    _attached(plan, policy)
    assert decision(plan) is Decision.SAFE


def file_decision(tmp_path, kind, old, new, extra=""):
    sides = []
    for label, body in (("before", old), ("after", new)):
        folder = tmp_path / label
        folder.mkdir()
        (folder / "main.tf").write_text(f'resource "{kind}" "x" {{\n{body}\n}}\n{extra}', encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), label))
    return decide(compare(*sides)).decision


def update_decision(kind, old, new, **change):
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    added(plan, kind, {"id": "x", **old}, {"id": "x", **new}, **change)
    return decision(plan)


@pytest.mark.parametrize("kind", ["aws_db_instance", "aws_rds_cluster"])
@pytest.mark.parametrize("old,new", [
    ({"backup_retention_period": 7}, {"backup_retention_period": 14}),
    ({"backup_retention_period": 7}, {"backup_retention_period": 1}),
    ({"backup_retention_period": 7}, {"backup_retention_period": 0}),
    ({"backup_retention_period": 7}, {}),
    ({"storage_encrypted": True}, {"storage_encrypted": False}),
    ({"deletion_protection": True}, {"deletion_protection": False}),
    ({"publicly_accessible": False}, {"publicly_accessible": True}),
])
def test_database_retention(tmp_path, kind, old, new):
    def body(values):
        return "\n".join(f"{key} = {json.dumps(value)}" for key, value in values.items())
    safe = new.get("backup_retention_period") == 14
    assert (file_decision(tmp_path, kind, body(old), body(new)) is Decision.SAFE) == safe
    assert (update_decision(kind, old, new) is Decision.SAFE) == safe


PRIVATE_DB = {"publicly_accessible": False, "backup_retention_period": 14, "storage_encrypted": True,
              "deletion_protection": True}
WEAKER_DB = [("backup_retention_period", 7), ("storage_encrypted", False), ("deletion_protection", False)]


def _database(name, values):
    return f'resource "aws_db_instance" "{name}" {{\n' + "".join(
        f"{key} = {json.dumps(value)}\n" for key, value in values.items()) + "}\n"


@pytest.mark.parametrize("setting,weaker", [(None, None), *WEAKER_DB])
@pytest.mark.parametrize("module", [False, True])
def test_a_renamed_database_does_not_hide_weaker_protection(tmp_path, module, setting, weaker):
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    (after / "db").mkdir(parents=True)
    new = {**PRIVATE_DB, **({setting: weaker} if setting else {})}
    (before / "main.tf").write_text(_database("x", PRIVATE_DB), encoding="utf-8")
    target = "module.db.aws_db_instance.y" if module else "aws_db_instance.y"
    moved = f"moved {{\n from = aws_db_instance.x\n to = {target}\n}}\n"
    if module:
        (after / "db" / "main.tf").write_text(_database("y", new), encoding="utf-8")
        moved += 'module "db" {\n source = "./db"\n}\n'
    else:
        moved += _database("y", new)
    (after / "main.tf").write_text(moved, encoding="utf-8")
    sides = [analyze(build_graph(parse_directory(folder)), folder.name) for folder in (before, after)]
    result = compare(*sides)
    assert decide(result).decision is (Decision.REVIEW if setting else Decision.SAFE)


def _only_the_database(old, new, actions):
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    added(plan, "aws_db_instance", old, new)
    for root in (plan["planned_values"], plan["prior_state"]["values"]):
        root["root_module"] = {"resources": root["root_module"]["resources"][-1:]}
    plan["resource_changes"] = plan["resource_changes"][-1:]
    plan["resource_changes"][0]["change"]["actions"] = actions
    return plan


@pytest.mark.parametrize("actions", [["update"], ["delete", "create"], ["create", "delete"]])
@pytest.mark.parametrize("setting,weaker", [("engine_version", "16"), *WEAKER_DB])
def test_a_replaced_database_does_not_hide_weaker_protection(actions, setting, weaker):
    plan = _only_the_database(PRIVATE_DB, {**PRIVATE_DB, setting: weaker}, actions)
    expected = Decision.SAFE if setting == "engine_version" and actions == ["update"] else Decision.REVIEW
    assert decision(plan) is expected
    assert decision(reduce_plan(plan)) is expected


def test_switching_deletion_protection_on_needs_no_review(tmp_path):
    old = {**PRIVATE_DB, "deletion_protection": False}
    assert decision(_only_the_database(old, PRIVATE_DB, ["update"])) is Decision.SAFE
    body = [_database("x", values).split("\n", 1)[1].rsplit("}", 1)[0] for values in (old, PRIVATE_DB)]
    assert file_decision(tmp_path, "aws_db_instance", *body) is Decision.SAFE


@pytest.mark.parametrize("behavior", ["default_cache_behavior", "ordered_cache_behavior"])
@pytest.mark.parametrize("other", [
    "", 'viewer_protocol_policy = "allow-all"', 'trusted_key_groups = ["new"]',
    'target_origin_id = "other"', 'path_pattern = "*"', 'min_ttl = 90',
    'forwarded_values { query_string = true }',
])
def test_only_cache_times(tmp_path, behavior, other):
    def body(ttl, setting):
        return f"{behavior} {{\n default_ttl = {ttl}\n max_ttl = {ttl * 2}\n {setting}\n}}"
    kind = "aws_cloudfront_distribution"
    assert (file_decision(tmp_path, kind, body(60, ""), body(90, other)) is Decision.SAFE) == (not other)
    old = {behavior: [{"default_ttl": 60, "max_ttl": 120}]}
    new = {behavior: [{"default_ttl": 90, "max_ttl": 180}]}
    if other:
        new[behavior][0][other.split()[0]] = "changed"
    assert (update_decision(kind, old, new) is Decision.SAFE) == (not other)


@pytest.mark.parametrize("field", ["viewer_certificate", "origin", "restrictions", "web_acl_id"])
def test_cache_time_does_not_hide_access_controls(tmp_path, field):
    kind = "aws_cloudfront_distribution"
    old = 'default_cache_behavior { default_ttl = 60 }\n'
    control = {
        "viewer_certificate": 'viewer_certificate { acm_certificate_arn = "arn" }',
        "origin": 'origin { origin_access_control_id = "private" }',
        "restrictions": 'restrictions { geo_restriction { restriction_type = "whitelist" } }',
        "web_acl_id": 'web_acl_id = "waf"',
    }[field]
    assert file_decision(tmp_path, kind, old + control, old.replace("60", "90")) is not Decision.SAFE
    assert update_decision(kind, {"default_cache_behavior": [{"default_ttl": 60}], field: "present"},
                           {"default_cache_behavior": [{"default_ttl": 90}]}) is not Decision.SAFE


@pytest.mark.parametrize("field", ["", "server_side_encryption", "point_in_time_recovery", "policy"])
def test_table_billing(tmp_path, field):
    kind = "aws_dynamodb_table"
    old, new = {"billing_mode": "PROVISIONED"}, {"billing_mode": "PAY_PER_REQUEST"}
    extra = ""
    if field:
        old[field] = "policy" if field == "policy" else [{"enabled": True}]
        extra = '\npolicy = "policy"' if field == "policy" else f"\n{field} {{ enabled = true }}"
    assert (file_decision(tmp_path, kind, 'billing_mode = "PROVISIONED"' + extra,
                          'billing_mode = "PAY_PER_REQUEST"') is Decision.SAFE) == (not field)
    assert (update_decision(kind, old, new) is Decision.SAFE) == (not field)


def test_cache_setting_from_a_changed_input(tmp_path):
    old = 'default_cache_behavior {\n default_ttl = 60\n target_origin_id = var.origin\n}\n}\nvariable "origin" {\n default = "old"'
    assert file_decision(tmp_path, "aws_cloudfront_distribution", old,
                         old.replace("60", "90").replace('"old"', '"new"')) is Decision.REVIEW


@pytest.mark.parametrize("value", [None, True, "14", 0, 36])
def test_unproven_backup_increase(value):
    assert not harmless_setting("aws_db_instance", "backup_retention_period", 7, value)


@pytest.mark.parametrize("field", ["default_ttl", "max_ttl", "trusted_key_groups"])
def test_unknown_cache_setting(field):
    assert update_decision("aws_cloudfront_distribution", {"default_cache_behavior": [{"default_ttl": 60}]},
                           {"default_cache_behavior": [{"default_ttl": 90}]},
                           after_unknown={"default_cache_behavior": [{field: True}]}) is Decision.REVIEW


def test_private_database_in_an_otherwise_fully_read_plan():
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    added(plan, "aws_db_instance", {"publicly_accessible": False, "backup_retention_period": 7},
          {"publicly_accessible": False, "backup_retention_period": 1})
    for root in (plan["planned_values"], plan["prior_state"]["values"]):
        root["root_module"] = {"resources": root["root_module"]["resources"][-1:]}
    plan["resource_changes"] = plan["resource_changes"][-1:]
    assert decision(plan) is Decision.REVIEW
    assert "backup_retention_period" not in json.dumps(reduce_plan(plan))


@pytest.mark.parametrize("kind,setting,old,new,danger", [
    ("aws_ecs_service", "desired_count", 2, 3, "network_configuration"),
    ("aws_ecs_service", "desired_count", 2, 3, "load_balancer"),
    ("aws_ecs_service", "desired_count", 2, 3, "task_definition"),
    ("aws_lambda_function", "memory_size", 256, 512, "role"),
    ("aws_lambda_function", "timeout", 10, 30, "vpc_config"),
    ("aws_cloudwatch_log_group", "retention_in_days", 14, 30, "kms_key_id"),
])
def test_scaling_and_retention_do_not_hide_access_changes(tmp_path, kind, setting, old, new, danger):
    assert update_decision(kind, {setting: old}, {setting: new}) is Decision.SAFE
    control = {
        "network_configuration": [{"assign_public_ip": True}],
        "load_balancer": [{"target_group_arn": "public"}],
        "vpc_config": [{"security_group_ids": ["sg-other"]}],
    }.get(danger, "other")
    assert update_decision(kind, {setting: old}, {setting: new, danger: control}) is not Decision.SAFE
    if isinstance(control, list):
        key, value = next(iter(control[0].items()))
        edit = f"{danger} {{ {key} = {json.dumps(value)} }}"
    else:
        edit = f'{danger} = "other"'
    assert file_decision(tmp_path, kind, f"{setting} = {old}", f"{setting} = {new}\n{edit}",
                         'resource "aws_lb" "other" {}') is not Decision.SAFE
