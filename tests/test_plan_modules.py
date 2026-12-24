"""Plan resources inside modules and with `count` or `for_each`."""

import copy
import json
import re
from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser.plan_addresses import PlanReferences, alias, parse_address, restore
from blastradius.parser.plan_parser import parse_plan_pair
from blastradius.security.decision import Decision, decide
from blastradius.security.remediation import recommend

PLANS = Path(__file__).parent / "data" / "plans"
GROUP = "module.network.aws_security_group.this[0]"
ROLE = 'module.app["blue"].aws_iam_role.this'
BUCKET = 'aws_s3_bucket.data["customers"]'


def load(name):
    return json.loads((PLANS / f"{name}.json").read_text(encoding="utf-8"))


def run(document, tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    before, after = parse_plan_pair(path)
    diff = compare(analyze(build_graph(before), "before"), analyze(build_graph(after), "after"))
    return after, diff, decide(diff)


def resources(module):
    yield from module.get("resources") or []
    for child in module.get("child_modules") or []:
        yield from resources(child)


def links(diff):
    return {(a, b) for a, b in diff.after.graph.edges if a != "INTERNET"}


def test_a_change_inside_a_module_is_blocked_with_the_full_path(tmp_path):
    _, diff, decision = run(load("modules_change"), tmp_path)
    assert decision.decision is Decision.BLOCK
    assert not diff.before.attack_paths
    assert sorted(p.nodes for p in diff.new_critical_paths) == [
        ["INTERNET", GROUP, f'module.app["blue"].aws_instance.this[{i}]', ROLE, BUCKET,
         'sensitive_data.data["customers"]'] for i in (0, 1)]


def test_the_same_infrastructure_without_a_change_has_no_new_path(tmp_path):
    document = load("modules_change")
    document["planned_values"] = copy.deepcopy(document["prior_state"]["values"])
    _, diff, decision = run(document, tmp_path)
    assert not diff.new_critical_paths and not diff.new_findings
    assert decision.decision is not Decision.BLOCK


def test_links_through_variables_and_outputs_before_ids_exist(tmp_path):
    _, diff, decision = run(load("modules_new"), tmp_path)
    assert {(GROUP, f'module.app["blue"].aws_instance.this[{i}]') for i in (0, 1)} <= links(diff)
    assert ('module.app["blue"].aws_instance.this[0]', ROLE) in links(diff)
    assert decision.decision is Decision.REVIEW  # the policy itself is unknown until apply


def test_each_key_is_never_guessed(tmp_path):
    """`swapped` uses the other key, and a plan shows it exactly like `each`."""
    _, diff, decision = run(load("each_key_new"), tmp_path)
    linked = {target for _, target in links(diff)}
    assert not any(name in target for target in linked for name in (".each[", ".swapped[", ".all"))
    assert ('aws_security_group.z["a"]', "aws_instance.one") in links(diff)
    assert {('aws_security_group.z["b"]', "aws_instance.mixed"),
            ("aws_security_group.extra", "aws_instance.mixed")} <= links(diff)
    assert decision.decision is Decision.REVIEW
    unknown = {d.resource for d in diff.after.diagnostics if d.blocks_analysis}
    assert {'aws_instance.each["a"]', 'aws_instance.swapped["b"]', "aws_instance.all"} <= unknown


def test_candidate_references_do_not_change_the_prior_state(tmp_path):
    document = load("modules_change")
    for resource in resources(document["prior_state"]["values"]["root_module"]):
        if resource["type"] == "aws_instance":
            resource["values"]["vpc_security_group_ids"] = ["sg-somewhere-else"]
            resource["values"]["security_groups"] = []
    _, diff, _ = run(document, tmp_path)
    assert not any(a == GROUP for a, _ in diff.before.graph.edges)


@pytest.mark.parametrize("name", ["modules_new", "modules_change", "each_key_new"])
def test_short_names_never_reach_a_result(name, tmp_path):
    config, diff, decision = run(load(name), tmp_path)
    shown = [diff, decision, recommend(config, diff.after.graph)]
    for result in (diff.before, diff.after):
        shown += [result.graph.graph, list(result.graph.nodes(data=True)), list(result.graph.edges(data=True))]
    assert config.aliases
    assert not re.search(r"\.m_[0-9a-f]{32}", repr(shown))


def test_a_root_resource_with_a_short_name_like_ours_is_kept_apart():
    real = "module.a.aws_iam_role.x"
    assert restore("aws_iam_role.m_1 aws_iam_role.other", {alias(real, "aws_iam_role"): real}) == (
        "aws_iam_role.m_1 aws_iam_role.other")


def test_same_name_in_two_modules_stays_separate(tmp_path):
    document = load("modules_change")
    root = document["planned_values"]["root_module"]
    network = next(m for m in root["child_modules"] if m["address"] == "module.network")
    other = json.loads(json.dumps(network).replace("module.network", "module.closed").replace("sg-", "sg-other-"))
    for resource in other["resources"]:
        if resource["type"] == "aws_security_group":
            resource["values"]["ingress"] = []
        if resource["type"] == "aws_security_group_rule":
            resource["values"]["cidr_blocks"] = ["10.0.0.0/24"]
    root["child_modules"].append(other)
    _, diff, decision = run(document, tmp_path)
    assert decision.decision is Decision.BLOCK
    assert "module.closed.aws_security_group.this[0]" in diff.after.graph
    assert not any(a == "module.closed.aws_security_group.this[0]" for a, _ in diff.after.graph.edges)


def test_a_resource_moved_into_a_module_is_not_a_new_path(tmp_path):
    """Terraform keeps the real resource, so nothing new became reachable."""
    document = load("modules_change")
    document["prior_state"]["values"] = json.loads(json.dumps(document["planned_values"]))
    prior = document["prior_state"]["values"]["root_module"]
    for resource in resources(prior):
        if resource["address"] == GROUP:
            resource["address"] = "aws_security_group.old"
            resource["name"] = "old"
            resource.pop("index", None)
    _, moved_unknown, _ = run(document, tmp_path)
    assert moved_unknown.new_critical_paths
    for change in document["resource_changes"]:
        if change["address"] == GROUP:
            change["previous_address"] = "aws_security_group.old"
    _, diff, _ = run(document, tmp_path)
    assert not diff.new_critical_paths and not diff.new_findings


@pytest.mark.parametrize("text, expected", [
    ("aws_instance.web", ((), "aws_instance", "web", None)),
    ("aws_instance.web[2]", ((), "aws_instance", "web", 2)),
    ('module.a["x.y"].module.b[0].aws_instance.web["k\\"]"]',
     ((("a", "x.y"), ("b", 0)), "aws_instance", "web", 'k"]')),
    ("aws_instance", None), ("aws_instance.web.id", None), ("aws_instance.web[x]", None),
    ("module.a", None), ("aws_instance.web extra", None), ("", None),
])
def test_addresses(text, expected):
    parsed = parse_address(text)
    assert (parsed and (parsed.modules, parsed.type, parsed.name, parsed.key)) == expected


def nested(output_references):
    return {"module_calls": {"outer": {"module": {"module_calls": {"inner": {"module": {
        "outputs": {"id": {"expression": {"references": output_references}}}}}}}}}}


GROUPS = ("aws_security_group",)


def test_references_follow_nested_modules():
    root = nested(["aws_security_group.g.id", "aws_security_group.g"])
    outer = root["module_calls"]["outer"]["module"]
    outer["outputs"] = {"id": {"expression": {"references": ["module.inner[1].id", "module.inner[1]", "module.inner"]}}}
    groups = [f"module.outer.module.inner[{i}].aws_security_group.g" for i in (0, 1)]
    found = PlanReferences(root, groups)
    assert found.targets("aws_instance.a", ["module.outer.id", "module.outer"], GROUPS) == [groups[1]]
    outer["outputs"]["id"]["expression"]["references"] = ["module.inner"]
    assert found.targets("aws_instance.a", ["module.outer.id", "module.outer"], GROUPS) is None


@pytest.mark.parametrize("references", [
    ["aws_security_group.many"], ["local.group"], ["var.root_input"], ["module.missing.id"],
    ["aws_security_group.one.id", "aws_security_group.one", "local.more"], [],
    ["aws_security_group.many[each.key]"], ['aws_security_group.many["absent"].id'],
])
def test_unproven_references_give_no_answer(references):
    found = PlanReferences({}, ["aws_security_group.one", 'aws_security_group.many["a"]',
                                'aws_security_group.many["b"]'])
    assert found.targets("aws_instance.a", references, GROUPS) is None


def test_references_that_point_at_each_other_stop():
    call = {"expressions": {"x": {"references": ["module.loop.x"]}},
            "module": {"outputs": {"x": {"expression": {"references": ["var.x"]}}}}}
    found = PlanReferences({"module_calls": {"loop": call}}, ["module.loop.aws_security_group.g"])
    assert found.targets("aws_instance.a", ["module.loop.x"], GROUPS) is None


def small_plan(groups, extra=(), **group_ids):
    """One instance that uses root group `web` and `module.net` group `g`."""
    ingress = [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]

    def group(address, name, values):
        return {"address": address, "mode": "managed", "type": "aws_security_group", "name": name,
                "values": {"name": address, **values}}
    return {
        "planned_values": {"root_module": {
            "resources": [
                group("aws_security_group.web", "web", {"id": "sg-1", "ingress": []}), *extra,
                {"address": "aws_instance.app", "mode": "managed", "type": "aws_instance", "name": "app",
                 "values": groups}],
            "child_modules": [{"address": "module.net", "resources": [
                group("module.net.aws_security_group.g", "g", {"ingress": ingress, **group_ids})]}]}},
        "configuration": {"root_module": {
            "resources": [{"address": "aws_instance.app", "expressions": {"vpc_security_group_ids": {"references": [
                "aws_security_group.web.id", "aws_security_group.web", "module.net.id", "module.net"]}}}],
            "module_calls": {"net": {"module": {"outputs": {"id": {"expression": {
                "references": ["aws_security_group.g.id", "aws_security_group.g"]}}}}}}}}}


def test_a_partly_known_list_keeps_both_links(tmp_path):
    _, diff, _ = run(small_plan({"vpc_security_group_ids": ["sg-1", None]}), tmp_path)
    assert links(diff) == {("aws_security_group.web", "aws_instance.app"),
                           ("module.net.aws_security_group.g", "aws_instance.app")}
    assert [p.nodes for p in diff.after.attack_paths] == [
        ["INTERNET", "module.net.aws_security_group.g", "aws_instance.app"]]


@pytest.mark.parametrize("ids, expected", [([], set()), (["sg-1"], {("aws_security_group.web", "aws_instance.app")})])
def test_known_values_win_over_everything_the_expression_mentions(ids, expected, tmp_path):
    """`var.open ? [web, module.net.id] : []` mentions both groups whatever it gives."""
    _, diff, _ = run(small_plan({"vpc_security_group_ids": ids}, id="sg-2"), tmp_path)
    assert links(diff) == expected


def test_a_root_resource_named_like_an_alias_stays_separate(tmp_path):
    real = "module.net.aws_security_group.g"
    name = alias(real, "aws_security_group").split(".")[1]
    twin = {"address": f"aws_security_group.{name}", "mode": "managed", "type": "aws_security_group", "name": name,
            "values": {"id": "sg-9", "name": "twin", "ingress": []}}
    _, diff, _ = run(small_plan({"vpc_security_group_ids": ["sg-2"]}, [twin], id="sg-2"), tmp_path)
    assert {real, f"aws_security_group.{name}", "aws_security_group.web"} <= set(diff.after.graph)
    assert links(diff) == {(real, "aws_instance.app")}
    assert not any(d.code == "DUPLICATE_ADDRESS" for d in diff.after.diagnostics)
