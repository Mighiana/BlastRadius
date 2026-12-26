"""Compare the same network changes in files and both plan formats."""

import json

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser.plan_parser import parse_plan
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from tests.test_direct_exposure import _entry, _hcl_diff

TABLE = "aws_route_table.t"
SERVER = "aws_instance.s"
ASSOC = "aws_eip_association.a"


def files(resources):
    def value(item):
        if isinstance(item, str) and item.startswith(("aws_", "var.", "data.")):
            return item
        return json.dumps(item)

    text = ""
    for address, attrs in resources.items():
        kind, name = address.split(".")
        text += f'resource "{kind}" "{name}" {{\n'
        for key, item in attrs.items():
            if key == "route":
                for route in item:
                    text += "route {\n" + "".join(f"{k} = {value(v)}\n" for k, v in route.items()) + "}\n"
            elif key != "id":
                text += f"{key} = {value(item)}\n"
        text += "}\n"
    return text


@pytest.fixture(params=["files", "full", "reduced"])
def check(request, tmp_path):
    def root(resources):
        ids = {key + ".id": attrs["id"] for key, attrs in resources.items() if "id" in attrs}
        return {"root_module": {"resources": [
            _entry(*key.split("."), {k: ids.get(str(v), v) for k, v in attrs.items()})
            for key, attrs in resources.items()]}}

    def run(before, after, expected):
        if request.param == "files":
            diff = _hcl_diff(tmp_path, files(before), files(after))
        else:
            plan = {"prior_state": {"values": root(before)}, "planned_values": root(after)}
            if request.param == "reduced":
                plan = reduce_plan(plan)
            diff = compare(*(analyze(build_graph(parse_plan(plan, side))) for side in ("before", "after")))
        assert decide(diff).decision is expected
        return diff
    return run


@pytest.mark.parametrize("key,target", [
    ("instance_id", "i-outside"), ("network_interface_id", "eni-outside"),
    ("instance_id", "var.server"), ("instance_id", "data.aws_instance.other.id"),
])
def test_unmatched_association(check, key, target):
    check({}, {ASSOC: {key: target}}, Decision.REVIEW)


@pytest.mark.parametrize("key", ["instance_id", "network_interface_id"])
def test_retarget_association(check, key):
    check({ASSOC: {key: "old"}}, {ASSOC: {key: "new"}}, Decision.REVIEW)


def test_default_table_unread_change(check):
    table = "aws_default_route_table.t"
    check({table: {}}, {table: {"propagating_vgws": ["vgw-1"]}}, Decision.REVIEW)
    check({table: {}}, {table: {"tags": {"Name": "app"}}}, Decision.SAFE)


def standalone(cidr):
    key = "ipv6_cidr_block" if ":" in cidr else "cidr_block"
    return {"route_table_id": TABLE + ".id", "destination_" + key: cidr, "gateway_id": "igw-1"}


BASE = {TABLE: {"id": "rtb-1"}}


def test_move_route_between_forms(check):
    external = {**BASE, "aws_route.r": standalone("0.0.0.0/0")}
    inline = {TABLE: {**BASE[TABLE], "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}}
    check(external, inline, Decision.SAFE)
    check(inline, external, Decision.SAFE)


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0"])
def test_new_route_existing_table(check, cidr):
    after = {**BASE, "aws_route.r": standalone(cidr)}
    check({}, after, Decision.SAFE)
    check(BASE, after, Decision.REVIEW)


@pytest.mark.parametrize("kind,key", [("aws_eip.x", "instance"), (ASSOC, "instance_id")])
def test_new_attachment_existing_server(check, kind, key):
    server = {SERVER: {"id": "i-1"}}
    after = {**server, kind: {key: SERVER + ".id"}}
    check({}, after, Decision.SAFE)
    check(server, after, Decision.REVIEW)


@pytest.mark.parametrize("table", ["rtb-outside", "var.table"])
def test_new_route_on_a_table_outside_the_input(check, table):
    def route(**target):
        return {"aws_route.r": {"route_table_id": table, "destination_cidr_block": "0.0.0.0/0", **target}}
    check({}, route(gateway_id="igw-1"), Decision.REVIEW)
    check(route(gateway_id="igw-1"), route(gateway_id="igw-1"), Decision.SAFE)
    check({}, route(nat_gateway_id="nat-1"), Decision.SAFE)


@pytest.mark.parametrize("key,target", [("instance", "i-outside"), ("network_interface", "eni-outside"), ("instance", "var.server")])
def test_new_elastic_ip_for_something_outside_the_input(check, key, target):
    check({}, {"aws_eip.x": {key: target}}, Decision.REVIEW)
    check({}, {"aws_eip.x": {"domain": "vpc"}}, Decision.SAFE)


@pytest.mark.parametrize("low,high", [("0.0.0.0/1", "128.0.0.0/1"), ("::/1", "8000::/1")])
def test_split_default(check, low, high):
    first = {**BASE, "aws_route.a": standalone(low)}
    check(BASE, first, Decision.SAFE)
    check(first, {**first, "aws_route.b": standalone(high)}, Decision.REVIEW)


def test_dynamic_route(tmp_path):
    text = '''resource "aws_route_table" "t" {
      dynamic "route" {
        for_each = var.routes
        content { gateway_id = route.value }
      }
    }'''
    diff = _hcl_diff(tmp_path, text, text.replace("var.routes", "var.other"))
    assert decide(diff).decision is Decision.REVIEW
    assert any("dynamic" in d.message and "route" in d.message for d in diff.after.diagnostics)


def test_true_to_unknown(check):
    key = "map_public_ip_on_launch"
    check({"aws_subnet.s": {key: True}}, {"aws_subnet.s": {key: "var.public"}}, Decision.SAFE)


@pytest.mark.parametrize("source", ["default", "tfvars"])
def test_unreadable_changed_input(tmp_path, source):
    text = '''variable "public" { default = false }
    locals { enabled = var.public }
    resource "aws_subnet" "s" { map_public_ip_on_launch = local.enabled }
    '''
    assert decide(_hcl_diff(tmp_path, text, text)).decision is Decision.SAFE
    if source == "tfvars":
        (tmp_path / "after" / "terraform.tfvars").write_text("public = true\n")
    assert decide(_hcl_diff(tmp_path, text, text.replace("false", "true") if source == "default" else text)).decision is Decision.REVIEW


@pytest.mark.parametrize("source", ["default", "tfvars"])
def test_unreadable_expression_through_local(tmp_path, source):
    text = '''variable "mode" { default = "private" }
    locals { enabled = lower(var.mode) == "public" }
    resource "aws_subnet" "s" { map_public_ip_on_launch = local.enabled }
    '''
    same = _hcl_diff(tmp_path, text, text)
    assert same.after.graph.graph["network"]["aws_subnet.s"].values["map_public_ip_on_launch"] is None
    assert decide(same).decision is Decision.SAFE
    if source == "tfvars":
        (tmp_path / "after" / "terraform.tfvars").write_text('mode = "public"\n')
    after = text.replace("private", "public") if source == "default" else text
    assert decide(_hcl_diff(tmp_path, text, after)).decision is Decision.REVIEW


@pytest.mark.parametrize("reduced", [False, True])
@pytest.mark.parametrize("kind,attr,expected", [
    ("aws_subnet", "map_public_ip_on_launch", Decision.SAFE),
    ("aws_eip_association", "instance_id", Decision.REVIEW),
    ("aws_default_route_table", "propagating_vgws", Decision.REVIEW),
    ("aws_route_table", "route", Decision.REVIEW),
])
def test_plan_unknown_mask(reduced, kind, attr, expected):
    before = [] if kind == "aws_eip_association" else [
        _entry(kind, "x", {attr: True} if kind == "aws_subnet" else {})]
    new = _entry(kind, "x", {})
    plan = {"prior_state": {"values": {"root_module": {"resources": before}}},
            "planned_values": {"root_module": {"resources": [new]}},
            "proposed_unknown": {"root_module": {"resources": [_entry(kind, "x", {attr: True})]}}}
    if reduced:
        plan = reduce_plan(plan)
    diff = compare(*(analyze(build_graph(parse_plan(plan, side))) for side in ("before", "after")))
    assert decide(diff).decision is expected


def test_split_across_tables(check):
    other = "aws_route_table.other"
    before = {**BASE, other: {"id": "rtb-2"}, "aws_route.a": standalone("0.0.0.0/1")}
    second = {**standalone("128.0.0.0/1"), "route_table_id": other + ".id"}
    check(before, {**before, "aws_route.b": second}, Decision.SAFE)


NEW_PROJECT = {
    "count": """resource "aws_route_table" "t" { count = 2 }
        resource "aws_route" "r" {
          count = 2
          route_table_id = aws_route_table.t[count.index].id
          destination_cidr_block = "0.0.0.0/0"
          gateway_id = "igw-1"
        }""",
    "first": """resource "aws_route_table" "t" { count = 1 }
        resource "aws_route" "r" {
          route_table_id = aws_route_table.t[0].id
          destination_cidr_block = "0.0.0.0/0"
          gateway_id = "igw-1"
        }""",
    "for_each": """resource "aws_route_table" "t" { for_each = toset(["a", "b"]) }
        resource "aws_route" "r" {
          for_each = aws_route_table.t
          route_table_id = each.value.id
          destination_cidr_block = "0.0.0.0/0"
          gateway_id = "igw-1"
        }""",
    "element": """resource "aws_route_table" "t" { count = 2 }
        resource "aws_route" "r" {
          count = 2
          route_table_id = element(aws_route_table.t[*].id, count.index)
          destination_cidr_block = "0.0.0.0/0"
          gateway_id = "igw-1"
        }""",
    "main table": """resource "aws_vpc" "t" { cidr_block = "10.0.0.0/16" }
        resource "aws_route" "r" {
          route_table_id = aws_vpc.t.main_route_table_id
          destination_cidr_block = "0.0.0.0/0"
          gateway_id = "igw-1"
        }""",
    "default table": """resource "aws_vpc" "t" { cidr_block = "10.0.0.0/16" }
        resource "aws_default_route_table" "r" {
          default_route_table_id = aws_vpc.t.default_route_table_id
          route {
            cidr_block = "0.0.0.0/0"
            gateway_id = "igw-1"
          }
        }""",
}


@pytest.mark.parametrize("text", NEW_PROJECT.values(), ids=NEW_PROJECT)
def test_a_new_table_or_server_is_quiet_and_an_existing_one_is_not(tmp_path, text):
    first = text.split('resource "aws_', 2)
    old = 'resource "aws_' + first[1]
    assert decide(_hcl_diff(tmp_path, "", text)).decision is Decision.SAFE
    assert decide(_hcl_diff(tmp_path, old, text)).decision is Decision.REVIEW
    assert decide(_hcl_diff(tmp_path, text, text)).decision is Decision.SAFE


def test_an_address_for_each_server_of_a_count(tmp_path):
    server = 'resource "aws_instance" "t" { count = 2 }'
    text = server + """
    resource "aws_eip" "r" {
      count = 2
      instance = aws_instance.t[count.index].id
    }"""
    # A server with `count` asks for a review by itself, so only the finding is compared.
    assert not _hcl_diff(tmp_path, "", text).new_findings
    assert len(_hcl_diff(tmp_path, server, text).new_findings) == 1


def test_a_second_instance_of_a_table_is_compared_for_itself(tmp_path):
    text = """resource "aws_route_table" "t" { count = 2 }
    resource "aws_route" "a" {
      route_table_id = aws_route_table.t[0].id
      destination_cidr_block = "0.0.0.0/0"
      gateway_id = "igw-1"
    }
    """
    second = text + text[text.index('resource "aws_route" "a"'):].replace('"a"', '"b"').replace("[0]", "[1]")
    assert decide(_hcl_diff(tmp_path, text, second)).decision is Decision.REVIEW


@pytest.mark.parametrize("table", ['"rtb-1"', "data.aws_route_table.x.id", "var.table"])
def test_taking_over_a_default_table_with_an_internet_route(tmp_path, table):
    text = f"""resource "aws_default_route_table" "d" {{
      default_route_table_id = {table}
      route {{
        cidr_block = "0.0.0.0/0"
        gateway_id = "igw-1"
      }}
    }}"""
    assert decide(_hcl_diff(tmp_path, "", text)).decision is Decision.REVIEW
    assert decide(_hcl_diff(tmp_path, "", text.replace("igw-1", "local"))).decision is Decision.SAFE


def test_a_route_can_get_another_name(tmp_path):
    text = """resource "aws_route" "a" {
      route_table_id = data.aws_route_table.x.id
      destination_cidr_block = "0.0.0.0/0"
      gateway_id = "igw-1"
    }"""
    assert decide(_hcl_diff(tmp_path, text, text.replace('"a"', '"b"'))).decision is Decision.SAFE


def test_a_route_whose_table_comes_from_a_changed_variable(tmp_path):
    text = """variable "table" { type = string }
    resource "aws_route" "a" {
      route_table_id = var.table
      destination_cidr_block = "0.0.0.0/0"
      gateway_id = "igw-1"
    }"""
    for side in ("before", "after"):
        (tmp_path / side).mkdir(exist_ok=True)
    assert decide(_hcl_diff(tmp_path, text, text)).decision is Decision.SAFE
    (tmp_path / "after" / "terraform.tfvars").write_text('table = "rtb-2"\n')
    assert decide(_hcl_diff(tmp_path, text, text)).decision is Decision.REVIEW


def created(kind, values, unknown, expressions, *others):
    """A plan that creates one resource, with settings that Terraform knows only after the apply."""
    address = f"{kind}.x"
    return {
        "terraform_version": "1.9.0", "format_version": "1.2", "prior_state": {"values": {}},
        "planned_values": {"root_module": {"resources": [_entry(kind, "x", values)]}},
        "resource_changes": [{"address": address, "mode": "managed", "type": kind, "name": "x", "change": {
            "actions": ["create"], "before": None, "after": values, "after_unknown": unknown}}, *others],
        "configuration": {"root_module": {"resources": [
            {"address": address, "mode": "managed", "type": kind, "name": "x", "expressions": expressions}]}}}


ROUTE = {"destination_cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}
REFERS = {"references": ["aws_route_table.t", "count.index"]}
LOOKUP = {"address": "data.aws_route_table.t", "mode": "data", "type": "aws_route_table", "name": "t",
          "change": {"actions": ["read"], "before": None, "after": {}, "after_unknown": {}}}


@pytest.mark.parametrize("reduced", [False, True])
@pytest.mark.parametrize("plan,expected", [
    (created("aws_eip", {"domain": "vpc"}, {"id": True, "instance": True, "network_interface": True},
             {"domain": {"constant_value": "vpc"}}), Decision.SAFE),
    (created("aws_eip", {"domain": "vpc"}, {"instance": True, "network_interface": True},
             {"instance": {"references": ["aws_instance.t", "count.index"]}}), Decision.SAFE),
    (created("aws_eip", {"instance": "i-1"}, {"network_interface": True},
             {"instance": {"references": ["data.aws_instance.t"]}}), Decision.REVIEW),
    (created("aws_eip", {}, {"instance": True, "network_interface": True},
             {"network_interface": {"references": ["aws_network_interface.t"]}}), Decision.REVIEW),
    (created("aws_route", ROUTE, {"route_table_id": True}, {"route_table_id": REFERS}), Decision.SAFE),
    (created("aws_route", ROUTE, {"route_table_id": True}, {"route_table_id": REFERS}, LOOKUP), Decision.REVIEW),
    (created("aws_route", {**ROUTE, "route_table_id": "rtb-1"}, {}, {"route_table_id": REFERS}), Decision.REVIEW),
], ids=["address alone", "new server", "known server", "interface", "new table", "table looked up later", "known table"])
def test_unknown_ids_in_a_plan(plan, expected, reduced):
    if reduced:
        plan = reduce_plan(plan)
    diff = compare(*(analyze(build_graph(parse_plan(plan, side))) for side in ("before", "after")))
    assert decide(diff).decision is expected
