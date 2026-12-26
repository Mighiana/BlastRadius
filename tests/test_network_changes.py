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
