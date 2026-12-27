"""Compare the same network changes in files and both plan formats."""

import json

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.terraform_parser import parse_directory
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


def other(address, *actions):
    """Another resource in the plan. Its ID is not known before the apply."""
    parts = address.split("[")[0].split(".")
    return {"address": address, "mode": "data" if parts[0] == "data" else "managed", "type": parts[-2], "name": parts[-1],
            "change": {"actions": list(actions), "before": {} if "delete" in actions else None, "after": {}, "after_unknown": {"id": True}}}


def created(kind, values, unknown, expressions, *others, module=None, **more):
    """A plan that creates one resource, with settings that Terraform knows only after the apply."""
    resource = {"mode": "managed", "type": kind, "name": "x"}
    entries = [{"address": o["address"], "mode": o["mode"], "type": o["type"], "name": o["name"], "values": {}}
               for o in others if o["mode"] == "managed"]
    return {
        "terraform_version": "1.9.0", "format_version": "1.2", "prior_state": {"values": {}},
        "planned_values": {"root_module": {"resources": [_entry(kind, "x", values), *entries]}},
        "resource_changes": [{"address": f"{kind}.x", **resource, "change": {
            "actions": ["create"], "before": None, "after": values, "after_unknown": unknown}}, *others],
        "configuration": {"root_module": {
            "resources": [{"address": f"{kind}.x", **resource, "expressions": expressions, **more}],
            **({"module_calls": {"n": {"module": {"outputs": {"id": {"expression": {"references": [module]}}}}}}} if module else {})}}}


ROUTE = {"destination_cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}
NO_ID = {"route_table_id": True}
EIP = {"instance": True, "network_interface": True}
TABLES = [other(f"aws_route_table.t[{i}]", "create") for i in (0, 1)]


def refers(*names):
    return {"route_table_id": {"references": list(names)}}


PLANS = {
    "address alone": (Decision.SAFE, created("aws_eip", {"domain": "vpc"}, EIP, {"domain": {"constant_value": "vpc"}})),
    "known server": (Decision.REVIEW, created(
        "aws_eip", {"instance": "i-1"}, {"network_interface": True}, {"instance": {"references": ["data.aws_instance.t"]}})),
    "interface": (Decision.REVIEW, created(
        "aws_eip", {}, EIP, {"network_interface": {"references": ["aws_network_interface.t"]}})),
    "server looked up later": (Decision.REVIEW, created(
        "aws_eip", {}, EIP, {"instance": {"references": ["data.aws_instance.t.id"]}}, other("data.aws_instance.t", "read"))),
    "new tables": (Decision.SAFE, created("aws_route", ROUTE, NO_ID, refers("aws_route_table.t", "count.index"), *TABLES)),
    "new tables beside a lookup": (Decision.SAFE, created(
        "aws_route", ROUTE, NO_ID, refers("aws_route_table.t", "count.index"), *TABLES, other("data.aws_ami.a", "read"))),
    "each new table": (Decision.SAFE, created(
        "aws_route", ROUTE, NO_ID, refers("each.value.id", "each.value"), *TABLES,
        for_each_expression={"references": ["aws_route_table.t"]})),
    "each of something else": (Decision.REVIEW, created(
        "aws_route", ROUTE, NO_ID, refers("each.value.id", "each.value"), *TABLES,
        for_each_expression={"references": ["local.tables"]})),
    "replaced table": (Decision.REVIEW, created(
        "aws_route", ROUTE, NO_ID, refers("aws_route_table.t", "count.index"), TABLES[0], other("aws_route_table.t[1]", "delete", "create"))),
    "main table of a new network": (Decision.SAFE, created(
        "aws_route", ROUTE, NO_ID, refers("aws_vpc.v.main_route_table_id", "aws_vpc.v"), other("aws_vpc.v", "create"))),
    "default table of a new network": (Decision.SAFE, created(
        "aws_default_route_table", {"route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}, {"default_route_table_id": True},
        {"default_route_table_id": {"references": ["aws_vpc.v.default_route_table_id", "aws_vpc.v"]}}, other("aws_vpc.v", "create"))),
    "default table from elsewhere": (Decision.REVIEW, created(
        "aws_default_route_table", {"route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}, {"default_route_table_id": True},
        {"default_route_table_id": {"references": ["random_shuffle.x.result", "random_shuffle.x"]}})),
    "any other resource": (Decision.REVIEW, created(
        "aws_route", ROUTE, NO_ID, refers("random_shuffle.x.result[0]", "random_shuffle.x.result", "random_shuffle.x"), *TABLES)),
    "a table or something else": (Decision.REVIEW, created(
        "aws_route", ROUTE, NO_ID, refers("aws_route_table.t", "random_shuffle.x.result", "random_shuffle.x"), *TABLES)),
    "output of a module that was not planned": (Decision.REVIEW, created(
        "aws_route", ROUTE, NO_ID, refers("module.n.id", "module.n"), *TABLES, module="random_shuffle.x")),
    "nothing in the configuration": (Decision.REVIEW, created("aws_route", ROUTE, NO_ID, {}, *TABLES)),
    "known table": (Decision.REVIEW, created("aws_route", {**ROUTE, "route_table_id": "rtb-1"}, {}, refers("aws_route_table.t"))),
}


@pytest.mark.parametrize("reduced", [False, True])
@pytest.mark.parametrize("expected,plan", PLANS.values(), ids=PLANS)
def test_unknown_ids_in_a_plan(plan, expected, reduced):
    if reduced:
        plan = reduce_plan(plan)
    diff = compare(*(analyze(build_graph(parse_plan(plan, side))) for side in ("before", "after")))
    if expected is Decision.SAFE:
        assert not diff.new_findings
        assert not [d for d in diff.after.diagnostics if d.resource.endswith(".x") and d.severity != "info"]
    else:
        assert decide(diff).decision is expected


def module_diff(tmp_path, before, after, root=("", "")):
    sides = []
    for label, module, main in (("before", before, root[0]), ("after", after, root[1])):
        folder = tmp_path / label / "m"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "main.tf").write_text(module, encoding="utf-8")
        (folder.parent / "main.tf").write_text('module "n" { source = "./m" }\n' + main, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder.parent))))
    return decide(compare(*sides)).decision


GATEWAY_ROUTE = """
  destination_cidr_block = "0.0.0.0/0"
  gateway_id = "igw-1"
}"""


@pytest.mark.parametrize("existing,new", [
    ('resource "aws_instance" "i" {}', 'resource "aws_eip" "e" { instance = aws_instance.i.id }'),
    ('resource "aws_route_table" "t" { count = 2 }',
     'resource "aws_route" "r" {\n count = 2\n route_table_id = aws_route_table.t[count.index].id' + GATEWAY_ROUTE),
    ('resource "aws_vpc" "v" {}', 'resource "aws_route" "r" {\n route_table_id = aws_vpc.v.main_route_table_id' + GATEWAY_ROUTE),
    ('resource "aws_vpc" "v" {}', 'resource "aws_default_route_table" "d" {\n default_route_table_id = aws_vpc.v.default_route_table_id\n'
     ' route {\n cidr_block = "0.0.0.0/0"\n gateway_id = "igw-1"\n }\n}'),
], ids=["server", "tables", "main table", "default table"])
def test_inside_a_module(tmp_path, existing, new):
    assert module_diff(tmp_path, existing, existing + "\n" + new) is Decision.REVIEW
    assert module_diff(tmp_path, "", existing + "\n" + new) is Decision.SAFE


@pytest.mark.parametrize("kind,key", [("aws_eip", "instance"), ("aws_eip_association", "instance_id")])
def test_a_server_that_a_module_gives(tmp_path, kind, key):
    server = 'resource "aws_instance" "i" {}\noutput "id" { value = aws_instance.i.id }'
    address = f'resource "{kind}" "e" {{ {key} = module.n.id }}'
    assert module_diff(tmp_path, server, server, ("", address)) is Decision.REVIEW


@pytest.mark.parametrize("table", [
    'try(aws_route_table.t[0].id, "rtb-1")', 'coalesce(aws_route_table.t[0].id, "rtb-1")',
    'length(aws_route_table.t) > 0 ? aws_route_table.t[0].id : "rtb-1"'])
def test_a_fallback_to_a_table_that_exists(tmp_path, table):
    text = 'resource "aws_route_table" "t" { count = 1 }\nresource "aws_route" "r" {\n route_table_id = ' + table + GATEWAY_ROUTE
    assert decide(_hcl_diff(tmp_path, "", text)).decision is Decision.REVIEW


def test_an_address_moves_to_another_server(check):
    other_server = "aws_instance.other"
    servers = {SERVER: {"id": "i-1"}, other_server: {"id": "i-2"}}
    first = {**servers, "aws_eip.x": {"instance": SERVER + ".id"}}
    check(first, {**servers, "aws_eip.x": {"instance": other_server + ".id"}}, Decision.REVIEW)
    check(first, first, Decision.SAFE)


SUBNET = "aws_subnet.private"
LINK = "aws_route_table_association.a"
PUBLIC = {TABLE: {"id": "rtb-1", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}}
LINKED = {LINK: {"subnet_id": SUBNET + ".id", "route_table_id": TABLE + ".id"}}


@pytest.mark.parametrize("network,key,kind", [
    (SUBNET, "subnet_id", LINK),
    ("aws_vpc.v", "vpc_id", "aws_main_route_table_association.a"),
])
def test_select_public_table(check, network, key, kind):
    base = {**PUBLIC, network: {"id": "net-1"}, "aws_route_table.private": {"id": "rtb-2"}}
    private = {**base, kind: {key: network + ".id", "route_table_id": "aws_route_table.private.id"}}
    public = {**base, kind: {key: network + ".id", "route_table_id": TABLE + ".id"}}
    diff = check(private, public, Decision.REVIEW)
    assert any(f.kind == "internet_path" and f.resource == kind for f in diff.new_findings)
    check(base, public, Decision.REVIEW)
    check(public, private, Decision.SAFE)
    check(public, public, Decision.SAFE)
    check(PUBLIC, public, Decision.SAFE)


def test_association_outside_input(check):
    check(PUBLIC, {**PUBLIC, **LINKED}, Decision.REVIEW)
    check({}, LINKED, Decision.REVIEW)
    check(LINKED, {**LINKED, "aws_subnet.other": {}}, Decision.SAFE)
    unread = {TABLE: {"route": [{"ipv6_cidr_block": "::/0", "gateway_id": "var.gateway"}]}}
    check(unread, {**unread, **LINKED}, Decision.REVIEW)


@pytest.mark.parametrize("repeat,index", [('count = 2', 'count.index'), ('for_each = { a = 1 }', 'each.key')])
def test_change_associated_subnets(tmp_path, repeat, index):
    text = files(PUBLIC) + f'''
resource "aws_subnet" "public" {{ {repeat} }}
resource "aws_subnet" "private" {{ {repeat} }}
resource "aws_route_table_association" "a" {{
  {repeat}
  subnet_id = aws_subnet.public[{index}].id
  route_table_id = aws_route_table.t.id
}}
'''
    after = text.replace("aws_subnet.public", "aws_subnet.private")
    assert decide(_hcl_diff(tmp_path, text, after)).decision is Decision.REVIEW


def test_move_table_association(tmp_path):
    text = files({**PUBLIC, SUBNET: {}, **LINKED})
    after = text.replace('"a"', '"b"') + f'moved {{\n from = {LINK}\n to = aws_route_table_association.b\n}}'
    assert decide(_hcl_diff(tmp_path, text, after)).decision is Decision.SAFE


def test_associate_with_ipv6_half_routes(check):
    half = {**BASE, SUBNET: {"id": "subnet-1"}, "aws_route.low": standalone("::/1")}
    both = {**half, "aws_route.high": standalone("8000::/1")}
    check(half, {**half, **LINKED}, Decision.SAFE)
    check(both, {**both, **LINKED}, Decision.REVIEW)


def test_another_link_to_the_same_table(check):
    base = {**PUBLIC, SUBNET: {"id": "subnet-1"}}
    again = {"aws_route_table_association.b": LINKED[LINK]}
    check({**base, **LINKED}, {**base, **again}, Decision.SAFE)
    second = {"aws_route_table.other": {"id": "rtb-3", "route": PUBLIC[TABLE]["route"]}}
    to_second = {LINK: {"subnet_id": SUBNET + ".id", "route_table_id": "aws_route_table.other.id"}}
    check({**base, **second, **LINKED}, {**base, **second, **to_second}, Decision.SAFE)
    second["aws_route_table.other"]["route"] = [*PUBLIC[TABLE]["route"], {"ipv6_cidr_block": "::/0", "gateway_id": "igw-1"}]
    check({**base, **second, **LINKED}, {**base, **second, **to_second}, Decision.REVIEW)


def test_a_removed_link_leaves_the_main_table(check):
    private = {"aws_route_table.private": {"id": "rtb-2"}}
    link = {LINK: {"subnet_id": SUBNET + ".id", "route_table_id": "aws_route_table.private.id"}}
    subnet = {SUBNET: {"id": "subnet-1"}}
    check({**private, **subnet, **link}, {**private, **subnet}, Decision.REVIEW)
    check({**private, **subnet, **link}, private, Decision.SAFE)
    check({**PUBLIC, **subnet, **LINKED}, {**PUBLIC, **subnet}, Decision.SAFE)
    main = {"aws_main_route_table_association.a": {"vpc_id": "aws_vpc.v.id", "route_table_id": "aws_route_table.private.id"}}
    network = {"aws_vpc.v": {"id": "vpc-1"}}
    check({**private, **network, **main}, {**private, **network}, Decision.REVIEW)


REPEATED = """
resource "aws_route_table" "t" {}
resource "aws_subnet" "s" {
  count = %s
}
resource "aws_route_table_association" "a" {
  count          = %s
  subnet_id      = aws_subnet.s[count.index].id
  route_table_id = aws_route_table.t.id
}
"""


@pytest.mark.parametrize("after,answer", [
    (REPEATED % (2, 2), Decision.SAFE),
    (REPEATED % (3, 3), Decision.SAFE),
    (REPEATED % (2, 1), Decision.REVIEW),
    (REPEATED % (2, "var.n"), Decision.REVIEW),
    (REPEATED.split('resource "aws_route_table_association"')[0] % 2, Decision.REVIEW),
    ('resource "aws_route_table" "t" {}\n', Decision.SAFE),
    (REPEATED.replace('"a"', '"b"') % (2, 2), Decision.SAFE),
], ids=["same", "more of both", "fewer links", "unknown number", "no links", "subnets go too", "another name"])
def test_repeated_links_to_a_private_table(tmp_path, after, answer):
    assert decide(_hcl_diff(tmp_path, REPEATED % (2, 2), after)).decision is answer


def test_more_links_to_a_private_table(tmp_path):
    assert decide(_hcl_diff(tmp_path, REPEATED % (2, 1), REPEATED % (2, 2))).decision is Decision.SAFE


def test_another_main_association_for_the_same_table(check):
    network = {"aws_vpc.v": {"id": "vpc-1"}, "aws_route_table.private": {"id": "rtb-2"}}
    main = {"vpc_id": "aws_vpc.v.id", "route_table_id": "aws_route_table.private.id"}
    first, second = ({**network, f"aws_main_route_table_association.{name}": main} for name in "ab")
    check(first, second, Decision.SAFE)
