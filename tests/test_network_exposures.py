"""Public ports and changes to public addressing, across Terraform input forms."""

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser.plan_parser import parse_plan
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from tests.test_aws_services_doc import change, resource
from tests.test_direct_exposure import (
    PRIVATE, PUBLIC, STANDALONE_RULES, _database, _entry, _hcl_diff, _plan_diff,
)


def kinds(diff):
    return [f.kind for f in diff.new_findings]


def group(port, end=None, protocol="tcp"):
    return resource("security_group", f'''ingress {{
    protocol = "{protocol}"
    from_port = {port}
    to_port = {end or port}
    ipv6_cidr_blocks = ["::/0"]
  }}''')


@pytest.mark.parametrize("port", [21, 23, 445, 1433, 1521, 2049, 2375, 2376, 3306, 5432, 5439, 5900, 5985, 6379, 8080, 9200, 11211, 27017])
def test_sensitive_ports(tmp_path, port):
    diff = _hcl_diff(tmp_path, group(443), group(port))
    assert kinds(diff) == ["public_sensitive_port"]
    assert str(port) in diff.new_findings[0].title
    assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("rule", STANDALONE_RULES.values(), ids=STANDALONE_RULES)
def test_standalone_range(tmp_path, rule):
    text = rule.format(cidr=PUBLIC, group='"sg-123"').replace("22", "6378", 1).replace("22", "6380")
    assert kinds(_hcl_diff(tmp_path, "", text)) == ["public_sensitive_port"]
    assert not kinds(_hcl_diff(tmp_path, text, text))
    assert not kinds(_hcl_diff(tmp_path, text, text.replace(PUBLIC, PRIVATE)))


@pytest.mark.parametrize("text", [group(0, protocol="-1"), group(0, 65535), group(22), group(3389)])
def test_admin_rule_reported_once(tmp_path, text):
    assert kinds(_hcl_diff(tmp_path, "", text)) == ["public_admin_port"]


def test_database_covers_its_port_even_when_later_detached(tmp_path):
    public = _database("true", PUBLIC)
    assert kinds(_hcl_diff(tmp_path, _database("true", PRIVATE), public)) == ["public_database"]
    assert not kinds(_hcl_diff(tmp_path, public, _database("false", PUBLIC)))


ROUTE = 'destination_cidr_block = "0.0.0.0/0"\n gateway_id = @'
INLINE = 'route {\n ipv6_cidr_block = "::/0"\n gateway_id = @\n }'
CHANGES = [
    change("route", ROUTE, '"local"', "aws_internet_gateway.main.id"),
    change("route_table", INLINE, '"vpce-123"', '"igw-123"'),
    change("default_route_table", INLINE, '"local"', '"igw-123"'),
    change("instance", "associate_public_ip_address = @", "false", "true"),
    change("subnet", "map_public_ip_on_launch = @", "false", "true"),
    change("eip", "@", "", "instance = aws_instance.main.id"),
    change("eip", "@", "", 'network_interface = "eni-123"'),
]


@pytest.mark.parametrize("before,after", CHANGES)
def test_only_existing_resources(tmp_path, before, after):
    diff = _hcl_diff(tmp_path, before, after)
    is_instance = before.startswith('resource "aws_instance" ')
    assert kinds(diff) == (["internet_path", "protected_resource_removed"] if is_instance else ["internet_path"])
    assert decide(diff).decision is Decision.REVIEW
    assert decide(_hcl_diff(tmp_path, after, after)).decision is Decision.SAFE
    # A route or address names something that is not in this input, so it exists already.
    outside = after.startswith(('resource "aws_route" ', 'resource "aws_eip" ', 'resource "aws_default_route_table" '))
    assert decide(_hcl_diff(tmp_path, "", after)).decision is (Decision.REVIEW if outside else Decision.SAFE)
    # Changing associate_public_ip_address back to false still replaces the EC2 instance.
    assert kinds(_hcl_diff(tmp_path, after, before)) == (["protected_resource_removed"] if is_instance else [])


@pytest.mark.parametrize("gateway", ["nat-1", "vpce-2", "local", "tgw-3", "pcx-4", "eigw-5"])
def test_other_gateways(tmp_path, gateway):
    before, after = change("route", ROUTE, '"local"', f'"{gateway}"')
    assert decide(_hcl_diff(tmp_path, before, after)).decision is Decision.SAFE
    assert not kinds(_hcl_diff(tmp_path, before, after.replace(gateway, "igw-1").replace(PUBLIC, PRIVATE)))


def test_new_association(tmp_path):
    server = resource("instance", "")
    association = resource("eip_association", "instance_id = aws_instance.x.id")
    assert kinds(_hcl_diff(tmp_path, server, server + association)) == ["internet_path"]
    assert not kinds(_hcl_diff(tmp_path, "", server + association))
    assert not kinds(_hcl_diff(tmp_path, server + association, server + association))


def test_only_loss_of_readability_needs_review(tmp_path):
    before, after = change("subnet", "map_public_ip_on_launch = @", "false", "var.public")
    diff = _hcl_diff(tmp_path, before, after)
    assert not kinds(diff) and decide(diff).decision is Decision.REVIEW
    assert any(d.code == "UNRESOLVED_EXPRESSION" for d in diff.after.diagnostics)
    # What could not be read before can have been off, unless the change leaves it alone or switches it off.
    for value, expected in (("true", Decision.REVIEW), ("var.other", Decision.REVIEW), ("false", Decision.SAFE), ("var.public", Decision.SAFE)):
        edited = after.replace("var.public", value).replace("\n}", '\n  tags = { Name = "a" }\n}')
        assert decide(_hcl_diff(tmp_path, after, edited)).decision is expected


def test_moved(tmp_path):
    before = group(5432) + CHANGES[4][1]
    after = before.replace('"x"', '"y"') + "".join(
        f"moved {{\n from = aws_{kind}.x\n to = aws_{kind}.y\n}}\n"
        for kind in ("security_group", "subnet"))
    assert not kinds(_hcl_diff(tmp_path, before, after))
    assert kinds(_hcl_diff(tmp_path, before.replace("true", "false"), after)) == ["internet_path"]


def test_local_module(tmp_path):
    for side, opened in (("before", False), ("after", True)):
        path = tmp_path / side / "child"
        path.mkdir(parents=True)
        (path / "main.tf").write_text(group(5432 if opened else 443) + CHANGES[4][opened])
    call = 'module "net" { source = "./child" }'
    diff = _hcl_diff(tmp_path, call, call)
    assert {f.resource for f in diff.new_findings} == {"module.net.aws_security_group.x", "module.net.aws_subnet.x"}


def test_plan():
    def entries(opened):
        module = "module.net[0]"
        rule = {"ip_protocol": "tcp", "cidr_ipv4": PUBLIC if opened else PRIVATE,
                "from_port": 9200, "to_port": 9200, "security_group_id": "sg-123"}
        route = {"cidr_block": PUBLIC, "gateway_id": "igw-1" if opened else "local"}
        return [_entry("aws_vpc_security_group_ingress_rule", "r", rule, module),
                _entry("aws_route_table", "t", {"route": [route]}, module),
                _entry("aws_instance", "i", {"id": "i-123"}, module)]
    after = entries(True) + [_entry("aws_eip_association", "a", {"instance_id": "i-123"})]
    diff = _plan_diff(entries(False), after)
    assert kinds(diff) == ["public_sensitive_port", "internet_path", "internet_path"]
    assert all(f.subject.startswith("module.net[0].") for f in diff.new_findings)


def reduced_diff(plan):
    reduced = reduce_plan(plan)
    return compare(*(analyze(build_graph(parse_plan(reduced, side))) for side in ("before", "after")))


@pytest.mark.parametrize("linked", [True, False])
def test_reduced_plan_unknown_gateway(linked):
    old = _entry("aws_route", "r", {"destination_cidr_block": PUBLIC, "gateway_id": "local"})
    new = _entry("aws_route", "r", {"destination_cidr_block": PUBLIC})
    gateway = _entry("aws_internet_gateway", "g", {})
    plan = {"prior_state": {"values": {"root_module": {"resources": [old]}}},
            "planned_values": {"root_module": {"resources": [new, gateway]}},
            "resource_changes": [{**new, "change": {"actions": ["update"], "after_unknown": {"gateway_id": True}}}]}
    if linked:
        plan["configuration"] = {"root_module": {"resources": [
            {**new, "expressions": {"gateway_id": {"references": ["aws_internet_gateway.g.id"]}}}]}}
    diff = reduced_diff(plan)
    assert kinds(diff) == (["internet_path"] if linked else [])
    assert decide(diff).decision is Decision.REVIEW


def test_one_finding_for_a_range_and_none_when_narrowed(tmp_path):
    wide = group(5000, 10000)
    assert kinds(_hcl_diff(tmp_path, group(443), wide)) == ["public_sensitive_port"]
    assert not kinds(_hcl_diff(tmp_path, wide, group(9200)))
    assert not kinds(_hcl_diff(tmp_path, group(0, protocol="-1"), wide))


@pytest.mark.parametrize("kind,attribute", [
    ("aws_instance", "associate_public_ip_address"),
    ("aws_subnet", "map_public_ip_on_launch"),
    ("aws_eip", "network_interface"),
])
def test_unknown_plan_setting(kind, attribute):
    old = _entry(kind, "x", {attribute: False if kind != "aws_eip" else None})
    new = _entry(kind, "x", {})
    plan = {"prior_state": {"values": {"root_module": {"resources": [old]}}},
            "planned_values": {"root_module": {"resources": [new]}},
            "proposed_unknown": {"root_module": {"resources": [_entry(kind, "x", {attribute: True})]}}}
    diff = reduced_diff(plan)
    assert not kinds(diff) and decide(diff).decision is Decision.REVIEW
    assert any(d.attribute == attribute and d.code == "UNKNOWN_PLAN_VALUE" for d in diff.after.diagnostics)


def test_plan_inline_gateway_reference():
    table = _entry("aws_route_table", "t", {"route": [{"cidr_block": PUBLIC}]})
    plan = {"prior_state": {"values": {"root_module": {"resources": [table]}}},
            "planned_values": {"root_module": {"resources": [table, _entry("aws_internet_gateway", "g", {})]}},
            "resource_changes": [{**table, "change": {"actions": ["update"],
                                                      "after_unknown": {"route": [{"gateway_id": True}]}}}],
            "configuration": {"root_module": {"resources": [
                {**table, "expressions": {"route": [{"gateway_id": {"references": ["aws_internet_gateway.g.id"]}}]}}]}}}
    diff = reduced_diff(plan)
    assert kinds(diff) == ["internet_path"]
