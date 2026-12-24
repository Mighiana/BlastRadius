"""Separate security group rules are part of the model, so coverage must say so."""

from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.plan_parser import parse_plan
from blastradius.security.decision import Decision, decide
from blastradius.security.remediation import recommend

SAFE = Path("examples/safe/main.tf").read_text(encoding="utf-8")
OLD = '''
resource "aws_security_group_rule" "admin" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web.id
}
'''
NEW = '''
resource "aws_vpc_security_group_ingress_rule" "admin" {
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
  security_group_id = aws_security_group.web.id
}
'''


def _judge(tmp_path, before, after):
    configs = []
    for name, text in (("before", before), ("after", after)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
        configs.append(parse_directory(tmp_path / name))
    diff = compare(*(analyze(build_graph(c)) for c in configs))
    return configs[1], diff, decide(diff)


@pytest.mark.parametrize("rule", [OLD, NEW], ids=["classic", "vpc"])
def test_open_rule_blocks_with_complete_coverage(tmp_path, rule):
    config, diff, decision = _judge(tmp_path, SAFE, SAFE + rule)
    assert decision.decision is Decision.BLOCK
    assert diff.complete and not config.unsupported
    assert not any("coverage" in d.message.lower() for d in config.diagnostics)


@pytest.mark.parametrize("rule", [OLD, NEW], ids=["classic", "vpc"])
def test_private_rule_is_safe(tmp_path, rule):
    assert _judge(tmp_path, SAFE, SAFE + rule.replace("0.0.0.0/0", "10.0.0.0/16"))[2].decision is Decision.SAFE


@pytest.mark.parametrize("old, new", [
    ('["0.0.0.0/0"]', "[var.cidr]"),
    ('["0.0.0.0/0"]', "local.cidrs"),
    ('["0.0.0.0/0"]', "[]"),
    ("  cidr_blocks       = [\"0.0.0.0/0\"]\n", ""),
    ("  cidr_blocks       = [\"0.0.0.0/0\"]\n", "  source_security_group_id = aws_security_group.web.id\n"),
    ("  cidr_blocks       = [\"0.0.0.0/0\"]\n", "  self = true\n"),
    ('cidr_blocks       = ["0.0.0.0/0"]', 'cidr_blocks = ["10.0.0.0/8"]\n  prefix_list_ids = ["pl-1"]'),
    ("aws_security_group.web.id", '"sg-123"'),
    ("aws_security_group.web.id", "aws_security_group.missing.id"),
    ('"ingress"', "var.kind"),
    ("= 22", "= var.port"),
    ('"tcp"', "var.protocol"),
    ('type              = "ingress"', 'for_each = var.rules\n  type = "ingress"'),
])
def test_partly_unknown_rules_are_never_safe(tmp_path, old, new):
    assert old in OLD
    rule = OLD.replace(old, new)
    if "0.0.0.0/0" in rule:
        rule = rule.replace("0.0.0.0/0", "10.0.0.0/16")
    assert _judge(tmp_path, SAFE, SAFE + rule)[2].decision is not Decision.SAFE


def test_egress_and_disabled_rules_do_not_matter(tmp_path):
    egress = OLD.replace('"ingress"', '"egress"')
    disabled = OLD.replace('"admin"', '"off"').replace("from_port ", "count = 0\n  from_port ", 1)
    assert _judge(tmp_path, SAFE, SAFE + egress + disabled)[2].decision is Decision.SAFE


@pytest.mark.parametrize("rule, header, setting", [
    (OLD, 'resource "aws_security_group_rule" "admin" {', '  cidr_blocks = ["0.0.0.0/0"]'),
    (NEW, 'resource "aws_vpc_security_group_ingress_rule" "admin" {', '  cidr_ipv4 = "0.0.0.0/0"'),
], ids=["classic", "vpc"])
def test_fix_section_shows_the_rule_as_its_own_resource(tmp_path, rule, header, setting):
    config, diff, _ = _judge(tmp_path, SAFE, SAFE + rule)
    current = next(r.current for r in recommend(config) if r.resource.endswith(".admin"))
    assert current.splitlines()[0] == header and setting in current.splitlines()
    assert "ingress {" not in current
    edge = next(e for e in diff.new_edges if e.source == "INTERNET")
    assert edge.evidence.startswith(header) and "ingress {" not in edge.evidence


def _plan(address, values, unknown=None):
    resource_type, name = address.split(".")[-2:]
    entry = {"address": address, "mode": "managed", "type": resource_type, "name": name, "values": values}
    group = {"address": "aws_security_group.web", "mode": "managed", "type": "aws_security_group", "name": "web",
             "values": {"id": "sg-1", "name": "web", "ingress": []}}
    module = {"resources": [group, entry]}
    if address.startswith("module."):
        module = {"resources": [group], "child_modules": [{"address": "module.net", "resources": [entry]}]}
    return {"planned_values": {"root_module": module}, "resource_changes": [
        {"address": address, "type": resource_type, "change": {"actions": ["create"], "after_unknown": unknown or {}}}]}


VALUES = {"type": "ingress", "protocol": "tcp", "from_port": 22, "to_port": 22,
          "cidr_blocks": ["10.0.0.0/8"], "security_group_id": "sg-1", "self": False}


def test_plan_rule_is_complete_only_when_known():
    address = "aws_security_group_rule.a"
    usual = {"id": True, "source_security_group_id": True, "security_group_rule_id": True}
    assert parse_plan(_plan(address, VALUES, usual)).complete
    assert not parse_plan(_plan(address, VALUES, {"ipv6_cidr_blocks": True})).complete
    missing = {k: v for k, v in VALUES.items() if k != "cidr_blocks"}
    assert not parse_plan(_plan(address, missing, {"cidr_blocks": True})).complete


@pytest.mark.parametrize("address", ["module.net.aws_security_group_rule.a", "aws_security_group_rule.a[0]"])
def test_plan_rule_in_a_module_needs_a_known_group(address):
    assert parse_plan(_plan(address, VALUES)).complete
    opened = build_graph(parse_plan(_plan(address, {**VALUES, "cidr_blocks": ["0.0.0.0/0"]})))
    assert opened.has_edge("INTERNET", "aws_security_group.web")
    for group in ("sg-other", None):
        config = parse_plan(_plan(address, {**VALUES, "security_group_id": group}, {"security_group_id": group is None}))
        assert not config.complete
        assert any(d.resource == address and d.blocks_analysis for d in config.diagnostics)
