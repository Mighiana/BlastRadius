"""Defaults can prove danger, but a default alone never proves a change safe."""

from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.variables import apply_defaults, variable_defaults
from blastradius.security.decision import Decision, decide

SAFE = Path("examples/safe/main.tf").read_text(encoding="utf-8")
# The first match is the SSH rule.
LITERAL = 'cidr_blocks = ["10.0.0.0/24"]'


def _variable(default, name="cidr"):
    return f'variable "{name}" {{\n  default = {default}\n}}\n'


def _judge(tmp_path, before, after):
    results = []
    for name, files in (("before", before), ("after", after)):
        (tmp_path / name).mkdir()
        for file, text in (files if isinstance(files, dict) else {"main.tf": files}).items():
            (tmp_path / name / file).write_text(text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(tmp_path / name))))
    diff = compare(*results)
    return diff, decide(diff)


def _with(value, default, name="cidr"):
    return SAFE.replace(LITERAL, f"cidr_blocks = {value}", 1) + _variable(default, name)


@pytest.mark.parametrize("value, default", [
    ("[var.cidr]", '"0.0.0.0/0"'),
    ("var.cidr", '["10.0.0.0/8", "0.0.0.0/0"]'),
    ('["${var.cidr}/0"]', '"0.0.0.0"'),
    ('["0.0.0.0/${var.cidr}"]', "0"),
    ("[var.cidr, \"128.0.0.0/1\"]", '"0.0.0.0/1"'),
], ids=["item", "list", "text", "number", "split"])
def test_dangerous_default_blocks(tmp_path, value, default):
    assert _judge(tmp_path, SAFE, _with(value, default))[1].decision is Decision.BLOCK


def test_default_in_another_file_is_used(tmp_path):
    after = {"main.tf": SAFE.replace(LITERAL, "cidr_blocks = [var.cidr]", 1), "variables.tf": _variable('"0.0.0.0/0"')}
    assert _judge(tmp_path, SAFE, after)[1].decision is Decision.BLOCK


def test_new_use_of_a_private_default_needs_review(tmp_path):
    diff, decision = _judge(tmp_path, SAFE, _with("[var.cidr]", '"10.0.0.0/24"'))
    assert decision.decision is Decision.REVIEW and not diff.complete


def test_changed_private_default_needs_review(tmp_path):
    decision = _judge(tmp_path, _with("[var.cidr]", '"10.0.0.0/24"'), _with("[var.cidr]", '"10.1.0.0/24"'))[1]
    assert decision.decision is Decision.REVIEW


def test_unrelated_change_is_safe_when_the_default_is_untouched(tmp_path):
    before = _with("[var.cidr]", '"10.0.0.0/24"')
    after = before.replace('Name = "web-server"', 'Name = "web-server-2"')
    assert after != before
    diff, decision = _judge(tmp_path, before, after)
    assert decision.decision is Decision.SAFE and diff.complete
    assert any(d.code == "VARIABLE_DEFAULT_ASSUMED" for d in diff.after.diagnostics)


def test_same_variable_moved_to_ssh_needs_review(tmp_path):
    group = '''resource "aws_security_group" "a" {{
  ingress {{
    from_port   = {port}
    to_port     = {port}
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }}
}}
''' + _variable('"10.0.0.0/8"').replace("{", "{{").replace("}", "}}")
    decision = _judge(tmp_path, group.format(port=443), group.format(port=22))[1]
    assert decision.decision is Decision.REVIEW


def test_new_server_behind_an_assumed_default_needs_review(tmp_path):
    before = _with("[var.cidr]", '"10.0.0.0/24"')
    after = before + '''
resource "aws_instance" "extra" {
  ami                    = "ami-1"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]
}
'''
    assert _judge(tmp_path, before, after)[1].decision is Decision.REVIEW


def test_default_never_hides_a_resource(tmp_path):
    rule = '''
resource "aws_security_group_rule" "admin" {
  count             = var.enabled
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web.id
}
''' + _variable("0", "enabled")
    assert _judge(tmp_path, SAFE, SAFE + rule)[1].decision is Decision.BLOCK


@pytest.mark.parametrize("default", ["null", "var.other", '"${var.other}"', "cidrsubnet(\"0.0.0.0/0\", 1, 0)"])
def test_unknown_defaults_stay_unresolved(tmp_path, default):
    assert _judge(tmp_path, SAFE, _with("[var.cidr]", default))[1].decision is Decision.REVIEW


def test_private_database_by_default_needs_review(tmp_path):
    def database(value):
        return f'resource "aws_db_instance" "a" {{\n  engine = "postgres"\n  publicly_accessible = {value}\n}}\n'
    after = database("var.public") + _variable("false", "public")
    assert _judge(tmp_path, database("false"), after)[1].decision is Decision.REVIEW


def test_replacement_rules():
    defaults = variable_defaults([
        {"variable": [{'"a"': {"default": '"x"'}}, {'"n"': {"default": 5}}, {'"q"': {"default": '"a\\"b"'}},
                      {'"twice"': {"default": '"1"'}}, {'"twice"': {"default": '"2"'}}]},
    ])
    assert set(defaults) == {"a", "n", "q"}
    body = {"whole": "${var.n}", "text": '"p-${var.a}-${var.n}"', "escaped": '"$${var.a}"', "literal": '"var.a"',
            "quote": '"${var.q}"', "call": "${jsonencode({\"k\" = \"${var.a}\"})}", "math": "${var.n + 1}"}
    filled, used = apply_defaults(body, defaults)
    assert filled == {**body, "whole": 5, "text": '"p-x-5"'}
    assert set(used) == {"whole", "text"}
