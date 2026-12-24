"""Restorations use the customer's literals and leave the submitted files alone."""
import io
import json
from pathlib import Path

import pytest

from blastradius import cli
from blastradius.graph import analyze, build_graph
from blastradius.parser import parse_directory
from blastradius.parser.coverage import DATABASE_TYPES
from blastradius.security.exposures import new_findings
from blastradius.security.remediation import RemediationPlan, generate_safer_config
from blastradius.security.verify_fix import verify_fix

GROUP = 'resource "aws_security_group" "net" { name = "admin" }\n'
BUCKET = 'resource "aws_s3_bucket" "store" { bucket = "my-store" }\n'
RULE = 'security_group_id = aws_security_group.net.id\n  from_port = 3389\n  to_port = 3389\n  '
FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
CASES = [
    *((kind, "publicly_accessible", "false", "true", "") for kind in DATABASE_TYPES),
    ("aws_lambda_function_url", "authorization_type", '"AWS_IAM"', '"NONE"', ""),
    *(("aws_s3_bucket_public_access_block", flag, "true", "false", "bucket = aws_s3_bucket.store.id")
      for flag in FLAGS),
    *(("aws_security_group_rule", name, f'["{safe}"]', f'["{opened}"]', RULE + 'type = "ingress"\n  protocol = "tcp"')
      for name, safe, opened in [("cidr_blocks", "10.73.0.0/16", "0.0.0.0/0"),
                                 ("ipv6_cidr_blocks", "fd00::/64", "::/0")]),
    *(("aws_vpc_security_group_ingress_rule", name, f'"{safe}"', f'"{opened}"', RULE + 'ip_protocol = "tcp"')
      for name, safe, opened in [("cidr_ipv4", "10.73.0.0/16", "0.0.0.0/0"),
                                 ("cidr_ipv6", "fd00::/64", "::/0")]),
]


def files(root: Path, before: str, after: str) -> tuple[Path, Path]:
    a, b = root / "before", root / "after"
    for folder, text in ((a, before), (b, after)):
        folder.mkdir(exist_ok=True)
        (folder / "main.tf").write_bytes(text.encode())
    return a, b


def analysis(folder: Path):
    return analyze(build_graph(parse_directory(folder)), folder.name)


@pytest.mark.parametrize("kind,key,old,new,extra", CASES)
def test_restore(tmp_path, kind, key, old, new, extra):
    def source(value, more=""):
        return (GROUP + BUCKET + f'resource "{kind}" "example" {{\n  {extra}\n{more}'
                f'  # {key} = {new}\n  {key}  =   {value}  # keep\n}}\n').replace("\n", "\r\n")

    before, after = files(tmp_path, source(old), source(new))
    plan = generate_safer_config(after, baseline_dir=before)
    assert plan.patched_files == {"main.tf": source(old)}
    candidate = analysis(after)
    check = verify_fix(analysis(before), candidate, plan, after, tmp_path / "copy")
    assert check and check.removed_findings
    # Lambda URL paths are outside graph coverage even when sign-in is restored.
    assert check.status.value == ("partial" if kind == "aws_lambda_function_url" else "verified")
    assert not check.remaining_findings and not check.introduced_findings and not check.coverage_regressed
    assert not new_findings(candidate.exposures, analysis(tmp_path / "copy").exposures)
    assert (after / "main.tf").read_bytes() == source(new).encode()
    assert not generate_safer_config(after).can_autofix
    for baseline in (GROUP, source(new), source("var.setting"), source(old, "  count = 1\n")):
        files(tmp_path, baseline, source(new))
        assert not generate_safer_config(after, baseline_dir=before).can_autofix
    for unsafe in ("  count = 1\n", "  for_each = {}\n", "  lifecycle { prevent_destroy = true }\n",
                   "  description = <<END\nhello\nEND\n", '  dynamic "item" { for_each = [] }\n'):
        files(tmp_path, source(old), source(new, unsafe))
        assert not generate_safer_config(after, baseline_dir=before).can_autofix
    files(tmp_path, source(old), source(new) + source(new))
    assert not generate_safer_config(after, baseline_dir=before).can_autofix


def test_remove_one_literal(tmp_path):
    rule = GROUP + 'resource "aws_security_group_rule" "ssh" {\n' + RULE + '''
  type = "ingress"
  protocol = "tcp"
  cidr_blocks = ["10.1.0.0/16", "0.0.0.0/0"]
}
'''
    before, after = files(tmp_path, GROUP, rule)
    plan = generate_safer_config(after)
    assert plan.patched_files["main.tf"] == rule.replace(', "0.0.0.0/0"', " ")
    check = verify_fix(analysis(before), analysis(after), plan, after, tmp_path / "copy")
    assert check and check.status.value == "verified" and not check.introduced_findings


def test_partial_and_regression(tmp_path):
    db = 'resource "aws_db_instance" "db" { publicly_accessible = false }\n'
    url = 'resource "aws_lambda_function_url" "api" { authorization_type = "NONE" }\n'
    before, after = files(tmp_path, db, db.replace("false", "true") + url)
    plan = generate_safer_config(after, baseline_dir=before)
    check = verify_fix(analysis(before), analysis(after), plan, after, tmp_path / "copy")
    assert check and check.status.value == "partial"
    assert check.remaining_findings == [{"kind": "public_function", "resource": "aws_lambda_function_url.api"}]
    bad = RemediationPlan(patched_files={"main.tf": db + url})
    check = verify_fix(analysis(before), analysis(before), bad, before, tmp_path / "bad")
    assert check and check.status.value == "unresolved" and check.coverage_regressed
    assert check.introduced_findings == [{"kind": "public_function", "resource": "aws_lambda_function_url.api"}]


def test_cli_preserves_decision_for_disabled_safeguard(tmp_path):
    block = BUCKET + '''resource "aws_s3_bucket_public_access_block" "guard" {
  bucket = aws_s3_bucket.store.id
  block_public_policy = true
}
'''
    before, after = files(tmp_path, block, block.replace("true", "false"))
    output = io.StringIO()
    assert cli.run(["--before", str(before), "--after", str(after), "--format", "json"], output) == 0
    result = json.loads(output.getvalue())
    assert result["decision"] == "REVIEW REQUIRED"
    assert result["fix"]["status"] == "verified"
    assert result["fix"]["removed_findings"] == [
        {"kind": "block_public_policy", "resource": "aws_s3_bucket_public_access_block.guard"}]


def test_only_new_family_and_no_policy_edits(tmp_path):
    source = GROUP + 'resource "aws_security_group_rule" "admin" {\n' + RULE + '''
  type = "ingress"
  protocol = "tcp"
  cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]
  ipv6_cidr_blocks = ["fd00::/64"]
}
resource "aws_iam_role" "role" {
  description = <<TEXT
acl = "public-read"
ingress {
  from_port = 22
  cidr_blocks = ["0.0.0.0/0"]
}
TEXT
}
'''
    before, after = files(tmp_path, source, source.replace("fd00::/64", "::/0"))
    plan = generate_safer_config(after, baseline_dir=before)
    assert plan.patched_files == {"main.tf": source}
    check = verify_fix(analysis(before), analysis(after), plan, after, tmp_path / "copy")
    assert check and not check.introduced_findings


def test_resolved_variable_is_not_a_literal(tmp_path):
    source = '''variable "public" { default = true }
resource "aws_db_instance" "main" { publicly_accessible = false }
'''
    before, after = files(tmp_path, source, source.replace("false", "var.public"))
    assert not generate_safer_config(after, baseline_dir=before).can_autofix


@pytest.mark.parametrize("port,rule_type", [(443, "ingress"), (22, "egress")])
def test_unrelated_rules_are_unchanged(tmp_path, port, rule_type):
    rule = GROUP + f'''resource "aws_security_group_rule" "other" {{
  security_group_id = aws_security_group.net.id
  from_port = {port}
  to_port = {port}
  protocol = "tcp"
  type = "{rule_type}"
  cidr_blocks = ["10.0.0.0/8"]
}}
'''
    before, after = files(tmp_path, rule, rule.replace("10.0.0.0/8", "0.0.0.0/0"))
    assert not generate_safer_config(after, baseline_dir=before).can_autofix


def test_other_family_can_supply_remaining_source(tmp_path):
    rule = GROUP + 'resource "aws_security_group_rule" "admin" {\n' + RULE + '''
  type = "ingress"
  protocol = "tcp"
  cidr_blocks = ["10.1.0.0/16"]
  ipv6_cidr_blocks = ["::/0"]
}
'''
    before, after = files(tmp_path, GROUP, rule)
    plan = generate_safer_config(after)
    assert plan.patched_files["main.tf"] == rule.replace('"::/0"', "")
    check = verify_fix(analysis(before), analysis(after), plan, after, tmp_path / "copy")
    assert check and not check.introduced_findings and not check.remaining_findings


INGRESS = """resource "aws_security_group" "web" {{
  {extra}
  ingress {{
    # office access
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [{ranges}]
  }}
}}
"""


def _inline(tmp_path, before, after, extra=""):
    from blastradius.security.remediation import generate_safer_config

    for name, ranges in (("b", before), ("a", after)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(INGRESS.format(ranges=ranges, extra=extra), encoding="utf-8")
    return generate_safer_config(tmp_path / "a", baseline_dir=tmp_path / "b").patched_files.get("main.tf", "")


def test_an_inline_rule_gets_the_customers_own_range_back(tmp_path):
    patched = _inline(tmp_path, '"203.0.113.0/28", "10.4.0.0/16"', '"0.0.0.0/0"')
    assert patched == INGRESS.format(ranges='"203.0.113.0/28", "10.4.0.0/16"', extra="")


@pytest.mark.parametrize("before", ['"0.0.0.0/0"', "var.office"])
def test_an_inline_rule_without_a_known_earlier_range_uses_the_example_range(tmp_path, before):
    assert '["10.0.0.0/24"]' in _inline(tmp_path, before, '"0.0.0.0/0"' if "var" in before else '"0.0.0.0/0", "::/0"')


def test_an_inline_rule_in_a_counted_group_is_still_fixed(tmp_path):
    assert '["10.4.0.0/16"]' in _inline(tmp_path, '"10.4.0.0/16"', '"0.0.0.0/0"', extra="count = 2")
