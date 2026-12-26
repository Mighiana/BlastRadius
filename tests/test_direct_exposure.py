"""Direct exposures that do not need a multi-hop path to be dangerous."""

import json

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.plan_parser import parse_plan
from blastradius.policy import Policy
from blastradius.report import build_pr_comment, build_report
from blastradius.sarif import build_sarif
from blastradius.security.decision import Decision, decide
from blastradius.security.remediation import recommend

PRIVATE, PUBLIC = "10.0.0.0/8", "0.0.0.0/0"


def _hcl_diff(tmp_path, before, after):
    results = []
    for name, text in (("before", before), ("after", after)):
        directory = tmp_path / name
        directory.mkdir(exist_ok=True)
        (directory / "main.tf").write_text(text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(directory))))
    return compare(*results)


def _entry(resource_type, name, values, module=""):
    prefix = f"{module}." if module else ""
    return {"address": f"{prefix}{resource_type}.{name}", "mode": "managed",
            "type": resource_type, "name": name, "values": values}


def _plan_diff(before, after):
    def root(entries):
        nested = {}
        for entry in entries:
            module = entry["address"].rsplit(f".{entry['type']}.", 1)[0] if entry["address"].startswith("module.") else ""
            nested.setdefault(module, []).append(entry)
        return {"root_module": {"resources": nested.pop("", []),
                                "child_modules": [{"address": k, "resources": v} for k, v in nested.items()]}}
    plan = {"planned_values": root(after), "prior_state": {"values": root(before)}}
    return compare(*(analyze(build_graph(parse_plan(plan, phase))) for phase in ("before", "after")))


def _database(public, cidr):
    return f'''
resource "aws_security_group" "db" {{
  name = "db"
  ingress {{
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["{cidr}"]
  }}
}}
resource "aws_db_instance" "main" {{
  engine                 = "postgres"
  publicly_accessible    = {public}
  vpc_security_group_ids = [aws_security_group.db.id]
}}
'''


STANDALONE_RULES = {
    "aws_security_group_rule": '''
resource "aws_security_group_rule" "ssh" {{
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["{cidr}"]
  security_group_id = {group}
}}
''',
    "aws_vpc_security_group_ingress_rule": '''
resource "aws_vpc_security_group_ingress_rule" "ssh" {{
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
  cidr_ipv4         = "{cidr}"
  security_group_id = {group}
}}
''',
}


def _titles(diff):
    return [finding.title for finding in diff.new_findings]


# --- databases -------------------------------------------------------------

def test_database_opened_to_the_internet_is_named_and_blocked(tmp_path):
    diff = _hcl_diff(tmp_path, _database("false", PRIVATE), _database("true", PUBLIC))
    decision = decide(diff)
    assert decision.decision is Decision.BLOCK
    assert "aws_db_instance.main" in decision.headline
    assert diff.is_regression
    assert diff.score_delta < 0


def test_public_flag_without_an_open_security_group_is_reviewed_not_blocked(tmp_path):
    diff = _hcl_diff(tmp_path, _database("false", PRIVATE), _database("true", PRIVATE))
    decision = decide(diff)
    assert decision.decision is Decision.REVIEW
    assert "aws_db_instance.main" in decision.headline


def test_public_database_is_new_again_when_its_security_group_opens(tmp_path):
    diff = _hcl_diff(tmp_path, _database("true", PRIVATE), _database("true", PUBLIC))
    assert decide(diff).decision is Decision.BLOCK


def test_open_port_for_another_service_does_not_confirm_database_exposure(tmp_path):
    after = _database("true", PUBLIC).replace("5432", "443")
    assert decide(_hcl_diff(tmp_path, _database("false", PRIVATE), after)).decision is Decision.REVIEW


def test_private_database_only_reports_the_open_port(tmp_path):
    opened = _hcl_diff(tmp_path, _database("false", PRIVATE), _database("false", PUBLIC))
    assert [f.kind for f in opened.new_findings] == ["public_sensitive_port"]
    repaired = _hcl_diff(tmp_path, _database("true", PUBLIC), _database("false", PRIVATE))
    assert not repaired.new_findings and repaired.score_delta > 0
    narrowed = _hcl_diff(tmp_path, _database("true", PUBLIC), _database("true", PRIVATE))
    assert not narrowed.new_findings


def test_existing_exposure_is_not_reported_as_new(tmp_path):
    text = _database("true", PUBLIC)
    diff = _hcl_diff(tmp_path, text, text + "\n# comment\n")
    assert not diff.new_findings and decide(diff).decision is not Decision.BLOCK


def test_policy_can_turn_the_database_block_into_review(tmp_path):
    diff = _hcl_diff(tmp_path, _database("false", PRIVATE), _database("true", PUBLIC))
    decision = decide(diff, Policy(block_new_sensitive_exposure=False))
    assert decision.decision is Decision.REVIEW and "aws_db_instance.main" in decision.headline


@pytest.mark.parametrize("module", ["", "module.data", 'module.data["eu"].module.inner'])
def test_plan_database_is_found_in_root_and_modules(module):
    def side(public, cidr):
        return [
            _entry("aws_security_group", "db", {"id": "sg-1", "name": "db", "ingress": [
                {"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": [cidr]}]}, module),
            _entry("aws_db_instance", "main", {"id": "db", "engine": "postgres", "port": 5432,
                   "publicly_accessible": public, "vpc_security_group_ids": ["sg-1"]}, module),
        ]
    diff = _plan_diff(side(False, PRIVATE), side(True, PUBLIC))
    decision = decide(diff)
    assert decision.decision is Decision.BLOCK
    assert (f"{module}." if module else "") + "aws_db_instance.main" in decision.headline


@pytest.mark.parametrize("change", [
    lambda text: text.replace('"postgres"', '"postgres"\n  instance_class = "db.t3.small"'),
    lambda text: text.replace("  publicly_accessible    = false\n", ""),
])
def test_ordinary_change_to_a_private_database_is_safe(tmp_path, change):
    text = _database("false", PRIVATE)
    diff = _hcl_diff(tmp_path, text, change(text))
    assert diff.complete and decide(diff).decision is Decision.SAFE


def test_closing_a_public_database_is_safe(tmp_path):
    diff = _hcl_diff(tmp_path, _database("true", PUBLIC), _database("false", PRIVATE))
    assert diff.score_delta > 0 and decide(diff).decision is Decision.SAFE


@pytest.mark.parametrize("old, new", [
    ("= false", "= var.public"),
    ("= false", "= null"),
    ("= false", "= true"),
    ("= [aws_security_group.db.id]\n", "= [aws_security_group.db.id]\n}\nresource \"aws_db_instance\" \"b\" {\n  publicly_accessible = var.public\n"),
])
def test_unclear_or_public_database_setting_still_needs_review(tmp_path, old, new):
    text = _database("false", PRIVATE)
    diff = _hcl_diff(tmp_path, text, text.replace(old, new))
    assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("old, new", [
    ("[aws_security_group.db.id]", "[var.group_id]"),
    ("[aws_security_group.db.id]", '["sg-123"]'),
    ("[aws_security_group.db.id]", "[aws_security_group.db.id, var.group_id]"),
    ('"postgres"', "var.postgres_engine"),
    ('"postgres"', '"db2-se"'),
    ('"postgres"', '"postgres"\n  port = var.port'),
])
def test_public_database_with_unknown_access_stays_incomplete(tmp_path, old, new):
    text = _database("true", PRIVATE)
    diff = _hcl_diff(tmp_path, text, text.replace(old, new))
    assert not diff.complete and decide(diff).decision is Decision.REVIEW


def test_opening_the_group_of_a_private_database_is_not_safe(tmp_path):
    diff = _hcl_diff(tmp_path, _database("false", PRIVATE), _database("false", PUBLIC))
    assert decide(diff).decision is Decision.REVIEW


def test_unwritten_redshift_access_is_not_assumed_private(tmp_path):
    text = 'resource "aws_redshift_cluster" "dw" {{\n  node_type = "{size}"\n{public}}}\n'
    unknown = [text.format(size=size, public="") for size in ("ra3.large", "ra3.4xlarge")]
    private = [text.format(size=size, public="  publicly_accessible = false\n") for size in ("ra3.large", "ra3.4xlarge")]
    assert decide(_hcl_diff(tmp_path, *unknown)).decision is Decision.REVIEW
    assert decide(_hcl_diff(tmp_path, *private)).decision is Decision.SAFE


@pytest.mark.parametrize("values, expected", [
    ({"publicly_accessible": False}, Decision.SAFE),
    ({}, Decision.REVIEW),
    ({"publicly_accessible": None}, Decision.REVIEW),
])
def test_plan_database_is_only_settled_by_a_known_value(values, expected):
    def side(size, extra):
        return [_entry("aws_db_instance", "main", {"id": "db", "engine": "postgres", "instance_class": size, **extra})]
    diff = _plan_diff(side("db.t3.micro", {"publicly_accessible": False}), side("db.t3.small", values))
    assert decide(diff).decision is expected


# --- standalone security group rules ---------------------------------------

@pytest.mark.parametrize("kind", STANDALONE_RULES)
@pytest.mark.parametrize("group", ["aws_security_group.web.id", "var.group_id", '"sg-123"'])
def test_standalone_ssh_rule_is_named(tmp_path, kind, group):
    base = 'resource "aws_security_group" "web" {\n  name = "web"\n}\n'
    rule = STANDALONE_RULES[kind]
    diff = _hcl_diff(tmp_path, base + rule.format(cidr=PRIVATE, group=group), base + rule.format(cidr=PUBLIC, group=group))
    decision = decide(diff)
    assert decision.decision is Decision.REVIEW
    assert "SSH" in decision.headline
    assert diff.score_delta < 0
    assert decide(diff, Policy(block_public_admin_ports=True)).decision is Decision.BLOCK


@pytest.mark.parametrize("kind", STANDALONE_RULES)
def test_standalone_rule_completes_a_path_to_sensitive_data(tmp_path, kind):
    source = (__import__("pathlib").Path("examples/safe/main.tf")).read_text(encoding="utf-8")
    rule = STANDALONE_RULES[kind]
    diff = _hcl_diff(tmp_path, source, source + rule.format(cidr=PUBLIC, group="aws_security_group.web.id"))
    assert diff.new_critical_paths
    assert decide(diff).decision is Decision.BLOCK
    ingress = next(edge for edge in diff.new_edges if edge.source == "INTERNET")
    assert ingress.terraform_resource == f"{kind}.ssh"
    assert ingress.source_file == "main.tf"


def test_moving_an_open_rule_out_of_the_group_is_not_a_new_exposure(tmp_path):
    inline = '''
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
'''
    split = 'resource "aws_security_group" "web" {\n  name = "web"\n}\n' + STANDALONE_RULES[
        "aws_security_group_rule"].format(cidr=PUBLIC, group="aws_security_group.web.id")
    assert not _hcl_diff(tmp_path, inline, split).new_findings


@pytest.mark.parametrize("change", [
    ('type              = "ingress"', 'type              = "egress"'),
    ("= 22", "= 443"),
    ("from_port         = 22", "count = 0\n  from_port         = 22"),
])
def test_harmless_standalone_rules_are_not_named(tmp_path, change):
    base = 'resource "aws_security_group" "web" {\n  name = "web"\n}\n'
    rule = STANDALONE_RULES["aws_security_group_rule"].format(cidr=PUBLIC, group="aws_security_group.web.id")
    assert not _hcl_diff(tmp_path, base, base + rule.replace(*change)).new_findings


def test_plan_rule_in_a_module_is_named():
    def side(cidr):
        return [_entry("aws_vpc_security_group_ingress_rule", "ssh", {
            "ip_protocol": "-1", "from_port": None, "to_port": None, "cidr_ipv4": cidr,
            "security_group_id": "sg-9"}, "module.net")]
    diff = _plan_diff(side(PRIVATE), side(PUBLIC))
    assert "module.net.aws_vpc_security_group_ingress_rule.ssh" in decide(diff).headline


# --- Lambda function URLs --------------------------------------------------

def _function_url(auth):
    return f'''
resource "aws_lambda_function_url" "api" {{
  function_name      = "api"
  authorization_type = "{auth}"
}}
'''


def test_function_url_without_sign_in_is_named(tmp_path):
    diff = _hcl_diff(tmp_path, _function_url("AWS_IAM"), _function_url("NONE"))
    decision = decide(diff)
    assert decision.decision is Decision.REVIEW
    assert "aws_lambda_function_url.api" in decision.headline
    assert diff.score_delta < 0
    assert not _hcl_diff(tmp_path, _function_url("NONE"), _function_url("AWS_IAM")).new_findings


# --- administrator permissions ---------------------------------------------

def _policy(action, resource="*", effect="Allow"):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": effect, "Action": action, "Resource": resource}]})


@pytest.mark.parametrize("resource_type", ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"])
def test_administrator_policy_is_named(tmp_path, resource_type):
    def text(action):
        return f'resource "{resource_type}" "p" {{\n  policy = <<EOT\n{_policy(action)}\nEOT\n}}\n'
    diff = _hcl_diff(tmp_path, text(["s3:GetObject"]), text("*"))
    decision = decide(diff)
    assert f"{resource_type}.p" in decision.headline and "administrator" in decision.headline
    assert decision.decision is Decision.REVIEW and diff.score_delta < 0


def test_administrator_policy_document_is_named(tmp_path):
    def text(action):
        return f'''
data "aws_iam_policy_document" "p" {{
  statement {{
    actions   = ["{action}"]
    resources = ["*"]
  }}
}}
'''
    diff = _hcl_diff(tmp_path, text("s3:GetObject"), text("*"))
    assert "data.aws_iam_policy_document.p" in decide(diff).headline


@pytest.mark.parametrize("resource_type", [
    "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"])
def test_attaching_administrator_access_is_named(tmp_path, resource_type):
    def text(name):
        return f'resource "{resource_type}" "p" {{\n  role = "x"\n  policy_arn = "arn:aws:iam::aws:policy/{name}"\n}}\n'
    diff = _hcl_diff(tmp_path, text("ReadOnlyAccess"), text("AdministratorAccess"))
    assert f"{resource_type}.p" in decide(diff).headline


@pytest.mark.parametrize("policy", [
    _policy("*", "arn:aws:s3:::logs/*"), _policy("*", effect="Deny"), _policy("ec2:*")])
def test_limited_policies_are_not_called_administrator(tmp_path, policy):
    text = f'resource "aws_iam_policy" "p" {{\n  policy = <<EOT\n{policy}\nEOT\n}}\n'
    assert "admin_permissions" not in {f.kind for f in _hcl_diff(tmp_path, "", text).new_findings}


# --- reporting -------------------------------------------------------------

def test_findings_reach_every_report(tmp_path):
    diff = _hcl_diff(tmp_path, _database("false", PRIVATE), _database("true", PUBLIC))
    decision = decide(diff)
    title = _titles(diff)[0]
    assert title in [reason.label for reason in decision.reasons]
    assert title in build_report(diff, decision)
    assert "aws\\_db\\_instance.main" in build_pr_comment(diff, decision)
    sarif = build_sarif(diff, decision)["runs"][0]
    result = next(r for r in sarif["results"] if r["ruleId"] == "BR005")
    assert sarif["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == "BR005"
    assert result["level"] == "error" and result["locations"]
    config = parse_directory(tmp_path / "after")
    assert any(r.resource == "aws_db_instance.main" for r in recommend(config))


def test_the_core_demo_keeps_its_four_reasons_and_path_headline():
    safe, risky = (analyze(build_graph(parse_directory(f"examples/{name}"))) for name in ("safe", "vulnerable"))
    decision = decide(compare(safe, risky))
    assert len(decision.reasons) == 4 and "data marked sensitive" in decision.headline
