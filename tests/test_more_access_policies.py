"""Resource policy decisions for queues, secrets and repositories."""

import json
from typing import NamedTuple

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.terraform_parser import parse_directory
from blastradius.security.decision import Decision, decide

BASE = 'resource "aws_vpc" "main" {}\n'
SERVICE = {"Service": "events.amazonaws.com"}


class Service(NamedTuple):
    key: str
    owner: str
    link: str
    identifier: str
    action: str
    decision: Decision

    def resource(self, body=""):
        return f'resource "{self.owner}" "x" {{\n  name = "example"\n  {body}\n}}\n'

    def policy(self, expression, separate=False, target=None):
        if separate or self.key == "ecr":
            target = target or f"{self.owner}.x.{self.identifier}"
            return (self.resource() + f'resource "{self.owner}_policy" "p" {{\n'
                    f'  {self.link} = {target}\n  policy = {expression}\n}}\n')
        return self.resource(f"policy = {expression}")

    def document(self, **fields):
        statement = {"Principal": "*", "Action": self.action, "Effect": "Allow", "Resource": "*", **fields}
        return json.dumps({"Statement": [statement]})

    def grant(self, **fields):
        return f"jsonencode({self.document(**fields)})"


SERVICES = [
    Service("sqs", "aws_sqs_queue", "queue_url", "url", "sqs:SendMessage", Decision.REVIEW),
    Service("secret", "aws_secretsmanager_secret", "secret_arn", "arn", "secretsmanager:GetSecretValue", Decision.BLOCK),
    Service("ecr", "aws_ecr_repository", "repository", "name", "ecr:BatchGetImage", Decision.REVIEW),
]


@pytest.fixture(params=SERVICES, ids=lambda service: service.key)
def service(request):
    return request.param


def change(tmp_path, after, before=""):
    def result(name, text):
        root = tmp_path / name
        root.mkdir(exist_ok=True)
        (root / "main.tf").write_text(BASE + text, encoding="utf-8")
        return analyze(build_graph(parse_directory(root)))

    return compare(result("before", before), result("after", after))


@pytest.mark.parametrize("separate", [False, True])
def test_public(tmp_path, service, separate):
    diff = change(tmp_path, service.policy(service.grant(), separate))
    assert diff.complete and decide(diff).decision is service.decision
    assert [(f.kind, f.subject) for f in diff.new_findings] == [
        (f"public_{service.key}_policy", f"{service.owner}.x")]


def test_existing(tmp_path, service):
    public = service.policy(service.grant(Action="*"))
    diff = change(tmp_path, public, public)
    assert diff.after.graph.graph["exposures"] and not diff.new_findings
    assert decide(diff).decision is Decision.SAFE


def test_private_and_removal(tmp_path, service):
    assert decide(change(tmp_path, service.resource())).decision is Decision.SAFE
    diff = change(tmp_path, "", service.resource())
    expected = ["protected_resource_removed"] if service.key in ("secret", "sqs", "ecr") else []
    assert [f.kind for f in diff.new_findings] == expected
    assert decide(diff).decision is (Decision.REVIEW if expected else Decision.SAFE)


def test_one_account(tmp_path, service):
    grant = service.grant(Principal={"AWS": "arn:aws:iam::111122223333:root"})
    diff = change(tmp_path, service.policy(grant))
    assert [f.kind for f in diff.new_findings] == [f"external_{service.key}_policy"]
    assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("limit", [{}, {"Condition": {"StringEquals": {"aws:SourceAccount": "111122223333"}}}])
def test_service(tmp_path, service, limit):
    diff = change(tmp_path, service.policy(service.grant(Principal=SERVICE, **limit)))
    assert decide(diff).decision is Decision.SAFE


@pytest.mark.parametrize("fields", [
    {"Effect": "Deny"}, {"NotPrincipal": "*"}, {"NotAction": "*"},
    {"Condition": {"StringEquals": {"aws:Unknown": "x"}}},
])
def test_unsupported_statement(tmp_path, service, fields):
    diff = change(tmp_path, service.policy(service.grant(**fields)))
    assert not diff.complete and decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("expression", ['"bad json"', "var.missing", "null"])
def test_unreadable(tmp_path, service, expression):
    diff = change(tmp_path, service.policy(expression))
    assert "RESOURCE_POLICY_UNRESOLVED" in {d.code for d in diff.after.diagnostics}
    assert decide(diff).decision is Decision.REVIEW


def test_default(tmp_path, service):
    doc = service.document(Principal=SERVICE)
    variable = f'variable "doc" {{\n  default = <<JSON\n{doc}\nJSON\n}}\n'
    diff = change(tmp_path, variable + service.policy("var.doc"))
    assert "VARIABLE_DEFAULT_ASSUMED" in {d.code for d in diff.after.diagnostics}
    assert decide(diff).decision is Decision.REVIEW


def test_unlinked(tmp_path, service):
    text = service.policy(service.grant(Principal=SERVICE), True, '"missing"')
    diff = change(tmp_path, text)
    assert "UNRESOLVED_RELATIONSHIP" in {d.code for d in diff.after.diagnostics}
    assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("body", ["count = 0", "for_each = {}", 'dynamic "policy" {\n for_each = []\n content {}\n}'])
def test_unexpanded(tmp_path, service, body):
    diff = change(tmp_path, service.resource(body))
    assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("unknown", [False, True])
def test_plan(service, unknown):
    owner = {"type": service.owner, "name": "x", "address": service.owner + ".x",
             "values": {service.identifier: "example"}}
    values = {service.link: "example"}
    if not unknown:
        values["policy"] = service.document()
    policy = {"type": service.owner + "_policy", "name": "p", "address": service.owner + "_policy.p",
              "values": values}
    changes = [{**policy, "change": {"actions": ["create"], "after": values, "after_unknown": {"policy": unknown}}}]
    plan = {"format_version": "1.2", "resource_changes": changes,
            "prior_state": {"values": {"root_module": {"resources": [owner]}}},
            "planned_values": {"root_module": {"resources": [owner, policy]}}}
    before = analyze(build_graph(parse_plan(plan, "before")))
    after = analyze(build_graph(parse_plan(plan, "after")))
    diff = compare(before, after)
    if unknown:
        assert not diff.complete and decide(diff).decision is Decision.REVIEW
    else:
        assert diff.complete and decide(diff).decision is service.decision
        assert [(f.kind, f.subject) for f in diff.new_findings] == [(f"public_{service.key}_policy", owner["address"])]


@pytest.mark.parametrize("attribute", ["redrive_policy", "redrive_allow_policy"])
def test_queue_redrive(tmp_path, attribute):
    diff = change(tmp_path, SERVICES[0].resource(f'{attribute} = "{{}}"'))
    assert decide(diff).decision is Decision.REVIEW


def test_unknown_service_condition(tmp_path, service):
    grant = service.grant(Principal=SERVICE, Condition={"StringEquals": {"aws:Unknown": "x"}})
    diff = change(tmp_path, service.policy(grant))
    assert decide(diff).decision is Decision.REVIEW


def test_existing_unlinked(tmp_path, service):
    text = service.policy(service.grant(), True, "var.missing")
    diff = change(tmp_path, text, text)
    assert not diff.new_findings and not diff.complete and decide(diff).decision is Decision.SAFE
    diff = change(tmp_path, text, text.replace("var.missing", "var.another"))
    assert decide(diff).decision is service.decision


@pytest.mark.parametrize("address, values", [("module.a.OWNER.x", {}), ("OWNER.x[0]", {}), ("OWNER.x", None)])
def test_incomplete_plan(service, address, values):
    entry = {"type": service.owner, "address": address.replace("OWNER", service.owner), "name": "x", "values": values}
    result = analyze(build_graph(parse_plan({"planned_values": {"root_module": {"resources": [entry]}}})))
    assert any(d.blocks_analysis for d in result.diagnostics)


@pytest.mark.parametrize("guard, expected", [
    ("true", Decision.SAFE), ("false", Decision.SAFE), ("null", Decision.SAFE), ("var.unknown", Decision.REVIEW)])
def test_secret_public_policy_guard(tmp_path, guard, expected):
    secret = SERVICES[1]
    text = secret.policy(secret.grant(Principal=SERVICE), True)
    diff = change(tmp_path, text.replace("  policy =", f"  block_public_policy = {guard}\n  policy ="))
    assert decide(diff).decision is expected


@pytest.mark.parametrize("owner, values", [
    ("aws_sqs_queue", {"redrive_policy": "", "redrive_allow_policy": None}),
    ("aws_secretsmanager_secret_policy", {"secret_arn": "example", "policy": json.dumps({"Statement": [
        {"Effect": "Allow", "Principal": SERVICE, "Action": "*", "Resource": "*"}]}), "block_public_policy": None}),
])
def test_plan_settings_that_are_not_set_need_no_review(owner, values):
    entry = {"type": owner, "address": owner + ".x", "name": "x", "values": values}
    result = analyze(build_graph(parse_plan({"planned_values": {"root_module": {"resources": [entry]}}})))
    assert "UNSUPPORTED_CONTROL" not in {d.code for d in result.diagnostics}


@pytest.mark.parametrize("service, action", [
    (SERVICES[0], "sqs:ReceiveMessage"), (SERVICES[0], "sqs:PurgeQueue"),
    (SERVICES[0], "sqs:Delete*"), (SERVICES[0], "sqs:SetQueueAttributes"),
    (SERVICES[1], "secretsmanager:PutSecretValue"), (SERVICES[1], "secretsmanager:Update*"),
    (SERVICES[1], "secretsmanager:PutResourcePolicy"), (SERVICES[1], "secretsmanager:DeleteResourcePolicy"),
    (SERVICES[2], "ecr:GetDownloadUrlForLayer"), (SERVICES[2], "ecr:PutImage"),
    (SERVICES[2], "ecr:BatchDeleteImage"), (SERVICES[2], "ecr:*RepositoryPolicy"),
])
def test_actions(tmp_path, service, action):
    diff = change(tmp_path, service.policy(service.grant(Action=action)))
    assert [f.kind for f in diff.new_findings] == [f"public_{service.key}_policy"]
    assert decide(diff).decision is service.decision


def test_inline_ecr_is_outside_coverage(tmp_path):
    ecr = SERVICES[2]
    diff = change(tmp_path, ecr.resource("policy = " + ecr.grant(Principal=SERVICE)))
    assert "UNSUPPORTED_CONTROL" in {d.code for d in diff.after.diagnostics}
    assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("service", SERVICES[:2])
def test_plan_inline(service):
    entry = {"type": service.owner, "address": service.owner + ".x", "name": "x",
             "values": {"policy": service.document()}}
    result = analyze(build_graph(parse_plan({"planned_values": {"root_module": {"resources": [entry]}}})))
    assert [f.kind for f in result.graph.graph["exposures"]] == [f"public_{service.key}_policy"]
    assert not any(d.blocks_analysis for d in result.diagnostics)
