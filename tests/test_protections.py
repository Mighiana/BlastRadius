"""Changed protection of stored data needs review; new or untouched resources of the same types do not."""

import copy
from typing import Any

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.diff_engine import DATA_PROTECTION
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.protections import PROTECTION_SETTINGS
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide

BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "blast-b"\n}\n'


def block(kind: str, body: str) -> str:
    return f'resource "{kind}" "x" {{\n{body}\n}}\n'


TABLE = 'name = "t"\nbilling_mode = "PAY_PER_REQUEST"\nhash_key = "id"\nattribute {\n  name = "id"\n  type = "S"\n}\n'
VERSIONING = 'bucket = aws_s3_bucket.b.id\nversioning_configuration {\n  status = "%s"\n}'
EXPIRY = ('bucket = aws_s3_bucket.b.id\nrule {\n  id = "a"\n  status = "Enabled"\n  filter {}\n'
          '  expiration {\n    days = %s\n  }\n}')
CASES = {
    "recovery": ("aws_dynamodb_table", TABLE + "point_in_time_recovery {\n  enabled = true\n}",
                 TABLE + "point_in_time_recovery {\n  enabled = false\n}"),
    "recovery removed": ("aws_dynamodb_table", TABLE + "point_in_time_recovery {\n  enabled = true\n}", TABLE),
    "another key": ("aws_dynamodb_table", TABLE, TABLE.replace('"id"', '"order"')),
    "another name": ("aws_dynamodb_table", TABLE, TABLE.replace('"t"', '"u"')),
    "recovery in a dynamic block": tuple(["aws_dynamodb_table"] + [
        TABLE + 'dynamic "point_in_time_recovery" {\n  for_each = [%s]\n  content {\n    enabled = point_in_time_recovery.value\n  }\n}'
        % value for value in ("true", "false")]),
    "another stream": ("aws_kinesis_stream", 'name = "s"', 'name = "t"'),
    "deletion protection": ("aws_dynamodb_table", TABLE + "deletion_protection_enabled = true", TABLE),
    "stream encryption": ("aws_kinesis_stream", 'name = "s"\nencryption_type = "KMS"\nkms_key_id = "alias/aws/kinesis"',
                          'name = "s"\nencryption_type = "NONE"'),
    "versioning": ("aws_s3_bucket_versioning", VERSIONING % "Enabled", VERSIONING % "Suspended"),
    "expiry": ("aws_s3_bucket_lifecycle_configuration", EXPIRY % 365, EXPIRY % 1),
    "expiry in a variable": ("aws_s3_bucket_lifecycle_configuration", EXPIRY % "var.days", EXPIRY % "var.days"),
    "logs": ("aws_s3_bucket_logging", 'bucket = aws_s3_bucket.b.id\ntarget_bucket = "logs-a"\ntarget_prefix = "a/"',
             'bucket = aws_s3_bucket.b.id\ntarget_bucket = "logs-b"\ntarget_prefix = "a/"'),
}


def days(number: int) -> str:
    return f'variable "days" {{\n  default = {number}\n}}\n'


def result(tmp_path, before: str, after: str):
    sides = []
    for name, text in (("before", before), ("after", after)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.tf").write_text(text, "utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), name))
    diff = compare(*sides)
    return decide(diff).decision, [d.resource for d in diff.after.diagnostics if d.code == DATA_PROTECTION]


@pytest.mark.parametrize("name", CASES)
def test_a_changed_protection_needs_review(tmp_path, name):
    kind, old, new = CASES[name]
    assert result(tmp_path, BUCKET + days(365) + block(kind, old), BUCKET + days(1) + block(kind, new)) == (
        Decision.REVIEW, [kind + ".x"])


@pytest.mark.parametrize("name", CASES)
def test_untouched_or_with_another_change_is_quiet(tmp_path, name):
    kind, old, _ = CASES[name]
    text = BUCKET + days(365) + block(kind, old)
    assert result(tmp_path, text, text + 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n') == (Decision.SAFE, [])


@pytest.mark.parametrize("name", CASES)
def test_new_and_removed(tmp_path, name):
    kind, old, _ = CASES[name]
    lifecycle = kind.endswith("lifecycle_configuration")
    base, text = BUCKET + days(365), BUCKET + days(365) + block(kind, old)
    assert result(tmp_path, base, text) == ((Decision.REVIEW, [kind + ".x"]) if lifecycle else (Decision.SAFE, []))
    (tmp_path / "again").mkdir()
    decision, found = result(tmp_path / "again", text, base)
    assert bool(found) is (kind in ("aws_s3_bucket_versioning", "aws_s3_bucket_logging"))
    assert decision is (Decision.SAFE if lifecycle else decision) and (lifecycle or decision is not Decision.SAFE)


def test_a_new_project_with_expiry_is_quiet(tmp_path):
    text = BUCKET + block("aws_s3_bucket_lifecycle_configuration", EXPIRY % 30)
    assert result(tmp_path, 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n',
                  'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n' + text) == (Decision.SAFE, [])


@pytest.mark.parametrize("bucket", ['"somewhere-else"', "var.bucket", "data.aws_s3_bucket.d.id"])
def test_expiry_on_a_bucket_outside_the_project(tmp_path, bucket):
    base = 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n'
    rule = block("aws_s3_bucket_lifecycle_configuration", (EXPIRY % 1).replace("aws_s3_bucket.b.id", bucket))
    assert result(tmp_path, base, base + rule) == (Decision.REVIEW, ["aws_s3_bucket_lifecycle_configuration.x"])


def test_a_new_name_is_not_a_change(tmp_path):
    kind, old, _ = CASES["versioning"]
    text = BUCKET + block(kind, old)
    moved = text.replace('"x"', '"y"') + f"moved {{\n  from = {kind}.x\n  to = {kind}.y\n}}\n"
    assert result(tmp_path, text, moved) == (Decision.SAFE, [])


VALUES: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    "aws_dynamodb_table": ({"point_in_time_recovery": [{"enabled": True}]}, {"point_in_time_recovery": [{"enabled": False}]}),
    "aws_kinesis_stream": ({"encryption_type": "KMS"}, {"encryption_type": "NONE"}),
    "aws_s3_bucket_versioning": ({"versioning_configuration": [{"status": "Enabled"}]},
                                 {"versioning_configuration": [{"status": "Suspended"}]}),
    "aws_s3_bucket_logging": ({"target_bucket": "a"}, {"target_bucket": "b"}),
    "aws_s3_bucket_lifecycle_configuration": ({"rule": [{"expiration": [{"days": 365}]}]},
                                              {"rule": [{"expiration": [{"days": 1}]}]}),
}


def plan_decision(kind: str, before: dict[str, Any], after: dict[str, Any], sensitive: Any = None,
                  actions: tuple[str, ...] = ("update",)) -> Decision:
    address = f'module.m.{kind}.x["a"]'
    row = {"address": address, "mode": "managed", "type": kind, "name": "x", "index": "a"}

    def side(values):
        return {"root_module": {"child_modules": [{"address": "module.m", "resources": [
            {**row, "values": values, "sensitive_values": sensitive or {}}]}]}}

    plan = {"format_version": "1.2", "complete": True, "planned_values": side(after), "prior_state": {"values": side(before)},
            "resource_changes": [{**row, "change": {"actions": list(actions), "before": before, "after": after}}]}

    def look(data):
        return decide(compare(*(analyze(build_graph(parse_plan(copy.deepcopy(data), s)), s) for s in ("before", "after")))).decision

    assert look(plan) is look(reduce_plan(plan)) or sensitive
    return look(reduce_plan(plan))


@pytest.mark.parametrize("kind", PROTECTION_SETTINGS)
def test_in_a_plan(kind):
    old, new = VALUES[kind]
    assert plan_decision(kind, old, new) is Decision.REVIEW
    assert plan_decision(kind, {**old, "tags": {"a": "1"}}, {**old, "tags": {"a": "2"}}) is Decision.SAFE
    assert plan_decision(kind, old, old, actions=("delete", "create")) is Decision.REVIEW
    assert plan_decision(kind, old, old, actions=("create", "delete")) is Decision.REVIEW
    # An older `plan_export` left these settings out, and a hidden one cannot be compared.
    assert plan_decision(kind, {}, {}) is Decision.REVIEW
    assert plan_decision(kind, old, new, sensitive=dict.fromkeys(old, True)) is Decision.REVIEW


@pytest.mark.parametrize("name, unknown, expected", [
    ("blast-new", False, Decision.SAFE), (None, True, Decision.SAFE), ("somewhere-else", False, Decision.REVIEW)])
def test_a_new_expiry_rule_in_a_plan(name, unknown, expected):
    kind = "aws_s3_bucket_lifecycle_configuration"
    queue = {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue", "name": "q", "values": {"name": "q"}}
    bucket = {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "blast-new"}}
    rule = {"address": f"{kind}.x", "mode": "managed", "type": kind, "name": "x",
            "values": {"rule": [{"expiration": [{"days": 1}]}], **({"bucket": name} if name else {})}}
    plan = {"format_version": "1.2", "complete": True, "planned_values": {"root_module": {"resources": [queue, bucket, rule]}},
            "prior_state": {"values": {"root_module": {"resources": [queue]}}},
            "resource_changes": [{**{k: v for k, v in r.items() if k != "values"}, "change": {
                "actions": ["create"], "before": None, "after": r["values"], "after_unknown": {}}} for r in (bucket, rule)]}
    for data in (plan, reduce_plan(plan)):
        after = analyze(build_graph(parse_plan(copy.deepcopy(data), "after")), "after")
        diff = compare(analyze(build_graph(parse_plan(copy.deepcopy(data), "before")), "before"), after)
        found = [d for d in diff.after.diagnostics if d.code == DATA_PROTECTION]
        assert bool(found) is (expected is Decision.REVIEW)
