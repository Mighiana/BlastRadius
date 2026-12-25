"""A type that opens nothing is quiet when new or untouched; a changed one needs review."""

import copy
from typing import Any

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.diff_engine import CHANGED_SETTING
from blastradius.parser.coverage import INERT_TYPES
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.tracked import SECRET_TYPES, TRACKED_SETTINGS, TRACKED_TYPES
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
    "replica removed": ("aws_dynamodb_table", TABLE + 'replica {\n  region_name = "us-west-2"\n}', TABLE),
    "forced TLS": ("aws_rds_cluster_parameter_group", 'family = "aurora-postgresql16"\nparameter {\n  name = "rds.force_ssl"\n  value = "1"\n}',
                   'family = "aurora-postgresql16"\nparameter {\n  name = "rds.force_ssl"\n  value = "0"\n}'),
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
    return decide(diff).decision, [d.resource for d in diff.after.diagnostics if d.code == CHANGED_SETTING]


@pytest.mark.parametrize("name", CASES)
def test_a_changed_setting_needs_review(tmp_path, name):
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
    part = kind.endswith(("lifecycle_configuration", "versioning", "logging"))
    base, text = BUCKET + days(365), BUCKET + days(365) + block(kind, old)
    assert result(tmp_path, base, text) == ((Decision.REVIEW, [kind + ".x"]) if part else (Decision.SAFE, []))
    (tmp_path / "again").mkdir()
    decision, found = result(tmp_path / "again", text, base)
    assert bool(found) is (kind not in ("aws_dynamodb_table", "aws_kinesis_stream"))
    assert decision is not Decision.SAFE   # a removed table or stream has its own finding


@pytest.mark.parametrize("name", ["terraform.tfvars", "prod.auto.tfvars", "terraform.tfvars.json"])
def test_a_value_from_a_variable_file(tmp_path, name):
    text = 'variable "hours" {\n  type = number\n  default = 168\n}\n' + block(
        "aws_kinesis_stream", 'name = "s"\nretention_period = var.hours')
    sides = []
    for side, hours in (("before", 168), ("after", 24)):
        folder = tmp_path / side
        folder.mkdir()
        (folder / "main.tf").write_text(text, "utf-8")
        (folder / name).write_text(f'{{"hours": {hours}}}' if name.endswith("json") else f"hours = {hours}\n", "utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), side))
    assert decide(compare(*sides)).decision is Decision.REVIEW


SECRET = 'resource "aws_secretsmanager_secret" "s" {\n  name = "s"\n}\n'
VERSION = "aws_secretsmanager_secret_version"


def test_a_secret_version(tmp_path):
    def text(value):
        return SECRET + block(VERSION, f'secret_id = aws_secretsmanager_secret.s.id\nsecret_string = {value}')

    cases = [(text("var.db"), text("var.api"), Decision.REVIEW), (text("var.db"), text("var.db"), Decision.SAFE),
             (BUCKET, BUCKET + text("var.db"), Decision.SAFE), (SECRET, text("var.db"), Decision.REVIEW),
             (BUCKET, BUCKET + block(VERSION, 'secret_id = "prod/db"\nsecret_string = "x"'), Decision.REVIEW)]
    for number, (before, after, expected) in enumerate(cases):
        (tmp_path / str(number)).mkdir()
        assert result(tmp_path / str(number), before, after)[0] is expected, number


def test_a_reduced_plan_holds_nothing_of_a_secret():
    row = {"address": f"{VERSION}.x", "mode": "managed", "type": VERSION, "name": "x"}
    values = {"secret_id": "arn:aws:secretsmanager:eu-central-1:1:secret:s", "secret_string": "hunter2"}
    side = {"root_module": {"resources": [{**row, "values": values, "sensitive_values": {"secret_string": True}}]}}
    changes = [{**row, "change": {"actions": ["update"], "before": values, "after": values}}]
    once = reduce_plan({"format_version": "1.2", "planned_values": side, "prior_state": {"values": side}, "resource_changes": changes})
    kept = once["planned_values"]["root_module"]["resources"][0]["values"]
    assert kept == {"secret_id": values["secret_id"]} and "hunter2" not in str(once) and TRACKED_SETTINGS not in str(once)


@pytest.mark.parametrize("value", ["tonumber(aws_ssm_parameter.days.value)", "local.days", "tonumber(each.value.value)\nfor_each = aws_ssm_parameter.days"])
def test_a_value_that_comes_from_another_resource(tmp_path, value):
    def text(hours, tag="a"):
        return ('locals {\n  days = tonumber(aws_ssm_parameter.days.value)\n}\n'
                f'resource "aws_ssm_parameter" "days" {{\n  name = "d"\n  type = "String"\n  value = "{hours}"\n}}\n'
                f'resource "aws_kms_key" "k" {{\n  description = "{tag}"\n}}\n'
                + block("aws_kinesis_stream", f'name = "s"\nretention_period = {value}\nkms_key_id = aws_kms_key.k.arn'))

    assert result(tmp_path, text(168), text(24)) == (Decision.REVIEW, ["aws_kinesis_stream.x"])
    (tmp_path / "again").mkdir()
    assert result(tmp_path / "again", text(168), text(168, "b"))[1] == []


def test_a_command_that_runs_more_often(tmp_path):
    def text(names):
        return 'resource "terraform_data" "m" {\n  for_each = toset([%s])\n  provisioner "local-exec" {\n    command = "./migrate.sh ${each.key}"\n  }\n}\n' % names

    assert result(tmp_path, BUCKET + text('"staging"'), BUCKET + text('"staging", "production"'))[0] is not Decision.SAFE


def test_a_bucket_name_in_a_local(tmp_path):
    def text(name):
        return f'locals {{\n  logs = {{\n    bucket = "{name}"\n  }}\n}}\n' + BUCKET + block(
            "aws_s3_bucket_logging", "bucket = aws_s3_bucket.b.id\ntarget_bucket = local.logs.bucket")

    assert result(tmp_path, text("audit"), text("other")) == (Decision.REVIEW, ["aws_s3_bucket_logging.x"])


def test_an_id_that_is_the_value(tmp_path):
    def text(keeper):
        return (f'resource "random_uuid" "t" {{\n  keepers = {{\n    a = "{keeper}"\n  }}\n}}\n' + SECRET + block(
            VERSION, "secret_id = aws_secretsmanager_secret.s.id\nsecret_string = random_uuid.t.id"))

    assert result(tmp_path, text(1), text(2)) == (Decision.REVIEW, [VERSION + ".x"])


def test_another_bucket_behind_the_same_id(tmp_path):
    def text(name, tag="a"):
        return (f'resource "aws_s3_bucket" "logs" {{\n  bucket = "{name}"\n  tags = {{\n    A = "{tag}"\n  }}\n}}\n' + BUCKET
                + block("aws_s3_bucket_logging", "bucket = aws_s3_bucket.b.id\ntarget_bucket = aws_s3_bucket.logs.id"))

    assert result(tmp_path, text("audit"), text("other")) == (Decision.REVIEW, ["aws_s3_bucket_logging.x"])
    (tmp_path / "again").mkdir()
    assert result(tmp_path / "again", text("audit"), text("audit", "b")) == (Decision.SAFE, [])


def test_a_random_part_of_another_bucket_name(tmp_path):
    def text(keeper):
        return (f'resource "random_pet" "p" {{\n  keepers = {{\n    a = "{keeper}"\n  }}\n}}\n'
                'resource "aws_s3_bucket" "logs" {\n  bucket = "logs-${random_pet.p.id}"\n}\n' + BUCKET + block(
                    "aws_s3_bucket_logging", "bucket = aws_s3_bucket.b.id\ntarget_bucket = aws_s3_bucket.logs.id"))

    assert result(tmp_path, text(1), text(2)) == (Decision.REVIEW, ["aws_s3_bucket_logging.x"])


@pytest.mark.parametrize("to", ["aws_dynamodb_table.x", 'aws_dynamodb_table.x["a"]'])
def test_an_imported_table_exists_already(tmp_path, to):
    text = block("aws_dynamodb_table", TABLE) + f'import {{\n  to = {to}\n  id = "t"\n}}\n'
    assert result(tmp_path, BUCKET, BUCKET + text) == (Decision.REVIEW, ["aws_dynamodb_table.x"])


@pytest.mark.parametrize("change", [{"actions": ["no-op"], "importing": {"id": "t"}}, {"actions": ["update"], "importing": {"id": "t"}}])
def test_an_imported_table_in_a_plan(change):
    row = {"address": "aws_dynamodb_table.x", "mode": "managed", "type": "aws_dynamodb_table", "name": "x"}
    queue = {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue", "name": "q", "values": {"name": "q"}}
    values = {"name": "t", "point_in_time_recovery": [{"enabled": False}]}
    plan = {"format_version": "1.2", "complete": True, "prior_state": {"values": {"root_module": {"resources": [queue]}}},
            "planned_values": {"root_module": {"resources": [queue, {**row, "values": values}]}},
            "resource_changes": [{**row, "change": {**change, "before": values, "after": values}}]}
    for data in (plan, reduce_plan(plan)):
        diff = compare(*(analyze(build_graph(parse_plan(copy.deepcopy(data), s)), s) for s in ("before", "after")))
        assert [d.resource for d in diff.after.diagnostics if d.code == CHANGED_SETTING] == ["aws_dynamodb_table.x"]


def test_an_unread_bucket_expression_that_changes(tmp_path):
    def text(bucket):
        return ('variable "other" {\n  default = null\n}\n' + BUCKET + BUCKET.replace('"b"', '"c"').replace("blast-b", "blast-c")
                + 'resource "aws_kms_key" "k" {}\n' + block(
            "aws_s3_bucket_server_side_encryption_configuration",
            f"bucket = coalesce(var.other, aws_s3_bucket.{bucket}.id)\nrule {{\n  apply_server_side_encryption_by_default {{\n"
            '    sse_algorithm = "aws:kms"\n    kms_master_key_id = aws_kms_key.k.arn\n  }\n}'))

    assert result(tmp_path, text("b"), text("c"))[0] is Decision.REVIEW
    (tmp_path / "again").mkdir()
    assert result(tmp_path / "again", text("b"), text("b") + 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n')[0] is Decision.SAFE


def test_a_value_from_another_file(tmp_path):
    text = block("aws_kinesis_stream", 'name = "s"\nretention_period = tonumber(file("days.txt"))')
    assert result(tmp_path, text, text) == (Decision.REVIEW, ["aws_kinesis_stream.x"])


def test_a_new_schedule_for_servers_that_exist(tmp_path):
    base = 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n'
    schedule = block("aws_autoscaling_schedule", 'scheduled_action_name = "a"\nautoscaling_group_name = "web"\nmin_size = 0\nmax_size = 0')
    assert result(tmp_path, base, base + schedule) == (Decision.REVIEW, ["aws_autoscaling_schedule.x"])


def test_every_type_is_tracked_unless_there_is_a_reason():
    before = {"aws_vpc", "aws_subnet", "aws_route_table", "aws_route_table_association", "aws_route", "aws_internet_gateway",
              "aws_nat_gateway", "aws_eip", "aws_vpc_dhcp_options", "aws_vpc_dhcp_options_association", "aws_flow_log",
              "aws_cloudwatch_log_group", "aws_cloudwatch_metric_alarm", "aws_kms_alias", "aws_key_pair", "aws_ebs_volume",
              "aws_ebs_snapshot", "aws_volume_attachment", "aws_placement_group", "aws_db_subnet_group",
              "aws_db_parameter_group", "aws_db_option_group", "aws_ecr_repository", "aws_ssm_parameter",
              "aws_s3_bucket_server_side_encryption_configuration", "aws_acm_certificate", "aws_acm_certificate_validation",
              "aws_route53_zone", "aws_route53_record"}   # inert since the first releases
    assert {kind for kind in INERT_TYPES if kind.startswith("aws_")} - TRACKED_TYPES == before
    assert TRACKED_TYPES <= INERT_TYPES


def test_only_tags_or_capacity(tmp_path):
    old = TABLE.replace("PAY_PER_REQUEST", "PROVISIONED") + "read_capacity = 1\nwrite_capacity = 1\n"
    new = TABLE + 'tags = {\n  Team = "a"\n}\n'
    assert result(tmp_path, block("aws_dynamodb_table", old), block("aws_dynamodb_table", new)) == (Decision.SAFE, [])


def test_a_new_project_with_expiry_is_quiet(tmp_path):
    text = BUCKET + block("aws_s3_bucket_lifecycle_configuration", EXPIRY % 30)
    assert result(tmp_path, 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n',
                  'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n' + text) == (Decision.SAFE, [])


@pytest.mark.parametrize("bucket", ['"somewhere-else"', "var.bucket", 'var.days != "" ? var.days : aws_s3_bucket.b.id', "data.aws_s3_bucket.d.id"])
def test_expiry_on_a_bucket_outside_the_project(tmp_path, bucket):
    base = 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n'
    rule = block("aws_s3_bucket_lifecycle_configuration", (EXPIRY % 1).replace("aws_s3_bucket.b.id", bucket))
    assert result(tmp_path, base, base + BUCKET + rule) == (Decision.REVIEW, ["aws_s3_bucket_lifecycle_configuration.x"])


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


def test_the_reduced_plan_holds_a_digest_and_no_settings():
    row = {"address": "aws_dynamodb_table.x", "mode": "managed", "type": "aws_dynamodb_table", "name": "x"}
    values = {"name": "internal-orders", "replica": [{"region_name": "us-west-2"}]}
    side = {"root_module": {"resources": [{**row, "values": values}]}}
    once = reduce_plan({"format_version": "1.2", "planned_values": side, "prior_state": {"values": side}, "resource_changes": []})
    assert list(once["planned_values"]["root_module"]["resources"][0]["values"]) == [TRACKED_SETTINGS]
    assert "internal-orders" not in str(once) and reduce_plan(once) == once


@pytest.mark.parametrize("kind", sorted(TRACKED_TYPES))
def test_in_a_plan(kind):
    old, new = VALUES.get(kind, ({"name": "a", "parameter": [{"value": "1"}]}, {"name": "a", "parameter": [{"value": "0"}]}))
    assert plan_decision(kind, old, new) is Decision.REVIEW
    only_tags = plan_decision(kind, {**old, "tags": {"a": "1"}}, {**old, "tags": {"a": "2"}})
    assert only_tags is (Decision.REVIEW if kind in SECRET_TYPES else Decision.SAFE)
    assert plan_decision(kind, old, old, actions=("no-op",)) is Decision.SAFE
    assert plan_decision(kind, old, old, actions=("delete", "create")) is Decision.REVIEW
    assert plan_decision(kind, old, old, actions=("create", "delete")) is Decision.REVIEW
    # An older `plan_export` left these settings out, and a hidden one cannot be compared.
    assert plan_decision(kind, {}, {}) is Decision.REVIEW
    assert plan_decision(kind, old, new, sensitive=dict.fromkeys(old, True)) is Decision.REVIEW


OWN = ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]


@pytest.mark.parametrize("name, references, expected", [
    ("blast-new", OWN, Decision.SAFE), (None, OWN, Decision.SAFE), ("somewhere-else", [], Decision.REVIEW),
    (None, ["data.aws_s3_bucket.d.id", "data.aws_s3_bucket.d"], Decision.REVIEW), (None, [], Decision.REVIEW),
    (None, [*OWN, "data.aws_s3_bucket.d.id", "data.aws_s3_bucket.d"], Decision.REVIEW)])
def test_a_new_expiry_rule_in_a_plan(name, references, expected):
    kind = "aws_s3_bucket_lifecycle_configuration"
    queue = {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue", "name": "q", "values": {"name": "q"}}
    bucket = {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "blast-new"}}
    rule = {"address": f"{kind}.x", "mode": "managed", "type": kind, "name": "x",
            "values": {"rule": [{"expiration": [{"days": 1}]}], **({"bucket": name} if name else {})}}
    plan = {"format_version": "1.2", "complete": True, "planned_values": {"root_module": {"resources": [queue, bucket, rule]}},
            "prior_state": {"values": {"root_module": {"resources": [queue]}}},
            "configuration": {"root_module": {"resources": [
                {k: v for k, v in bucket.items() if k != "values"},
                {**{k: v for k, v in rule.items() if k != "values"}, "expressions": {"bucket": {"references": references}}}]}},
            "resource_changes": [{**{k: v for k, v in r.items() if k != "values"}, "change": {
                "actions": ["create"], "before": None, "after": r["values"], "after_unknown": {}}} for r in (bucket, rule)]}
    for data in (plan, reduce_plan(plan)):
        after = analyze(build_graph(parse_plan(copy.deepcopy(data), "after")), "after")
        diff = compare(analyze(build_graph(parse_plan(copy.deepcopy(data), "before")), "before"), after)
        found = [d for d in diff.after.diagnostics if d.code == CHANGED_SETTING]
        assert bool(found) is (expected is Decision.REVIEW)


@pytest.mark.parametrize("references, expected", [
    (["aws_secretsmanager_secret.s.id", "aws_secretsmanager_secret.s"], Decision.SAFE), (["var.secret"], Decision.REVIEW)])
def test_a_new_secret_in_a_plan(references, expected):
    queue = {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue", "name": "q", "values": {"name": "q"}}
    secret = {"address": "aws_secretsmanager_secret.s", "mode": "managed", "type": "aws_secretsmanager_secret", "name": "s",
              "values": {"name": "s"}}
    version = {"address": f"{VERSION}.x", "mode": "managed", "type": VERSION, "name": "x", "values": {"secret_string": "a"},
               "sensitive_values": {"secret_string": True}}

    def bare(row):
        return {k: v for k, v in row.items() if k not in ("values", "sensitive_values")}

    plan = {"format_version": "1.2", "complete": True, "planned_values": {"root_module": {"resources": [queue, secret, version]}},
            "prior_state": {"values": {"root_module": {"resources": [queue]}}},
            "configuration": {"root_module": {"resources": [
                bare(secret), {**bare(version), "expressions": {"secret_id": {"references": references}}}]}},
            "resource_changes": [{**bare(r), "change": {"actions": ["create"], "before": None, "after": r["values"],
                                                        "after_unknown": {}}} for r in (secret, version)]}
    for data in (plan, reduce_plan(plan)):
        diff = compare(*(analyze(build_graph(parse_plan(copy.deepcopy(data), s)), s) for s in ("before", "after")))
        found = [d for d in diff.after.diagnostics if d.code == CHANGED_SETTING]
        assert bool(found) is (expected is Decision.REVIEW)
