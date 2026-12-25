"""A new resource that is empty and gives nobody access is harmless beside parts that are not read."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.harmless import NEW_RESOURCES
from blastradius.parser.terraform_parser import parse_directory
from blastradius.security.decision import Decision, decide
from tests.test_harmless_changes import PLAN, PROVIDER, SAFE, Plan, decision, quiet

BUCKET, BLOCK = "aws_s3_bucket", "aws_s3_bucket_public_access_block"
VERSIONING, ALARM = "aws_s3_bucket_versioning", "aws_cloudwatch_metric_alarm"
ENCRYPTION = "aws_s3_bucket_server_side_encryption_configuration"
FOUR = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
TOPIC = "arn:aws:sns:eu-central-1:111122223333:alerts"


AES = {"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256", "kms_master_key_id": ""}]}


def written(**settings: Any) -> dict[str, Any]:
    return {name: {"constant_value": value} for name, value in settings.items()}


def named(reference: str) -> dict[str, Any]:
    return {"references": [f"{reference}.id", reference]}


def create(plan: Plan, kind: str, expressions: dict[str, Any], *, name: str = "fresh", unknown: dict[str, Any] | None = None,
           **values: Any) -> dict[str, Any]:
    """Adds a new resource the way Terraform describes one. Returns its entry in the plan."""
    after = {key: value["constant_value"] for key, value in expressions.items() if "constant_value" in value} | values
    row = {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "name": name}
    marks = {"id": True, "arn": True, "tags_all": True, **{key: True for key in expressions if key not in after}} | (unknown or {})
    entry = {**row, "provider_name": PROVIDER, "change": {
        "actions": ["create"], "before": None, "after": after, "after_unknown": marks}}
    plan["resource_changes"].append(entry)
    plan["planned_values"]["root_module"]["resources"].append({**row, "values": after})
    root = plan.setdefault("configuration", {}).setdefault("root_module", {})
    root.setdefault("resources", []).append({**row, "expressions": expressions})
    return entry


@pytest.fixture
def plan() -> Plan:
    made = copy.deepcopy(PLAN)
    quiet(made)
    return made


@pytest.mark.parametrize("kind, settings", [
    (BUCKET, {"bucket": "new-uploads"}),
    ("aws_sqs_queue", {"name": "jobs", "delay_seconds": 5}),
    ("aws_sns_topic", {"name": "alerts"}),
    ("aws_dynamodb_table", {"name": "orders", "billing_mode": "PAY_PER_REQUEST", "hash_key": "id"}),
    ("aws_cloudwatch_log_group", {"name": "/app/jobs", "retention_in_days": 30}),
    (ALARM, {"alarm_name": "errors", "threshold": 5, "alarm_actions": [TOPIC]}),
    ("random_id", {"byte_length": 4}),
    (BLOCK, {"bucket": "a-bucket-that-exists", **dict.fromkeys(FOUR, True)}),
], ids=lambda value: value if isinstance(value, str) else "")
def test_new_and_empty(plan, kind, settings):
    create(plan, kind, written(**settings))
    assert decision(plan) is Decision.SAFE


def test_a_new_bucket_with_its_settings(plan):
    create(plan, BUCKET, written(bucket="new-uploads"))
    create(plan, VERSIONING, {"bucket": named(f"{BUCKET}.fresh"), "versioning_configuration": {}},
           versioning_configuration=[{"status": "Enabled", "mfa_delete": None}])
    create(plan, ENCRYPTION, {"bucket": named(f"{BUCKET}.fresh"), "rule": {}}, bucket="new-uploads", rule=[AES])
    create(plan, BLOCK, {"bucket": named(f"{BUCKET}.fresh"), **written(**dict.fromkeys(FOUR, True))})
    assert decision(plan) is Decision.SAFE


@pytest.mark.parametrize("kind", [VERSIONING, ENCRYPTION])
@pytest.mark.parametrize("bucket", [{"constant_value": "a-bucket-that-exists"}, {"references": ["var.bucket"]},
                                    {"references": ["each.value"]}, named(f"{BUCKET}.old")], ids=["name", "variable", "each", "old"])
@pytest.mark.parametrize("status", ["Suspended", "Disabled", None])
def test_settings_for_a_bucket_that_may_exist(plan, kind, bucket, status):
    create(plan, BUCKET, written(bucket="new-uploads"))
    create(plan, BUCKET, written(bucket="old"), name="old")["change"].update(actions=["no-op"], before={"bucket": "old"}, after_unknown={})
    create(plan, kind, {"bucket": bucket}, **({"rule": [AES]} if kind == ENCRYPTION else {"versioning_configuration": [{"status": status}]}))
    assert decision(plan) is Decision.REVIEW


@pytest.mark.parametrize("kind, settings", [
    (BUCKET, {"bucket": "b", "acl": "public-read"}),
    (BUCKET, {"bucket": "b", "policy": "{}"}),
    (BUCKET, {"bucket": "b", "tags": {"DataClassification": "sensitive"}}),
    (BUCKET, {"bucket": "b", "website": [{}]}),
    ("aws_sqs_queue", {"name": "q", "policy": "{}"}),
    ("aws_sqs_queue", {"name": "q", "redrive_policy": "{}"}),
    ("aws_sns_topic", {"name": "t", "policy": "{}"}),
    ("aws_dynamodb_table", {"name": "t", "restore_source_name": "customers"}),
    ("aws_dynamodb_table", {"name": "t", "stream_enabled": True}),
    (ALARM, {"alarm_name": "a", "alarm_actions": ["arn:aws:automate:eu-central-1:ec2:terminate"]}),
    (ALARM, {"alarm_name": "a", "ok_actions": [TOPIC, "arn:aws:lambda:eu-central-1:111122223333:function:f"]}),
    (BLOCK, {"bucket": "b", **dict.fromkeys(FOUR, True), "block_public_acls": False}),
    (BLOCK, {"bucket": "b"}),
    ("aws_lambda_function", {"function_name": "f"}),
    ("aws_iam_role", {"name": "r"}),
    ("aws_iam_role_policy_attachment", {"role": "r", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
    ("aws_lb", {"name": "l"}),
])
def test_new_but_not_harmless(plan, kind, settings):
    create(plan, kind, written(**settings))
    assert decision(plan) is not Decision.SAFE


@pytest.mark.parametrize("kind, settings, values, unknown", [
    ("aws_dynamodb_table", {"name": "t"}, {"import_table": [{"input_format": "DYNAMODB_JSON"}]}, {}),
    ("aws_dynamodb_table", {"name": "t"}, {"replica": [{"region_name": "eu-west-1"}]}, {}),
    ("aws_dynamodb_table", {"name": "t"}, {}, {"replica": True}),
    (BUCKET, {"bucket": "b"}, {"logging": [{"target_bucket": "a-bucket-that-exists"}]}, {}),
    (BUCKET, {"bucket": "b"}, {"website": [{"index_document": "i"}]}, {}),
    (BUCKET, {"bucket": "b"}, {"logging": [{"target_prefix": None}]}, {"logging": [{"target_bucket": True}]}),
    (ALARM, {"alarm_name": "a"}, {"metric_query": [{"id": "m"}]}, {}),
])
def test_a_dynamic_block_is_not_in_the_configuration(plan, kind, settings, values, unknown):
    create(plan, kind, written(**settings), unknown=unknown, **values)
    assert decision(plan) is Decision.REVIEW


def test_values_that_the_provider_fills_in(plan):
    create(plan, BUCKET, written(bucket="b"), unknown={"logging": True, "website": True, "policy": True, "acl": True},
           force_destroy=False, timeouts=None, region="eu-central-1")
    create(plan, "aws_dynamodb_table", written(name="t"), unknown={"stream_arn": True, "replica": []}, replica=[], import_table=[],
           stream_enabled=None, deletion_protection_enabled=False)
    assert decision(plan) is Decision.SAFE


def test_encryption_for_a_name_that_is_not_known(plan):
    """`aws_s3_bucket.fresh.id` and a name made from it look the same in a plan."""
    create(plan, BUCKET, written(bucket="b"))
    create(plan, ENCRYPTION, {"bucket": named(f"{BUCKET}.fresh"), "rule": {}}, rule=[AES])
    assert decision(plan) is Decision.REVIEW


@pytest.mark.parametrize("blocks", [[], [{"mfa_delete": "Enabled", "status": "Enabled"}], [{"status": "Enabled"}, {"status": "Suspended"}], [{}]])
def test_versioning_that_is_not_simply_on(plan, blocks):
    create(plan, VERSIONING, written(bucket="b"), versioning_configuration=blocks)
    assert decision(plan) is Decision.REVIEW


def test_an_alarm_whose_action_is_not_known(plan):
    create(plan, ALARM, {**written(alarm_name="a"), "alarm_actions": {"references": ["aws_autoscaling_policy.p.arn"]}},
           unknown={"alarm_actions": [True]})
    assert decision(plan) is Decision.REVIEW


def _default_tags(plan: Plan, entry: dict[str, Any]) -> None:
    plan["configuration"]["provider_config"] = {"aws": {"name": "aws", "expressions": {"default_tags": [{}]}}}


def _unknown_tags(plan: Plan, entry: dict[str, Any]) -> None:
    entry["change"]["after_unknown"]["tags"] = True


def _not_in_the_files(plan: Plan, entry: dict[str, Any]) -> None:
    plan["configuration"]["root_module"]["resources"].pop()


def _no_files(plan: Plan, entry: dict[str, Any]) -> None:
    del plan["configuration"]


def _command(plan: Plan, entry: dict[str, Any]) -> None:
    plan["configuration"]["root_module"]["resources"][-1]["provisioners"] = [{"type": "local-exec"}]


def _imported(plan: Plan, entry: dict[str, Any]) -> None:
    entry["change"]["importing"] = {"id": "x"}


def _replaced(plan: Plan, entry: dict[str, Any]) -> None:
    entry["change"].update(actions=["delete", "create"], before={"bucket": "old"})


def _with_another_change(plan: Plan, entry: dict[str, Any]) -> None:
    create(plan, "aws_iam_role", written(name="r"))


@pytest.mark.parametrize("change", [_default_tags, _unknown_tags, _not_in_the_files, _no_files, _command, _imported, _replaced,
                                    _with_another_change], ids=lambda f: f.__name__)
def test_a_new_bucket_with_a_doubt(plan, change):
    entry = create(plan, BUCKET, written(bucket="b"))
    change(plan, entry)
    assert decision(plan) is Decision.REVIEW


def test_a_new_bucket_with_plain_default_tags(plan):
    entry = create(plan, BUCKET, written(bucket="b"), unknown={"tags_all": {}}, tags_all={"Team": "a"})
    _default_tags(plan, entry)
    assert decision(plan) is Decision.SAFE


def test_a_new_tag_beside_a_permission_that_reads_tags(plan):
    create(plan, BUCKET, written(bucket="b", tags={"Team": "a"}))
    for part in ("before", "after"):
        plan["resource_changes"][0]["change"][part]["other"] = json.dumps({"StringEquals": {"aws:ResourceTag/Team": "a"}})
    assert decision(plan) is Decision.REVIEW


def test_no_listed_setting_gives_access():
    given = set().union(*NEW_RESOURCES.values())
    assert not given & {"policy", "acl", "grant", "access_policy", "redrive_policy", "keepers", "user_data", "source"}
    assert not [name for name in given if name.startswith(("restore", "import", "replica", "stream", "public"))]


# --- Terraform files ---

BESIDE = SAFE + '\nresource "aws_lb" "front" {\n  name = "front"\n}\n'
FILES = {
    "bucket": ('resource "aws_s3_bucket" "n" {\n  bucket = "n"\n}', True),
    "bucket and its settings": ('resource "aws_s3_bucket" "n" {\n  bucket = "n"\n}\nresource "aws_s3_bucket_public_access_block" "n" {\n'
                                '  bucket = aws_s3_bucket.n.id\n' + "".join(f"  {name} = true\n" for name in FOUR) + "}", True),
    "log group": ('resource "aws_cloudwatch_log_group" "n" {\n  name = "n"\n}', True),
    "public bucket": ('resource "aws_s3_bucket" "n" {\n  bucket = "n"\n  acl = "public-read"\n}', False),
    "sensitive bucket": ('resource "aws_s3_bucket" "n" {\n  bucket = "n"\n  tags = { DataClassification = "sensitive" }\n}', False),
    "several": ('resource "aws_s3_bucket" "n" {\n  count = 2\n  bucket = "n"\n}', False),
    "command": ('resource "aws_s3_bucket" "n" {\n  bucket = "n"\n  provisioner "local-exec" {\n    command = "x"\n  }\n}', False),
    "bucket with encryption": ('resource "aws_s3_bucket" "n" {\n  bucket = "n"\n}\nresource "aws_s3_bucket_server_side_encryption_configuration"'
                               ' "n" {\n  bucket = aws_s3_bucket.n.id\n  rule {\n    apply_server_side_encryption_by_default {\n'
                               '      sse_algorithm = "AES256"\n    }\n  }\n}', True),
    "encryption of another bucket": ('resource "aws_s3_bucket_server_side_encryption_configuration" "n" {\n  bucket = '
                                     'aws_s3_bucket.customer_data.id\n  rule {\n    apply_server_side_encryption_by_default {\n'
                                     '      sse_algorithm = "AES256"\n    }\n  }\n}', False),
    "alarm that stops a server": ('resource "aws_cloudwatch_metric_alarm" "n" {\n  alarm_name = "n"\n'
                                  '  alarm_actions = ["arn:aws:automate:eu-central-1:ec2:stop"]\n}', False),
    "role": ('resource "aws_iam_role" "n" {\n  name = "n"\n}', False),
    "second balancer": ('resource "aws_lb" "n" {\n  name = "n"\n}', False),
    "module": ('module "n" {\n  source = "./n"\n}', False),
}


@pytest.mark.parametrize("name", sorted(FILES))
def test_terraform_files(tmp_path, name):
    text, harmless = FILES[name]
    sides = []
    for side, content in (("before", BESIDE), ("after", BESIDE + text + "\n")):
        (tmp_path / side).mkdir()
        (tmp_path / side / "main.tf").write_text(content, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(tmp_path / side)), side))
    assert (decide(compare(*sides)).decision is Decision.SAFE) is harmless
