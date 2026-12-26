"""Replacement destroys the prior object even when its reviewed values stay the same."""

import json

import pytest

from blastradius.graph.diff_engine import _PROTECTED
from blastradius.parser.models import Risk
from blastradius.parser.protection import CHANGED_SETTING
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from tests.test_harmless_changes import diff_of
from tests.test_protection_settings import plan_of
from tests.test_removed_instances import db, titles
from tests.test_removed_resources import _diff


@pytest.mark.parametrize("kind", _PROTECTED)
@pytest.mark.parametrize("actions", [["delete", "create"], ["create", "delete"]])
def test_replacement(kind, actions):
    values = {"tags": {"Sensitive": "true"}, "publicly_accessible": False}
    plan = plan_of(kind, values, values, actions=actions,
                   replace_paths=[["username"], ["tags", "private_key"], ["tags", 1], []])
    for i in range(3):
        if i:
            plan = reduce_plan(plan)
            assert "private_key" not in json.dumps(plan)
        diff = diff_of(plan)
        assert decide(diff).decision is Decision.REVIEW
        assert titles(diff) == [f"{kind}.x is replaced"]
        finding = next(f for f in diff.new_findings if f.kind == "protected_resource_removed")
        assert finding.severity is Risk.HIGH
        assert "tags, username" in finding.detail and "private_key" not in finding.detail
        assert "snapshot" in finding.detail and "create_before_destroy" in finding.detail


def test_move_and_plain_bucket():
    plan = plan_of("aws_kms_key", {}, {}, actions=["no-op"])
    plan["resource_changes"][0]["previous_address"] = "aws_kms_key.old"
    plan["prior_state"]["values"]["root_module"]["resources"][0].update(address="aws_kms_key.old", name="old")
    assert not titles(diff_of(plan))
    plan["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
    assert titles(diff_of(plan)) == ["aws_kms_key.x is replaced"]
    plain_plan = diff_of(plan_of("aws_s3_bucket", {}, {}, actions=["delete", "create"]))
    assert titles(plain_plan) == ["aws_s3_bucket.x is replaced"]
    assert plain_plan.new_findings[0].severity.value == "MEDIUM"


@pytest.mark.parametrize("kind,setting", [
    ("aws_db_instance", "username"), ("aws_rds_cluster_instance", "cluster_identifier"),
    ("aws_redshift_cluster", "master_username"), ("aws_ebs_snapshot", "volume_id"),
    ("aws_ebs_volume", "snapshot_id"), ("aws_kms_key", "key_usage"),
    ("aws_dynamodb_table", "hash_key"), ("aws_kinesis_stream", "name"),
    ("aws_cloudwatch_log_group", "name"), ("aws_secretsmanager_secret", "name"),
    ("aws_s3_bucket", "bucket"),
    ("aws_db_instance", "timezone"), ("aws_db_instance", "nchar_character_set_name"),
    ("aws_db_instance", "custom_iam_instance_profile"), ("aws_db_instance", "snapshot_identifier"),
    ("aws_rds_cluster_instance", "identifier"), ("aws_rds_cluster_instance", "engine"),
    ("aws_redshift_cluster", "cluster_identifier"), ("aws_ebs_snapshot", "description"),
])
def test_files(tmp_path, kind, setting):
    old = f'resource "{kind}" "x" {{\n {setting}="private-old"\n tags={{Sensitive="true"}}\n}}'
    diff = _diff(tmp_path, old, old.replace("private-old", "private-new"))
    assert titles(diff) == [f"{kind}.x is replaced"]
    assert "private-old" not in str(diff.new_findings)
    assert decide(diff).decision is Decision.REVIEW


def test_multiple_and_exceptions(tmp_path):
    assert titles(_diff(tmp_path, db('engine="mysql" db_name="a"'), db('engine="postgres" db_name="b"'))) == [
        "aws_db_instance.x is replaced"]
    assert not titles(_diff(tmp_path, db('identifier="a"'), db('identifier="b"')))
    plain = 'resource "aws_s3_bucket" "x" { bucket="old" }'
    plain_diff = _diff(tmp_path, plain, plain.replace("old", "new"))
    assert titles(plain_diff) == ["aws_s3_bucket.x is replaced"]
    assert plain_diff.new_findings[0].severity.value == "MEDIUM"


def test_unknown(tmp_path):
    old = 'variable "user" { default="old" }\nlocals { u=var.user }\n' + db("username=local.u")
    diff = _diff(tmp_path, old, old.replace("old", "new"))
    assert not titles(diff)
    assert any(d.code == CHANGED_SETTING and "username" in d.message and d.blocks_analysis for d in diff.after.diagnostics)
    assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize(("kind", "before", "after", "expected"), [
    ("aws_db_instance", "", "storage_encrypted = true", "replaced"),   # Terraform cannot encrypt an existing database
    ("aws_db_instance", "", "storage_encrypted = false", ""),
    ("aws_db_instance", "storage_encrypted = true", "storage_encrypted = true\n kms_key_id = aws_kms_key.k.arn", "review"),
    ("aws_db_instance", "", 'availability_zone = "eu-central-1a"', "review"),   # it can be there already
    ("aws_db_instance", 'availability_zone = "eu-central-1a"', "", ""),         # it stays where it is
    ("aws_ebs_volume", "", "encrypted = true", "review"),   # the account can encrypt every disk
    ("aws_kms_key", "", 'key_usage = "ENCRYPT_DECRYPT"', ""),
    ("aws_kms_key", "", 'key_usage = "SIGN_VERIFY"', "replaced"),
    ("aws_kms_key", "", "multi_region = true", "replaced"),
    ("aws_kms_key", "", 'customer_master_key_spec="SYMMETRIC_DEFAULT"', ""),
    ("aws_kms_key", "", 'customer_master_key_spec="RSA_2048"', "replaced"),
    ("aws_kms_key", 'key_usage="SIGN_VERIFY"', "", "replaced"),
    ("aws_kms_key", 'key_usage="ENCRYPT_DECRYPT"', "", ""),
    ("aws_dynamodb_table", "", 'range_key="sort"', "replaced"),
    ("aws_dynamodb_table", 'range_key="sort"', "", "replaced"),
])
def test_a_setting_that_was_missing(tmp_path, kind, before, after, expected):
    fixed = "publicly_accessible = false\n" if kind == "aws_db_instance" else ""
    old, new = (f'resource "aws_kms_key" "k" {{}}\nresource "{kind}" "x" {{\n {fixed}{text}\n}}\n' for text in (before, after))
    diff = _diff(tmp_path, old, new)
    assert titles(diff) == ([f"{kind}.x is replaced"] if expected == "replaced" else [])
    assert decide(diff).decision is (Decision.REVIEW if expected else Decision.SAFE)


def test_in_a_module(tmp_path):
    (tmp_path / "plan").mkdir()
    plan = plan_of("aws_db_instance", {"publicly_accessible": False}, {"publicly_accessible": False}, actions=["delete", "create"])
    text = json.dumps(plan).replace('"address": "aws_db_instance.x"', '"address": "module.m.aws_db_instance.x[0]"')
    assert titles(diff_of(json.loads(text))) == ["module.m.aws_db_instance.x[0] is replaced"]


@pytest.mark.parametrize("kind,key", [
    ("aws_s3_bucket", "bucket"), ("aws_cloudwatch_log_group", "name"),
    ("aws_secretsmanager_secret", "name"), ("aws_rds_cluster_instance", "identifier"),
])
def test_prefix(tmp_path, kind, key):
    named = f'resource "{kind}" "x" {{ {key}="old" tags={{Sensitive="true"}} }}'
    prefix = named.replace(key + "=", key + "_prefix=")
    for old, new in [(named, prefix), (prefix, named), (prefix, prefix.replace("old", "new"))]:
        assert titles(_diff(tmp_path, old, new)) == [f"{kind}.x is replaced"]


@pytest.mark.parametrize("before,after", [
    ("", "provider=aws.b"), ("provider=aws.a", "provider=aws.b"),
    ("", "lifecycle { replace_triggered_by=[aws_subnet.s] }"),
    ("lifecycle { replace_triggered_by=[aws_subnet.s] }",
     "lifecycle { replace_triggered_by=[aws_subnet.s.id] }"),
])
def test_uncertain_replacement(tmp_path, before, after):
    diff = _diff(tmp_path, db(before), db(after))
    assert decide(diff).decision is Decision.REVIEW
    assert not titles(diff)
    assert len([d for d in diff.after.diagnostics if d.code == CHANGED_SETTING and d.blocks_analysis]) == 1


@pytest.mark.parametrize("target", ["aws_subnet.s", "aws_subnet.s.id"])
def test_trigger_resource(tmp_path, target):
    text = 'resource "aws_subnet" "s" { tags={Name="old"} }\n' + db(
        f"lifecycle {{ replace_triggered_by=[{target}] }}")
    diff = _diff(tmp_path, text, text.replace("old", "new"))
    assert any(d.code == CHANGED_SETTING and "replace_triggered_by" in d.message for d in diff.after.diagnostics)
    assert decide(_diff(tmp_path, text, text)).decision is Decision.SAFE
    both = _diff(tmp_path, text, text.replace("old", "new").replace("lifecycle", 'provider=aws.b lifecycle'))
    assert len([d for d in both.after.diagnostics if d.code == CHANGED_SETTING]) == 1


def test_default_rewrite(tmp_path):
    variable = 'variable "u" { type=string default="alice" }\n'
    expr, literal = variable + db("username=var.u"), variable + db('username="alice"')
    for old, new in [(expr, literal), (literal, expr)]:
        assert decide(_diff(tmp_path, old, new)).decision is Decision.SAFE
    (tmp_path / "before" / "terraform.tfvars").write_text('u="bob"')
    assert decide(_diff(tmp_path, expr, literal)).decision is Decision.REVIEW


def test_restore(tmp_path):
    restore = db('restore_to_point_in_time { source_db_instance_identifier="old" }')
    for old, new in [(db(), restore), (restore, db()), (restore, restore.replace("old", "new"))]:
        assert titles(_diff(tmp_path, old, new)) == ["aws_db_instance.x is replaced"]
    snapshot = db('snapshot_identifier="old"')
    for old, new in [(db(), snapshot), (snapshot, db()), (snapshot, snapshot.replace("old", "new"))]:
        assert titles(_diff(tmp_path, old, new)) == ["aws_db_instance.x is replaced"]


def test_another_disk_size_is_no_replacement(tmp_path):
    """AWS refuses a smaller size, so the disk and its data stay."""
    volume = 'variable "n" { default=20 }\nresource "aws_ebs_volume" "x" { size=var.n }'
    for old, new in [(volume, volume.replace("20", "40")), (volume, volume.replace("var.n", "30"))]:
        assert decide(_diff(tmp_path, old, new)).decision is Decision.SAFE
