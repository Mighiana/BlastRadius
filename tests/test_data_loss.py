"""Data-loss and protection-removal checks for Terraform files and saved plans."""

from __future__ import annotations

import copy
import json

import pytest

from blastradius.parser.protection import CHANGED_SETTING
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from tests.test_harmless_changes import decision, diff_of
from tests.test_protection_settings import plan_of
from tests.test_removed_instances import db, titles
from tests.test_removed_resources import _diff

VPC = 'resource "aws_vpc" "keep" { cidr_block = "10.0.0.0/16" }\n'
BUCKET = 'resource "aws_s3_bucket" "x" {{\n  tags = {{ Sensitive = "true" }}\n  {}\n}}\n'
REDSHIFT = 'resource "aws_redshift_cluster" "x" {{\n  publicly_accessible = false\n  {}\n}}\n'
VOLUME = 'resource "aws_ebs_volume" "x" {{\n  {}\n}}\n'
QUEUE = 'resource "aws_sqs_queue" "x" {{\n  {}\n}}\n'


# --- 1. Transitive replace_triggered_by -------------------------------------


def test_transitive_replace_triggered_by_on_database_and_bucket(tmp_path):
    base = (
        'resource "aws_vpc" "a" { cidr_block = "10.0.0.0/16" tags = { Name = "old" } }\n'
        'resource "aws_vpc" "other" { cidr_block = "10.1.0.0/16" tags = { Name = "stay" } }\n'
        'resource "null_resource" "mid" { triggers = { v = aws_vpc.a.id } }\n'
        + db("lifecycle { replace_triggered_by = [null_resource.mid] }")
        + BUCKET.format("lifecycle { replace_triggered_by = [null_resource.mid] }")
    )
    risky = _diff(tmp_path, base, base.replace('Name = "old"', 'Name = "new"'))
    assert decide(risky).decision is Decision.REVIEW
    triggered = {d.resource for d in risky.after.diagnostics if d.code == CHANGED_SETTING and "replace_triggered_by" in d.message}
    assert triggered == {"aws_db_instance.x", "aws_s3_bucket.x"}

    # Harmless control: changing an unrelated resource not in the trigger chain stays SAFE.
    harmless = _diff(tmp_path, base, base.replace('Name = "stay"', 'Name = "updated"'))
    assert decide(harmless).decision is Decision.SAFE


# --- 2. RDS identifier_prefix and replicate_source_db -----------------------


@pytest.mark.parametrize(("before", "after"), [
    ('identifier = "prod-db"', 'identifier_prefix = "prod-db-"'),
    ('identifier_prefix = "prod-db-"', 'identifier = "prod-db"'),
    ('identifier_prefix = "prod-a-"', 'identifier_prefix = "prod-b-"'),
], ids=["id-to-prefix", "prefix-to-id", "prefix-changed"])
def test_db_identifier_prefix_forces_replacement(tmp_path, before, after):
    diff = _diff(tmp_path, db(before), db(after))
    assert decide(diff).decision is Decision.REVIEW
    assert titles(diff) == ["aws_db_instance.x is replaced"]
    assert "identifier_prefix" in diff.new_findings[0].detail


def test_db_identifier_in_place_rename_stays_safe(tmp_path):
    diff = _diff(tmp_path, db('identifier = "prod-a"'), db('identifier = "prod-b"'))
    assert decide(diff).decision is Decision.SAFE


def test_db_replicate_source_db_added_forces_replacement(tmp_path):
    standalone = db('engine = "postgres"')
    replica = db('engine = "postgres"\n  replicate_source_db = "arn:aws:rds:us-east-1:123456789012:db:primary"')
    other = db('engine = "postgres"\n  replicate_source_db = "arn:aws:rds:us-east-1:123456789012:db:other"')

    for old, new in ((standalone, replica), (replica, other)):
        diff = _diff(tmp_path, old, new)
        assert decide(diff).decision is Decision.REVIEW
        assert titles(diff) == ["aws_db_instance.x is replaced"]

    # Harmless controls: promoting a replica in place (removing replicate_source_db) or growing storage stays SAFE.
    assert decide(_diff(tmp_path, replica, standalone)).decision is Decision.SAFE
    assert decide(_diff(tmp_path, replica, replica.replace('engine = "postgres"', 'engine = "postgres"\n  allocated_storage = 100'))).decision is Decision.SAFE


# --- 3. EBS multi_attach_enabled and outpost_arn ----------------------------


@pytest.mark.parametrize(("before", "after", "setting"), [
    ("multi_attach_enabled = false", "multi_attach_enabled = true", "multi_attach_enabled"),
    ("", "multi_attach_enabled = true", "multi_attach_enabled"),
    ("multi_attach_enabled = true", "multi_attach_enabled = false", "multi_attach_enabled"),
    ('outpost_arn = "arn:aws:outposts:us-east-1:123456789012:outpost/op-1"',
     'outpost_arn = "arn:aws:outposts:us-east-1:123456789012:outpost/op-2"', "outpost_arn"),
    ("", 'outpost_arn = "arn:aws:outposts:us-east-1:123456789012:outpost/op-1"', "outpost_arn"),
], ids=["multi-on", "multi-default-on", "multi-off", "outpost-changed", "outpost-added"])
def test_ebs_force_new_settings(tmp_path, before, after, setting):
    diff = _diff(tmp_path, VOLUME.format(before), VOLUME.format(after))
    assert decide(diff).decision is Decision.REVIEW
    assert titles(diff) == ["aws_ebs_volume.x is replaced"]
    assert setting in diff.new_findings[0].detail


def test_ebs_harmless_changes_stay_safe(tmp_path):
    assert decide(_diff(tmp_path, VOLUME.format("size = 20"), VOLUME.format("size = 40"))).decision is Decision.SAFE
    assert decide(_diff(tmp_path, VOLUME.format(""), VOLUME.format("multi_attach_enabled = false"))).decision is Decision.SAFE


# --- 4. AWS provider region changed -----------------------------------------


def test_provider_region_change_requires_review(tmp_path):
    before = 'provider "aws" {\n  region = "us-east-1"\n}\n' + db("")
    after = 'provider "aws" {\n  region = "eu-west-1"\n}\n' + db("")
    diff = _diff(tmp_path, before, after)
    assert decide(diff).decision is Decision.REVIEW
    assert titles(diff) == ["aws_db_instance.x is replaced"]
    assert "provider region" in diff.new_findings[0].detail

    # Indirect change through a variable default is caught too.
    var_before = 'variable "reg" { default = "us-east-1" }\nprovider "aws" { region = var.reg }\n' + db("")
    assert decide(_diff(tmp_path, var_before, var_before.replace("us-east-1", "eu-west-1"))).decision is Decision.REVIEW

    # Harmless control: same region with a new tag on a resource stays SAFE.
    tagged = before.replace("publicly_accessible = false", 'publicly_accessible = false\n  tags = { Env = "prod" }')
    assert decide(_diff(tmp_path, before, tagged)).decision is Decision.SAFE


# --- 5. Protection removals in HCL and saved/reduced plans ------------------


@pytest.mark.parametrize(("kind", "hcl_before", "hcl_after", "hcl_safe", "plan_before", "plan_after", "plan_safe"), [
    (
        "aws_redshift_cluster",
        REDSHIFT.format("logging { enable = true }"),
        REDSHIFT.format("logging { enable = false }"),
        REDSHIFT.format("logging { enable = true }\n  tags = { Env = \"prod\" }"),
        {"publicly_accessible": False, "logging": [{"enable": True}]},
        {"publicly_accessible": False, "logging": [{"enable": False}]},
        {"publicly_accessible": False, "logging": [{"enable": True}], "tags": {"Env": "prod"}},
    ),
    (
        "aws_redshift_cluster",
        REDSHIFT.format('final_snapshot_identifier = "rs-final"'),
        REDSHIFT.format(""),
        REDSHIFT.format('final_snapshot_identifier = "rs-final"\n  tags = { Env = "prod" }'),
        {"publicly_accessible": False, "final_snapshot_identifier": "rs-final"},
        {"publicly_accessible": False, "final_snapshot_identifier": None},
        {"publicly_accessible": False, "final_snapshot_identifier": "rs-final", "tags": {"Env": "prod"}},
    ),
    (
        "aws_ebs_volume",
        VOLUME.format("final_snapshot = true"),
        VOLUME.format("final_snapshot = false"),
        VOLUME.format("final_snapshot = true\n  size = 100"),
        {"final_snapshot": True},
        {"final_snapshot": False},
        {"final_snapshot": True, "size": 100},
    ),
    (
        "aws_s3_bucket",
        BUCKET.format('object_lock_configuration { object_lock_enabled = "Enabled" }'),
        BUCKET.format(""),
        BUCKET.format('object_lock_configuration { object_lock_enabled = "Enabled" }\n  tags = { Sensitive = "true", Team = "core" }'),
        {"tags": {"Sensitive": "true"}, "object_lock_configuration": [{"object_lock_enabled": "Enabled"}]},
        {"tags": {"Sensitive": "true"}, "object_lock_configuration": []},
        {"tags": {"Sensitive": "true", "Team": "core"}, "object_lock_configuration": [{"object_lock_enabled": "Enabled"}]},
    ),
    (
        "aws_s3_bucket",
        BUCKET.format('logging { target_bucket = "audit-logs" }'),
        BUCKET.format(""),
        BUCKET.format('logging { target_bucket = "audit-logs" }\n  tags = { Sensitive = "true", Team = "core" }'),
        {"tags": {"Sensitive": "true"}, "logging": [{"target_bucket": "audit-logs"}]},
        {"tags": {"Sensitive": "true"}, "logging": []},
        {"tags": {"Sensitive": "true", "Team": "core"}, "logging": [{"target_bucket": "audit-logs"}]},
    ),
    (
        "aws_sqs_queue",
        QUEUE.format("message_retention_seconds = 1209600"),
        QUEUE.format("message_retention_seconds = 60"),
        QUEUE.format("message_retention_seconds = 1209600\n  delay_seconds = 10"),
        {"message_retention_seconds": 345600},
        {"message_retention_seconds": 60},
        {"message_retention_seconds": 1209600},
    ),
    (
        "aws_db_instance",
        db('master_user_secret_kms_key_id = "alias/db-secret"'),
        db(""),
        db('master_user_secret_kms_key_id = "alias/db-secret"\n  allocated_storage = 50'),
        {"publicly_accessible": False, "master_user_secret_kms_key_id": "alias/db-secret"},
        {"publicly_accessible": False, "master_user_secret_kms_key_id": None},
        {"publicly_accessible": False, "master_user_secret_kms_key_id": "alias/db-secret", "allocated_storage": 50},
    ),
    (
        "aws_db_instance",
        db('final_snapshot_identifier = "db-final"'),
        db(""),
        db('final_snapshot_identifier = "db-final"\n  allocated_storage = 50'),
        {"publicly_accessible": False, "final_snapshot_identifier": "db-final"},
        {"publicly_accessible": False, "final_snapshot_identifier": None},
        {"publicly_accessible": False, "final_snapshot_identifier": "db-final", "allocated_storage": 50},
    ),
], ids=[
    "redshift-logging-off", "redshift-final-snapshot-id-removed", "ebs-final-snapshot-off",
    "s3-object-lock-removed", "s3-logging-removed", "sqs-retention-reduced",
    "db-master-secret-key-removed", "db-final-snapshot-id-removed",
])
def test_protection_removals_hcl_and_plan(tmp_path, kind, hcl_before, hcl_after, hcl_safe, plan_before, plan_after, plan_safe):
    assert decide(_diff(tmp_path, hcl_before, hcl_after)).decision is Decision.REVIEW
    assert decide(_diff(tmp_path, hcl_before, hcl_safe)).decision is Decision.SAFE

    risky_plan = plan_of(kind, plan_before, plan_after)
    assert decision(risky_plan) is Decision.REVIEW
    assert decision(reduce_plan(copy.deepcopy(risky_plan))) is Decision.REVIEW

    safe_plan = plan_of(kind, plan_before, plan_safe)
    assert decision(safe_plan) is Decision.SAFE


# --- 6. S3 inline lifecycle_rule expiration ---------------------------------


def test_s3_inline_lifecycle_rule_hcl_and_plan(tmp_path):
    rule_90 = 'lifecycle_rule {\n    enabled = true\n    expiration {\n      days = 90\n    }\n  }'
    rule_1 = rule_90.replace("90", "1")
    rule_180 = rule_90.replace("90", "180")
    rule_off = rule_90.replace("true", "false")

    # Adding an enabled expiration rule or shortening days needs REVIEW.
    assert decide(_diff(tmp_path, BUCKET.format(""), BUCKET.format(rule_1))).decision is Decision.REVIEW
    assert decide(_diff(tmp_path, BUCKET.format(rule_90), BUCKET.format(rule_1))).decision is Decision.REVIEW

    # Harmless controls: lengthening expiration days, disabling, or removing the deletion rule stays SAFE.
    assert decide(_diff(tmp_path, BUCKET.format(rule_90), BUCKET.format(rule_180))).decision is Decision.SAFE
    assert decide(_diff(tmp_path, BUCKET.format(rule_90), BUCKET.format(rule_off))).decision is Decision.SAFE
    assert decide(_diff(tmp_path, BUCKET.format(rule_90), BUCKET.format(""))).decision is Decision.SAFE

    # Plan mode (full and reduced, including double-reduction idempotency).
    p_old = {"tags": {"Sensitive": "true"}, "lifecycle_rule": [{"enabled": True, "expiration": [{"days": 90}]}]}
    p_short = {"tags": {"Sensitive": "true"}, "lifecycle_rule": [{"enabled": True, "expiration": [{"days": 1}]}]}
    p_long = {"tags": {"Sensitive": "true"}, "lifecycle_rule": [{"enabled": True, "expiration": [{"days": 180}]}]}
    risky_plan = plan_of("aws_s3_bucket", p_old, p_short)
    assert decision(risky_plan) is Decision.REVIEW
    assert decision(reduce_plan(reduce_plan(copy.deepcopy(risky_plan)))) is Decision.REVIEW
    assert decision(plan_of("aws_s3_bucket", p_old, p_long)) is Decision.SAFE


# --- 7. Import blocks (HCL) and importing (Plans) ---------------------------


def test_import_block_hcl_and_plan(tmp_path):
    imp = 'import {\n  to = aws_db_instance.x\n  id = "prod-db"\n}\n'
    diff = _diff(tmp_path, VPC, VPC + db("") + imp)
    assert decide(diff).decision is Decision.REVIEW
    assert any(d.code == CHANGED_SETTING and "imported" in d.message and d.resource == "aws_db_instance.x"
               for d in diff.after.diagnostics)

    # Harmless control: existing untouched import block with a harmless tag edit stays SAFE.
    base = VPC + db("") + imp
    tagged = base.replace("publicly_accessible = false", 'publicly_accessible = false\n  tags = { Env = "prod" }')
    assert decide(_diff(tmp_path, base, tagged)).decision is Decision.SAFE

    # Plan mode with importing (full and reduced).
    plan = plan_of("aws_db_instance", None, {"publicly_accessible": False}, actions=["create"], importing={"id": "prod-db"})
    plan["prior_state"]["values"]["root_module"]["resources"] = []
    assert decision(plan) is Decision.REVIEW
    reduced = reduce_plan(copy.deepcopy(plan))
    assert "prod-db" not in json.dumps(reduced)
    assert decide(diff_of(reduced)).decision is Decision.REVIEW

    # Harmless control: creating a new private DB without importing stays SAFE.
    fresh = plan_of("aws_db_instance", None, {"publicly_accessible": False}, actions=["create"])
    fresh["prior_state"]["values"]["root_module"]["resources"] = []
    assert decision(fresh) is Decision.SAFE
