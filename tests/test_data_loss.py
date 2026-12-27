"""Data-loss and protection-removal checks for Terraform files and saved plans."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import subprocess
from pathlib import Path

import pytest

from blastradius.cli import run as run_cli
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.protection import CHANGED_SETTING
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from blastradius.security.exposures import DENY_REMOVED, PROTECTED_REMOVED, PROVIDER_TARGET_CHANGED
from tests.test_harmless_changes import decision, diff_of
from tests.test_protection_settings import plan_of
from tests.test_removed_instances import db, titles
from tests.test_removed_resources import _diff as _raw_diff


def _diff(path: Path, before: str, after: str):
    path.mkdir(parents=True, exist_ok=True)
    return _raw_diff(path, before, after)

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
    assert "aws_db_instance.x is replaced" in titles(diff)
    assert any(f.kind == PROVIDER_TARGET_CHANGED and "region" in f.title for f in diff.new_findings)

    # Also requires REVIEW without any protected resource (only a VPC).
    vpc_before = 'provider "aws" {\n  region = "us-east-1"\n}\n' + VPC
    vpc_after = 'provider "aws" {\n  region = "eu-west-1"\n}\n' + VPC
    vpc_diff = _diff(tmp_path, vpc_before, vpc_after)
    assert decide(vpc_diff).decision is Decision.REVIEW
    assert any(f.kind == PROVIDER_TARGET_CHANGED and "region" in f.title for f in vpc_diff.new_findings)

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

    # Terraform shows the rules of a bucket that it replaces as unknown.
    replaced = plan_of("aws_s3_bucket", {**p_old, "bucket": "a"}, {"tags": {"Sensitive": "true"}, "bucket": "b"})
    change = replaced["resource_changes"][0]["change"]
    change.update(actions=["delete", "create"], after_unknown={"lifecycle_rule": True}, replace_paths=[["bucket"]])
    assert decision(replaced) is Decision.REVIEW
    assert decision(reduce_plan(copy.deepcopy(replaced))) is Decision.REVIEW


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


# --- 8. Unmarked S3 bucket removal & replacement (HCL, Git, Plans) ----------


def _sub(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def _git_decision(tmp_path: Path, before_files: dict[str, str], after_files: dict[str, str]) -> dict:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
            cwd=str(repo), check=True, capture_output=True,
        )

    git("init", "-b", "main")
    for rel, content in before_files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "base")
    git("checkout", "-b", "feature")
    for rel in before_files:
        if rel not in after_files:
            (repo / rel).unlink()
    for rel, content in after_files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git("add", "-A")
    git("commit", "-m", "change")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        run_cli(["--repo", str(repo), "--base", "main", "--head", "feature", "--terraform-dir", ".", "--format", "json"])
    return json.loads(out.getvalue())


def _delete_plan(kind: str, values: dict) -> dict:
    plan = plan_of(kind, values, None, actions=["delete"])
    plan["planned_values"]["root_module"]["resources"] = [
        r for r in plan["planned_values"]["root_module"]["resources"] if r.get("address") != f"{kind}.x"
    ]
    return plan


def _dir_diff(tmp_path: Path, before_files: dict[str, str], after_files: dict[str, str]):
    sides = []
    for name, files in (("before", before_files), ("after", after_files)):
        root = tmp_path / name
        root.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(root)), name))
    return compare(*sides)


def test_unmarked_s3_bucket_removal_and_replacement_hcl_git_and_plan(tmp_path):
    expected_text = (
        "Terraform deletes this bucket. That fails while it holds objects, "
        "unless force_destroy is set; then all objects are deleted."
    )
    b1 = VPC + 'resource "aws_s3_bucket" "assets" {\n  bucket = "prod-product-assets-1"\n}\n'
    b2 = VPC + 'resource "aws_s3_bucket" "assets" {\n  bucket = "prod-product-assets-v2-1"\n}\n'
    b_pref = VPC + 'resource "aws_s3_bucket" "assets" {\n  bucket_prefix = "prod-assets-"\n}\n'
    b_renamed = VPC + 'resource "aws_s3_bucket" "assets_v2" {\n  bucket = "prod-product-assets-1"\n}\n'
    b_moved = b_renamed + "moved {\n  from = aws_s3_bucket.assets\n  to   = aws_s3_bucket.assets_v2\n}\n"

    for label, after in [("bucket-changed", b2), ("prefix", b_pref), ("removed", VPC), ("renamed", b_renamed)]:
        diff = _diff(_sub(tmp_path, label), b1, after)
        assert decide(diff).decision is Decision.REVIEW, label
        found = [f for f in diff.new_findings if f.kind == PROTECTED_REMOVED]
        assert len(found) == 1 and found[0].severity.value == "MEDIUM", label
        assert expected_text in found[0].detail, label

    # Sensitive bucket stays HIGH.
    sens = BUCKET.format('bucket = "prod-sens-1"')
    sens_diff = _diff(_sub(tmp_path, "sens"), sens, sens.replace("prod-sens-1", "prod-sens-2"))
    assert sens_diff.new_findings[0].severity.value == "HIGH"

    # Harmless controls: new bucket, tag change, and moved block stay SAFE.
    assert decide(_diff(_sub(tmp_path, "new"), VPC, b1)).decision is Decision.SAFE
    tagged = b1.replace('bucket = "prod-product-assets-1"', 'bucket = "prod-product-assets-1"\n  tags = { Team = "web" }')
    assert decide(_diff(_sub(tmp_path, "tag"), b1, tagged)).decision is Decision.SAFE
    assert decide(_diff(_sub(tmp_path, "moved"), b1, b_moved)).decision is Decision.SAFE

    # Saved plan delete & replace.
    assert decision(plan_of("aws_s3_bucket", {"bucket": "a"}, {"bucket": "b"}, actions=["delete", "create"])) is Decision.REVIEW
    assert decision(_delete_plan("aws_s3_bucket", {"bucket": "a"})) is Decision.REVIEW

    # Git mode.
    git_res = _git_decision(tmp_path / "git", {"main.tf": b1}, {"main.tf": b2})
    assert git_res["decision"] == "REVIEW REQUIRED"


# --- 9. prevent_destroy = true removal & removed local modules --------------


def test_prevent_destroy_and_removed_local_module(tmp_path):
    mod_bucket = (
        'resource "aws_s3_bucket" "assets" {\n'
        '  bucket = "prod-assets"\n'
        '  lifecycle {\n    prevent_destroy = true\n  }\n'
        '}\n'
    )
    root_with_mod = VPC + 'module "storage" {\n  source = "./storage"\n}\n'

    # Removing the local module block triggers REVIEW (both bucket removal and prevent_destroy).
    diff = _dir_diff(
        tmp_path / "mod_rm",
        {"main.tf": root_with_mod, "storage/main.tf": mod_bucket},
        {"main.tf": VPC, "storage/main.tf": mod_bucket},
    )
    assert decide(diff).decision is Decision.REVIEW
    assert any(f.kind == PROTECTED_REMOVED for f in diff.new_findings)
    assert any("prevent_destroy" in f.title for f in diff.new_findings)

    # Removing prevent_destroy = true from a non-protected resource (or removing the resource) triggers REVIEW.
    vpc_pd = 'resource "aws_vpc" "keep" {\n  cidr_block = "10.0.0.0/16"\n}\nresource "aws_vpc" "guard" {\n  cidr_block = "10.1.0.0/16"\n  lifecycle {\n    prevent_destroy = true\n  }\n}\n'
    assert decide(_diff(tmp_path / "pd_off", vpc_pd, vpc_pd.replace("true", "false"))).decision is Decision.REVIEW
    assert decide(_diff(tmp_path / "pd_rm", vpc_pd, 'resource "aws_vpc" "keep" {\n  cidr_block = "10.0.0.0/16"\n}\n')).decision is Decision.REVIEW

    # Harmless control: keeping prevent_destroy = true while adding a tag stays SAFE.
    vpc_tag = vpc_pd.replace('cidr_block = "10.1.0.0/16"', 'cidr_block = "10.1.0.0/16"\n  tags = { Env = "prod" }')
    assert decide(_diff(tmp_path / "pd_safe", vpc_pd, vpc_tag)).decision is Decision.SAFE

    # Git mode for removed local module.
    git_res = _git_decision(
        tmp_path / "git_mod",
        {"main.tf": root_with_mod, "storage/main.tf": mod_bucket},
        {"main.tf": VPC, "storage/main.tf": mod_bucket},
    )
    assert git_res["decision"] == "REVIEW REQUIRED"


# --- 10. Managed IAM Deny policies & permissions_boundary -------------------


_ROLE = (
    'resource "aws_iam_role" "app" {\n'
    '  name = "app-role"\n'
    '  assume_role_policy = jsonencode({\n'
    '    Version = "2012-10-17"\n'
    '    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]\n'
    '  })\n'
    '%s}\n'
)
_DENY_POLICY = (
    'resource "aws_iam_policy" "deny_del" {\n'
    '  name = "deny-delete"\n'
    '  policy = jsonencode({\n'
    '    Version = "2012-10-17"\n'
    '    Statement = [{ Sid = "NoDelete", Effect = "Deny", Action = "s3:DeleteObject", Resource = "*" }]\n'
    '  })\n'
    '}\n'
)
_ALLOW_POLICY = _DENY_POLICY.replace('"Deny"', '"Allow"').replace("s3:DeleteObject", "logs:PutLogEvents")
_ROLE_ATT = (
    'resource "aws_iam_role_policy_attachment" "a" {\n'
    '  role       = aws_iam_role.app.name\n'
    '  policy_arn = aws_iam_policy.deny_del.arn\n'
    '}\n'
)


def test_managed_iam_deny_and_permissions_boundary_hcl_git_and_plan(tmp_path):
    base = _ROLE % "" + _DENY_POLICY + _ROLE_ATT

    # 1) Both policy and attachment removed -> REVIEW (deny_removed).
    d1 = _diff(tmp_path / "both_rm", base, _ROLE % "")
    assert decide(d1).decision is Decision.REVIEW
    assert any(f.kind == DENY_REMOVED for f in d1.new_findings)

    # 2) Only attachment removed -> REVIEW (deny_removed).
    d2 = _diff(tmp_path / "att_rm", base, _ROLE % "" + _DENY_POLICY)
    assert decide(d2).decision is Decision.REVIEW
    assert any(f.kind == DENY_REMOVED for f in d2.new_findings)

    # 3) Policy text loses its Deny -> REVIEW (deny_removed).
    d3 = _diff(tmp_path / "deny_lost", base, _ROLE % "" + _ALLOW_POLICY + _ROLE_ATT)
    assert decide(d3).decision is Decision.REVIEW
    assert any(f.kind == DENY_REMOVED for f in d3.new_findings)

    # 4) User / group / aws_iam_policy_attachment / managed_policy_arns / permissions_boundary.
    user_base = 'resource "aws_iam_user" "u" {\n  name = "alice"\n}\n' + _DENY_POLICY + (
        'resource "aws_iam_user_policy_attachment" "ua" {\n  user = aws_iam_user.u.name\n  policy_arn = aws_iam_policy.deny_del.arn\n}\n'
    )
    assert any(f.kind == DENY_REMOVED for f in _diff(tmp_path / "user_rm", user_base, 'resource "aws_iam_user" "u" {\n  name = "alice"\n}\n').new_findings)

    grp_base = 'resource "aws_iam_group" "g" {\n  name = "devs"\n}\n' + _DENY_POLICY + (
        'resource "aws_iam_group_policy_attachment" "ga" {\n  group = aws_iam_group.g.name\n  policy_arn = aws_iam_policy.deny_del.arn\n}\n'
    )
    assert any(f.kind == DENY_REMOVED for f in _diff(tmp_path / "grp_rm", grp_base, 'resource "aws_iam_group" "g" {\n  name = "devs"\n}\n').new_findings)

    multi_att = (
        _ROLE % "" + _DENY_POLICY
        + 'resource "aws_iam_policy_attachment" "ma" {\n  name = "ma"\n  roles = [aws_iam_role.app.name]\n  policy_arn = aws_iam_policy.deny_del.arn\n}\n'
    )
    assert any(f.kind == DENY_REMOVED for f in _diff(tmp_path / "multi_rm", multi_att, _ROLE % "").new_findings)

    inline_managed = _ROLE % "  managed_policy_arns = [aws_iam_policy.deny_del.arn]\n" + _DENY_POLICY
    assert any(f.kind == DENY_REMOVED for f in _diff(tmp_path / "mpa_rm", inline_managed, _ROLE % "").new_findings)

    boundary_base = _ROLE % '  permissions_boundary = "arn:aws:iam::111122223333:policy/boundary"\n'
    d_pb = _diff(tmp_path / "pb_rm", boundary_base, _ROLE % "")
    assert decide(d_pb).decision is Decision.REVIEW
    assert any(f.kind == DENY_REMOVED for f in d_pb.new_findings)

    # Harmless control: Deny statement only reformatted (different Sid & key order) stays SAFE.
    reformatted = _DENY_POLICY.replace(
        '{ Sid = "NoDelete", Effect = "Deny", Action = "s3:DeleteObject", Resource = "*" }',
        '{ Resource = "*", Action = "s3:DeleteObject", Effect = "Deny", Sid = "Renamed" }',
    )
    assert decide(_diff(tmp_path / "reformat", base, _ROLE % "" + reformatted + _ROLE_ATT)).decision is Decision.SAFE

    # Git mode.
    git_res = _git_decision(tmp_path / "git_deny", {"main.tf": base}, {"main.tf": _ROLE % ""})
    assert git_res["decision"] == "REVIEW REQUIRED"

    # Saved plan: managed policy + attachment removed.
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    deny_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}]})
    plan = {
        "format_version": "1.2",
        "prior_state": {"values": {"root_module": {"resources": [
            {"address": "aws_iam_role.app", "type": "aws_iam_role", "name": "app", "values": {"id": "app-role", "name": "app-role", "assume_role_policy": trust}},
            {"address": "aws_iam_policy.deny_del", "type": "aws_iam_policy", "name": "deny_del", "values": {"arn": "arn:aws:iam::111122223333:policy/deny-delete", "policy": deny_doc}},
            {"address": "aws_iam_role_policy_attachment.a", "type": "aws_iam_role_policy_attachment", "name": "a", "values": {"role": "app-role", "policy_arn": "arn:aws:iam::111122223333:policy/deny-delete"}},
        ]}}},
        "planned_values": {"root_module": {"resources": [
            {"address": "aws_iam_role.app", "type": "aws_iam_role", "name": "app", "values": {"id": "app-role", "name": "app-role", "assume_role_policy": trust}},
        ]}},
        "resource_changes": [
            {"address": "aws_iam_role.app", "type": "aws_iam_role", "name": "app", "change": {"actions": ["no-op"], "before": {"id": "app-role", "name": "app-role", "assume_role_policy": trust}, "after": {"id": "app-role", "name": "app-role", "assume_role_policy": trust}}},
            {"address": "aws_iam_policy.deny_del", "type": "aws_iam_policy", "name": "deny_del", "change": {"actions": ["delete"], "before": {"arn": "arn:aws:iam::111122223333:policy/deny-delete", "policy": deny_doc}, "after": None}},
            {"address": "aws_iam_role_policy_attachment.a", "type": "aws_iam_role_policy_attachment", "name": "a", "change": {"actions": ["delete"], "before": {"role": "app-role", "policy_arn": "arn:aws:iam::111122223333:policy/deny-delete"}, "after": None}},
        ],
    }
    plan_diff = diff_of(plan)
    assert decide(plan_diff).decision is Decision.REVIEW
    assert any(f.kind == DENY_REMOVED for f in plan_diff.new_findings)


# --- 11. Data-holding AWS types removal & replacement with plain-word loss --


@pytest.mark.parametrize(("kind", "attr", "old_val", "new_val", "loss_phrase"), [
    ("aws_sqs_queue", "name", "q-old", "q-new", "Waiting messages"),
    ("aws_ecr_repository", "name", "repo-old", "repo-new", "Container images"),
    ("aws_kms_key", "key_usage", "ENCRYPT_DECRYPT", "SIGN_VERIFY", "can no longer be decrypted"),
    ("aws_kms_replica_key", "primary_key_arn", "arn:aws:kms:us-east-1:111122223333:key/1", "arn:aws:kms:us-east-1:111122223333:key/2", "can no longer be decrypted"),
    ("aws_secretsmanager_secret", "name", "sec-old", "sec-new", "secret values"),
    ("aws_ssm_parameter", "name", "/app/old", "/app/new", "parameter value"),
    ("aws_backup_vault", "name", "vault-old", "vault-new", "Recovery points"),
    ("aws_cognito_user_pool", "name", "pool-old", "pool-new", "All users of this pool are deleted"),
    ("aws_rds_cluster", "cluster_identifier", "aurora-old", "aurora-new", "database cluster is deleted"),
    ("aws_efs_file_system", "creation_token", "efs-old", "efs-new", "EFS file system are deleted"),
    ("aws_opensearch_domain", "domain_name", "os-old", "os-new", "indexed data"),
    ("aws_elasticache_cluster", "cluster_id", "ec-old", "ec-new", "cached data"),
    ("aws_docdb_cluster", "cluster_identifier", "doc-old", "doc-new", "DocumentDB cluster is deleted"),
    ("aws_neptune_cluster", "cluster_identifier", "nep-old", "nep-new", "Neptune cluster is deleted"),
], ids=[
    "sqs", "ecr", "kms", "kms-replica", "secretsmanager", "ssm", "backup-vault",
    "cognito", "rds-cluster", "efs", "opensearch", "elasticache", "docdb", "neptune",
])
def test_data_holding_types_removal_and_replacement(tmp_path, kind, attr, old_val, new_val, loss_phrase):
    extra = '  type = "SecureString"\n  value = "v"\n' if kind == "aws_ssm_parameter" else ""
    hcl = f'{VPC}resource "{kind}" "x" {{\n  {attr} = "{old_val}"\n{extra}}}\n'
    # Removal
    rm_diff = _diff(tmp_path / "rm", hcl, VPC)
    assert decide(rm_diff).decision is Decision.REVIEW
    rm_found = [f for f in rm_diff.new_findings if f.kind == PROTECTED_REMOVED]
    assert len(rm_found) == 1 and loss_phrase in rm_found[0].detail

    # Replacement
    rep_diff = _diff(tmp_path / "rep", hcl, hcl.replace(old_val, new_val))
    assert decide(rep_diff).decision is Decision.REVIEW
    rep_found = [f for f in rep_diff.new_findings if f.kind == PROTECTED_REMOVED]
    assert len(rep_found) == 1 and loss_phrase in rep_found[0].detail

    # Saved plan deletion & replacement
    p_del = diff_of(_delete_plan(kind, {attr: old_val}))
    assert decide(p_del).decision is Decision.REVIEW
    assert any(f.kind == PROTECTED_REMOVED and loss_phrase in f.detail for f in p_del.new_findings)
    p_rep = diff_of(plan_of(kind, {attr: old_val}, {attr: new_val}, actions=["delete", "create"]))
    assert decide(p_rep).decision is Decision.REVIEW
    assert any(f.kind == PROTECTED_REMOVED and loss_phrase in f.detail for f in p_rep.new_findings)


DB = 'resource "aws_db_instance" "x" {\n  snapshot_identifier = "%s"\n  lifecycle {\n    prevent_destroy = %s\n  }\n}\n'
LOGS = 'resource "aws_cloudwatch_log_group" "x" {\n  name = "%s"\n  skip_destroy = %s\n}\n'
REPOSITORY = 'resource "aws_ecr_repository" "x" {\n  name = "%s"\n}\n'


@pytest.mark.parametrize(("before", "after", "says", "not_said"), [
    (DB % ("a", "true"), DB % ("b", "true"), "the plan then fails, so nothing is deleted", "destroys"),
    (DB % ("a", "true"), DB % ("b", "false"), "Terraform destroys the old", "nothing is deleted"),
    (DB % ("a", "false"), DB % ("b", "true"), "the plan then fails, so nothing is deleted", "destroys"),
    (LOGS % ("a", "true"), LOGS % ("b", "true"), "keeps this log group and its logs in AWS", "snapshot"),
    (LOGS % ("a", "true"), "", "keeps this log group and its logs in AWS", "new, empty"),
    (LOGS % ("a", "false"), LOGS % ("b", "true"), "Terraform destroys the old log group", "keeps this"),   # deleted as the state says
    (REPOSITORY % "a", REPOSITORY % "b", "deleting a repository that holds images fails", "even when"),
], ids=["kept-guard", "guard-removed", "guard-added", "logs-kept", "logs-unmanaged", "logs-lost", "images"])
def test_the_report_knows_what_terraform_does_not_delete(tmp_path, before, after, says, not_said):
    diff = _diff(tmp_path, VPC + before, VPC + after)
    assert decide(diff).decision is Decision.REVIEW
    detail = " ".join(f.detail for f in diff.new_findings if f.kind == PROTECTED_REMOVED)
    assert says in detail and not_said not in detail


# --- 12. Provider alias moves, AWS v6 resource region, unused aliases, var default ---


def test_resource_and_module_provider_alias_region_moves(tmp_path):
    provs = (
        'provider "aws" {\n  region = "eu-west-1"\n}\n'
        'provider "aws" {\n  alias  = "u"\n  region = "us-east-1"\n}\n'
        'provider "aws" {\n  alias  = "same"\n  region = "eu-west-1"\n}\n'
    )
    topic = 'resource "aws_sns_topic" "t" {\n  name = "events"\n%s}\n'

    # Non-protected resource moving to alias with different region -> REVIEW.
    d_move = _diff(tmp_path / "sns_move", provs + topic % "", provs + topic % "  provider = aws.u\n")
    assert decide(d_move).decision is Decision.REVIEW
    assert any(f.kind == PROVIDER_TARGET_CHANGED and "aws_sns_topic.t" in f.title for f in d_move.new_findings)

    # Harmless control: moving to alias with the same region -> SAFE.
    assert decide(_diff(tmp_path / "sns_same", provs + topic % "", provs + topic % "  provider = aws.same\n")).decision is Decision.SAFE

    # Local module moving via providers = { aws = aws.u } -> REVIEW.
    mod_tf = 'resource "aws_sns_topic" "t" {\n  name = "events"\n}\n'
    root_before = provs + 'module "m" {\n  source = "./m"\n}\n'
    root_after = provs + 'module "m" {\n  source = "./m"\n  providers = { aws = aws.u }\n}\n'
    root_same = provs + 'module "m" {\n  source = "./m"\n  providers = { aws = aws.same }\n}\n'
    d_mod = _dir_diff(tmp_path / "mod_move", {"main.tf": root_before, "m/main.tf": mod_tf},
                      {"main.tf": root_after, "m/main.tf": mod_tf})
    assert decide(d_mod).decision is Decision.REVIEW
    assert any(f.kind == PROVIDER_TARGET_CHANGED and "module.m.aws_sns_topic.t" in f.title for f in d_mod.new_findings)

    # Harmless control: local module switching to same-region alias -> SAFE.
    assert decide(_dir_diff(tmp_path / "mod_same", {"main.tf": root_before, "m/main.tf": mod_tf},
                            {"main.tf": root_same, "m/main.tf": mod_tf})).decision is Decision.SAFE

    # Git mode for resource & local module alias moves.
    assert _git_decision(tmp_path / "git_sns", {"main.tf": provs + topic % ""},
                         {"main.tf": provs + topic % "  provider = aws.u\n"})["decision"] == "REVIEW REQUIRED"
    assert _git_decision(tmp_path / "git_mod", {"main.tf": root_before, "m/main.tf": mod_tf},
                         {"main.tf": root_after, "m/main.tf": mod_tf})["decision"] == "REVIEW REQUIRED"


def test_aws_provider_v6_per_resource_region_argument(tmp_path):
    prov = 'provider "aws" {\n  region = "eu-west-1"\n}\n'
    bucket = 'resource "aws_s3_bucket" "b" {\n  bucket = "app-assets"\n%s}\n'
    topic = 'resource "aws_sns_topic" "t" {\n  name = "events"\n%s}\n'

    # Adding region != provider region -> REVIEW (bucket & non-protected topic).
    d_b_add = _diff(tmp_path / "b_add", prov + bucket % "", prov + bucket % '  region = "us-east-1"\n')
    assert decide(d_b_add).decision is Decision.REVIEW
    assert any(f.kind == PROTECTED_REMOVED for f in d_b_add.new_findings)

    d_t_add = _diff(tmp_path / "t_add", prov + topic % "", prov + topic % '  region = "us-east-1"\n')
    assert decide(d_t_add).decision is Decision.REVIEW
    assert any(f.kind == PROVIDER_TARGET_CHANGED and "aws_sns_topic.t" in f.title for f in d_t_add.new_findings)

    # Changing or removing per-resource region -> REVIEW.
    assert decide(_diff(tmp_path / "b_chg", prov + bucket % '  region = "us-east-1"\n',
                        prov + bucket % '  region = "ap-south-1"\n')).decision is Decision.REVIEW
    assert decide(_diff(tmp_path / "b_rm", prov + bucket % '  region = "us-east-1"\n',
                        prov + bucket % "")).decision is Decision.REVIEW
    assert decide(_diff(tmp_path / "t_rm", prov + topic % '  region = "us-east-1"\n',
                        prov + topic % "")).decision is Decision.REVIEW

    # Harmless control: region equals known provider region -> SAFE.
    assert decide(_diff(tmp_path / "b_same", prov + bucket % "",
                        prov + bucket % '  region = "eu-west-1"\n')).decision is Decision.SAFE
    assert decide(_diff(tmp_path / "t_same", prov + topic % "",
                        prov + topic % '  region = "eu-west-1"\n')).decision is Decision.SAFE

    # Git mode.
    assert _git_decision(tmp_path / "git_b", {"main.tf": prov + bucket % ""},
                         {"main.tf": prov + bucket % '  region = "us-east-1"\n'})["decision"] == "REVIEW REQUIRED"
    assert _git_decision(tmp_path / "git_b_ok", {"main.tf": prov + bucket % ""},
                         {"main.tf": prov + bucket % '  region = "eu-west-1"\n'})["decision"] == "SAFE TO MERGE"

    # Saved plans: replacing bucket or non-protected resource due to region change -> REVIEW.
    p_bucket = diff_of(plan_of("aws_s3_bucket", {"bucket": "app-assets", "region": "eu-west-1"},
                               {"bucket": "app-assets", "region": "us-east-1"}, actions=["delete", "create"]))
    assert decide(p_bucket).decision is Decision.REVIEW
    assert any(f.kind == PROTECTED_REMOVED for f in p_bucket.new_findings)

    p_topic = diff_of(plan_of("aws_sns_topic", {"name": "events", "region": "eu-west-1"},
                              {"name": "events", "region": "us-east-1"}, actions=["delete", "create"]))
    assert decide(p_topic).decision is Decision.REVIEW
    assert any(f.kind == PROVIDER_TARGET_CHANGED and "aws_sns_topic.x" in f.title for f in p_topic.new_findings)


def test_unused_and_new_only_provider_aliases_stay_safe(tmp_path):
    prov_main = 'provider "aws" {\n  region = "eu-west-1"\n}\n'
    prov_alias = 'provider "aws" {\n  alias  = "u"\n  region = "us-east-1"\n}\n'
    new_vpc = 'resource "aws_vpc" "extra" {\n  provider   = aws.u\n  cidr_block = "10.2.0.0/16"\n}\n'

    prov_alias_other = 'provider "aws" {\n  alias  = "u"\n  region = "ap-south-1"\n}\n'
    # Adding, removing, or editing an unused alias -> SAFE.
    assert decide(_diff(tmp_path / "add_unused", prov_main + VPC, prov_main + prov_alias + VPC)).decision is Decision.SAFE
    assert decide(_diff(tmp_path / "rm_unused", prov_main + prov_alias + VPC, prov_main + VPC)).decision is Decision.SAFE
    assert decide(_diff(tmp_path / "edit_unused", prov_main + prov_alias + VPC, prov_main + prov_alias_other + VPC)).decision is Decision.SAFE
    # Adding a new alias used only by a new harmless resource -> SAFE.
    assert decide(_diff(tmp_path / "new_only", prov_main + VPC, prov_main + prov_alias + VPC + new_vpc)).decision is Decision.SAFE

    # Git mode.
    assert _git_decision(tmp_path / "git_add", {"main.tf": prov_main + VPC},
                         {"main.tf": prov_main + prov_alias + VPC})["decision"] == "SAFE TO MERGE"
    assert _git_decision(tmp_path / "git_rm", {"main.tf": prov_main + prov_alias + VPC},
                         {"main.tf": prov_main + VPC})["decision"] == "SAFE TO MERGE"
    assert _git_decision(tmp_path / "git_edit", {"main.tf": prov_main + prov_alias + VPC},
                         {"main.tf": prov_main + prov_alias_other + VPC})["decision"] == "SAFE TO MERGE"
    assert _git_decision(tmp_path / "git_new", {"main.tf": prov_main + VPC},
                         {"main.tf": prov_main + prov_alias + VPC + new_vpc})["decision"] == "SAFE TO MERGE"


def test_provider_region_variable_default_equivalence_and_overrides(tmp_path):
    lit = 'provider "aws" {\n  region = "eu-west-1"\n}\n' + VPC
    var_same = 'variable "r" {\n  default = "eu-west-1"\n}\nprovider "aws" {\n  region = var.r\n}\n' + VPC
    var_diff = 'variable "r" {\n  default = "us-east-1"\n}\nprovider "aws" {\n  region = var.r\n}\n' + VPC
    var_none = 'variable "r" {}\nprovider "aws" {\n  region = var.r\n}\n' + VPC

    # Same literal default with no tfvars override -> SAFE (both directions).
    assert decide(_diff(tmp_path / "var_same", lit, var_same)).decision is Decision.SAFE
    assert decide(_diff(tmp_path / "var_same_rev", var_same, lit)).decision is Decision.SAFE
    # Different default or no default -> REVIEW.
    assert decide(_diff(tmp_path / "var_diff", lit, var_diff)).decision is Decision.REVIEW
    assert decide(_diff(tmp_path / "var_none", lit, var_none)).decision is Decision.REVIEW

    # With a terraform.tfvars override -> REVIEW (cannot trust default alone).
    d_tfvars = _dir_diff(
        tmp_path / "var_tfvars",
        {"main.tf": lit, "terraform.tfvars": 'r = "us-east-1"\n'},
        {"main.tf": var_same, "terraform.tfvars": 'r = "us-east-1"\n'},
    )
    assert decide(d_tfvars).decision is Decision.REVIEW

    # Git mode: same default -> SAFE (both directions); with tfvars -> REVIEW.
    assert _git_decision(tmp_path / "git_var_ok", {"main.tf": lit}, {"main.tf": var_same})["decision"] == "SAFE TO MERGE"
    assert _git_decision(tmp_path / "git_var_rev", {"main.tf": var_same}, {"main.tf": lit})["decision"] == "SAFE TO MERGE"
    assert _git_decision(
        tmp_path / "git_var_tfvars",
        {"main.tf": lit, "terraform.tfvars": 'r = "us-east-1"\n'},
        {"main.tf": var_same, "terraform.tfvars": 'r = "us-east-1"\n'},
    )["decision"] == "REVIEW REQUIRED"
