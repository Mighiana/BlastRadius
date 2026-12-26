"""Bounded protection settings, bidirectional reviews, ForceNew safety, and ECR tag mutability.

Every numeric bound below is checked against hashicorp/terraform-provider-aws v6.75.0 and AWS API docs:
- aws_kms_key.rotation_period_in_days: 90..2560
  (internal/service/kms/key.go:120, validation.IntBetween(90, 2560); KMS EnableKeyRotation RotationPeriodInDays)
- aws_kms_key.deletion_window_in_days: 7..30
  (internal/service/kms/key.go:80, validation.IntBetween(7, 30); KMS ScheduleKeyDeletion PendingWindowInDays)
- aws_instance.metadata_options.http_put_response_hop_limit: 1..64 (a limit of 1 is reviewed for IMDSv2 containers)
  (internal/service/ec2/ec2_instance.go:777, validation.IntBetween(1, 64); EC2 ModifyInstanceMetadataOptions)
- aws_db_instance.backup_retention_period: 0 < old < new <= 35 (0 -> N forces an immediate RDS reboot)
  (internal/service/rds/instance.go:160, validation.IntBetween(0, 35); RDS ModifyDBInstance BackupRetentionPeriod)
- aws_sqs_queue.message_retention_seconds: 60..1209600
  (internal/service/sqs/queue.go:105, validation.IntBetween(60, 1_209_600); SQS SetQueueAttributes MessageRetentionPeriod)
- aws_secretsmanager_secret.recovery_window_in_days: 7..30
  (internal/service/secretsmanager/secret.go:90-93, validation.IntBetween(7, 30) / 0; SecretsManager DeleteSecret)
- aws_redshift_cluster.automated_snapshot_retention_period: 1..35
  (internal/service/redshift/cluster.go:95, validation.IntAtMost(35); Redshift ModifyCluster)
- aws_cloudwatch_log_group.retention_in_days: AWS PutRetentionPolicy allowed list (N -> 0 reviewed)
  (internal/service/logs/group.go:88, validation.IntInSlice([0,1,3,5,7,14,30,60,90,120,150,180,365,400,545,731,1096,1827,2192,2557,2922,3288,3653]))
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from blastradius.graph import diff_engine
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.protection import SETTINGS, keeps_more
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.plan_gate import combine
from blastradius.security.decision import Decision, decide
from tests.test_harmless_changes import decision, diff_of
from tests.test_protection_settings import plan_of, resource, settings


def _file_diff(tmp_path: Path, before_tf: str, after_tf: str):
    sides = []
    for label, text in (("before", before_tf), ("after", after_tf)):
        folder = tmp_path / label
        folder.mkdir(exist_ok=True)
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), label))
    return compare(*sides)


def _check_all_modes(tmp_path: Path, kind: str, path: str, old_val: Any, new_val: Any, expected: Decision) -> None:
    """Verify the same change through HCL files, a saved plan (and reduced copy), and both combined."""
    old_body = settings(kind, path, old_val)
    new_body = settings(kind, path, new_val)
    fdiff = _file_diff(tmp_path, resource(kind, old_body), resource(kind, new_body))
    plan = plan_of(kind, old_body, new_body)
    pdiff = diff_of(plan)

    assert decide(fdiff).decision is expected, f"files mismatch for {kind}.{path} {old_val!r}->{new_val!r}"
    assert decision(plan) is expected, f"plan mismatch for {kind}.{path} {old_val!r}->{new_val!r}"
    assert decision(reduce_plan(plan)) is expected, f"reduced plan mismatch for {kind}.{path} {old_val!r}->{new_val!r}"
    assert combine(fdiff, pdiff).decision.decision is expected, f"combined mismatch for {kind}.{path} {old_val!r}->{new_val!r}"


# Decision 1: REVIEW in both directions
@pytest.mark.parametrize(
    "kind,path,old_val,new_val",
    [
        # aws_kms_key.is_enabled: both directions
        ("aws_kms_key", "is_enabled", True, False),
        ("aws_kms_key", "is_enabled", False, True),
        # aws_ssm_parameter.type: both directions
        ("aws_ssm_parameter", "type", "SecureString", "String"),
        ("aws_ssm_parameter", "type", "String", "SecureString"),
        # Adding or removing a customer KMS key on an existing resource (6 resource types)
        ("aws_sqs_queue", "kms_master_key_id", None, "alias/app"),
        ("aws_sqs_queue", "kms_master_key_id", "alias/app", None),
        ("aws_sns_topic", "kms_master_key_id", None, "alias/app"),
        ("aws_sns_topic", "kms_master_key_id", "alias/app", None),
        ("aws_secretsmanager_secret", "kms_key_id", None, "alias/app"),
        ("aws_secretsmanager_secret", "kms_key_id", "alias/app", None),
        ("aws_dynamodb_table", "server_side_encryption.kms_key_arn", None, "arn:aws:kms:us-east-1:111122223333:key/k"),
        ("aws_dynamodb_table", "server_side_encryption.kms_key_arn", "arn:aws:kms:us-east-1:111122223333:key/k", None),
        ("aws_ssm_parameter", "key_id", None, "alias/app"),
        ("aws_ssm_parameter", "key_id", "alias/app", None),
        ("aws_cloudwatch_log_group", "kms_key_id", None, "arn:aws:kms:us-east-1:111122223333:key/k"),
        ("aws_cloudwatch_log_group", "kms_key_id", "arn:aws:kms:us-east-1:111122223333:key/k", None),
        # Enabling S3 object lock (and disabling it)
        ("aws_s3_bucket", "object_lock_enabled", False, True),
        ("aws_s3_bucket", "object_lock_enabled", True, False),
        ("aws_s3_bucket", "object_lock_configuration.object_lock_enabled", None, "Enabled"),
        ("aws_s3_bucket", "object_lock_configuration.object_lock_enabled", "Enabled", None),
        # CloudWatch log retention N -> 0 (keeps personal data forever) and 0 -> N
        ("aws_cloudwatch_log_group", "retention_in_days", 14, 0),
        ("aws_cloudwatch_log_group", "retention_in_days", 0, 14),
    ],
)
def test_bidirectional_review(tmp_path: Path, kind: str, path: str, old_val: Any, new_val: Any) -> None:
    _check_all_modes(tmp_path, kind, path, old_val, new_val, Decision.REVIEW)


# Decision 2: AWS bounds (valid in-range SAFE vs out-of-range REVIEW, plus hop limit 2 -> 1 REVIEW)
@pytest.mark.parametrize(
    "kind,path,old_val,new_val,expected",
    [
        # aws_kms_key.rotation_period_in_days: 90..2560 (internal/service/kms/key.go:120)
        ("aws_kms_key", "rotation_period_in_days", 365, 90, Decision.SAFE),
        ("aws_kms_key", "rotation_period_in_days", 2560, 365, Decision.SAFE),
        ("aws_kms_key", "rotation_period_in_days", 365, 89, Decision.REVIEW),
        ("aws_kms_key", "rotation_period_in_days", 365, 0, Decision.REVIEW),
        ("aws_kms_key", "rotation_period_in_days", 2561, 365, Decision.REVIEW),
        ("aws_kms_key", "rotation_period_in_days", 90, 365, Decision.REVIEW),
        # aws_kms_key.deletion_window_in_days: 7..30 (internal/service/kms/key.go:80)
        ("aws_kms_key", "deletion_window_in_days", 7, 30, Decision.SAFE),
        ("aws_kms_key", "deletion_window_in_days", 7, 31, Decision.REVIEW),
        ("aws_kms_key", "deletion_window_in_days", 6, 30, Decision.REVIEW),
        ("aws_kms_key", "deletion_window_in_days", 30, 7, Decision.REVIEW),
        # aws_instance.metadata_options.http_put_response_hop_limit: 1..64, a limit of 1 REVIEW (ec2_instance.go:777)
        ("aws_instance", "metadata_options.http_put_response_hop_limit", 64, 2, Decision.SAFE),
        ("aws_instance", "metadata_options.http_put_response_hop_limit", 5, 1, Decision.REVIEW),
        ("aws_instance", "metadata_options.http_put_response_hop_limit", 2, 1, Decision.REVIEW),
        ("aws_instance", "metadata_options.http_put_response_hop_limit", 2, 0, Decision.REVIEW),
        ("aws_instance", "metadata_options.http_put_response_hop_limit", 65, 2, Decision.REVIEW),
        ("aws_instance", "metadata_options.http_put_response_hop_limit", 1, 2, Decision.REVIEW),
        # aws_db_instance.backup_retention_period: 0 < old < new <= 35 (rds/instance.go:160)
        ("aws_db_instance", "backup_retention_period", 1, 35, Decision.SAFE),
        ("aws_db_instance", "backup_retention_period", 0, 7, Decision.REVIEW),
        ("aws_db_instance", "backup_retention_period", None, 7, Decision.REVIEW),
        ("aws_db_instance", "backup_retention_period", 7, 36, Decision.REVIEW),
        ("aws_db_instance", "backup_retention_period", 14, 7, Decision.REVIEW),
        # aws_sqs_queue.message_retention_seconds: 60..1209600 (sqs/queue.go:105)
        ("aws_sqs_queue", "message_retention_seconds", 60, 1209600, Decision.SAFE),
        ("aws_sqs_queue", "message_retention_seconds", 59, 120, Decision.REVIEW),
        ("aws_sqs_queue", "message_retention_seconds", 345600, 1209601, Decision.REVIEW),
        ("aws_sqs_queue", "message_retention_seconds", 345600, 60, Decision.REVIEW),
        # aws_secretsmanager_secret.recovery_window_in_days: 7..30 (secretsmanager/secret.go:90-93)
        ("aws_secretsmanager_secret", "recovery_window_in_days", 7, 30, Decision.SAFE),
        ("aws_secretsmanager_secret", "recovery_window_in_days", 0, 30, Decision.REVIEW),
        ("aws_secretsmanager_secret", "recovery_window_in_days", 6, 30, Decision.REVIEW),
        ("aws_secretsmanager_secret", "recovery_window_in_days", 7, 31, Decision.REVIEW),
        ("aws_secretsmanager_secret", "recovery_window_in_days", 30, 7, Decision.REVIEW),
        # aws_redshift_cluster.automated_snapshot_retention_period: 1..35 (redshift/cluster.go:95)
        ("aws_redshift_cluster", "automated_snapshot_retention_period", 1, 35, Decision.SAFE),
        ("aws_redshift_cluster", "automated_snapshot_retention_period", 0, 7, Decision.REVIEW),
        ("aws_redshift_cluster", "automated_snapshot_retention_period", 7, 36, Decision.REVIEW),
        ("aws_redshift_cluster", "automated_snapshot_retention_period", 14, 7, Decision.REVIEW),
        # aws_cloudwatch_log_group.retention_in_days: AWS allowed list (logs/group.go:88)
        ("aws_cloudwatch_log_group", "retention_in_days", 14, 30, Decision.SAFE),
        ("aws_cloudwatch_log_group", "retention_in_days", 1, 3653, Decision.SAFE),
        ("aws_cloudwatch_log_group", "retention_in_days", 14, 15, Decision.REVIEW),
        ("aws_cloudwatch_log_group", "retention_in_days", 10, 30, Decision.REVIEW),
        ("aws_cloudwatch_log_group", "retention_in_days", 14, 9999, Decision.REVIEW),
        ("aws_cloudwatch_log_group", "retention_in_days", 30, 14, Decision.REVIEW),
    ],
)
def test_aws_bounds(tmp_path: Path, kind: str, path: str, old_val: Any, new_val: Any, expected: Decision) -> None:
    _check_all_modes(tmp_path, kind, path, old_val, new_val, expected)


# Decision 3: keeps_more must never return True for any ForceNew path in diff_engine
def _all_forcenew_paths() -> list[tuple[str, str]]:
    paths: set[tuple[str, str]] = set()
    for kind, attrs in diff_engine._REPLACE_SETTINGS.items():
        for attr in attrs:
            paths.add((kind, attr))
    for kind, nested in getattr(diff_engine, "_REPLACE_NESTED", {}).items():
        for block, fields in nested.items():
            for field in fields:
                paths.add((kind, f"{block}.{field}"))
    for attr in getattr(diff_engine, "_INSTANCE_REPLACE_SETTINGS", ()):
        paths.add(("aws_instance", attr))
    for attr in getattr(diff_engine, "_INSTANCE_PLACEMENT_SETTINGS", ()):
        paths.add(("aws_instance", attr))
    for block, fields in getattr(diff_engine, "_INSTANCE_NESTED_REPLACE", {}).items():
        for field in fields:
            paths.add(("aws_instance", f"{block}.{field}"))
    for block, fields in getattr(diff_engine, "_INSTANCE_V5_ONLY_NESTED", {}).items():
        for field in fields:
            paths.add(("aws_instance", f"{block}.{field}"))
    return sorted(paths)


def test_keeps_more_never_allows_any_forcenew_path() -> None:
    """Walk every ForceNew path tracked by diff_engine; if it is in SETTINGS, keeps_more must return False on change."""
    samples = [
        (False, True),
        (True, False),
        (None, True),
        (None, False),
        ("", "arn:aws:kms:us-east-1:111122223333:key/k"),
        ("arn:aws:kms:us-east-1:111122223333:key/k", ""),
        ("AES256", "KMS"),
        ("KMS", "AES256"),
        ("KMS", "KMS_DSSE"),
        (7, 30),
        (30, 7),
    ]
    checked = 0
    for kind, fn_path in _all_forcenew_paths():
        rules = SETTINGS.get(kind, {})
        for setting_path, rule in rules.items():
            top = setting_path.partition(".")[0]
            if setting_path == fn_path or top == fn_path:
                checked += 1
                for old_v, new_v in samples:
                    # Skip pairs that normalize to the exact same value (unchanged).
                    default = rule[1]
                    eff_old = default if old_v is None else old_v
                    eff_new = default if new_v is None else new_v
                    if type(eff_old) is type(eff_new) and eff_old == eff_new:
                        continue
                    assert not keeps_more(rule, old_v, new_v), (
                        f"keeps_more returned True for ForceNew path {kind}.{setting_path}: {old_v!r} -> {new_v!r}"
                    )
    assert checked >= 8, f"expected at least 8 overlapping ForceNew protection paths, found {checked}"


# Decision 4: ECR image_tag_mutability MUTABLE -> IMMUTABLE stays harmless
def test_ecr_image_tag_mutability_stays_harmless(tmp_path: Path) -> None:
    _check_all_modes(tmp_path, "aws_ecr_repository", "image_tag_mutability", "MUTABLE", "IMMUTABLE", Decision.SAFE)
    _check_all_modes(tmp_path, "aws_ecr_repository", "image_tag_mutability", "IMMUTABLE", "MUTABLE", Decision.REVIEW)


ENCRYPTED = '''
resource "aws_ebs_volume" "data" {{
  availability_zone = "eu-central-1a"
  size              = 10
  encrypted         = {value}
  lifecycle {{
    ignore_changes = {ignored}
  }}
}}
'''


@pytest.mark.parametrize("before, after, expected", [
    ("[encrypted]", "[encrypted]", Decision.SAFE),
    ("all", "[encrypted]", Decision.SAFE),
    ("[encrypted]", "all", Decision.SAFE),
    ("[size]", "[size]", Decision.REVIEW),
    ("[size]", "[encrypted]", Decision.REVIEW),   # only one side
    ("all", "[size]", Decision.REVIEW),
])
def test_terraform_does_not_replace_for_a_setting_that_it_ignores(tmp_path, before, after, expected):
    old = ENCRYPTED.format(value="false", ignored=before)
    new = ENCRYPTED.format(value="true", ignored=after)
    assert decide(_file_diff(tmp_path, old, new)).decision is expected
