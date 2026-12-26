"""Protection of data on resources that stay. Reduced plans keep only the review reasons."""

from __future__ import annotations

import json
import re
from typing import Any, Mapping

from blastradius.parser.models import Diagnostic
from blastradius.parser.plan_addresses import PlanReferences

CHANGED_SETTING = "UNREAD_SETTING_CHANGED"
REVIEW = "blastradius_protection_review"
_UNKNOWN = object()
_KEY = ("key", "")
_REVIEW = ("review", "")
_BOOL_REVIEW = "bool_review"
_KEY_TYPES = ("aws_kms_key", "aws_kms_external_key", "aws_kms_replica_key", "aws_kms_alias")
_DISK = {"encrypted": (True, _UNKNOWN), "kms_key_id": _KEY}
_DISK_FORCENEW = {"encrypted": (_BOOL_REVIEW, _UNKNOWN), "kms_key_id": _REVIEW}
# More hops let containers on the server reach the credentials of its role. Without the setting AWS uses 1 or the
# image's value, so only a lower limit than before is certain. A limit of 1 breaks containerized workloads using IMDSv2.
_HOPS = {"metadata_options.http_put_response_hop_limit": ("hops", 1)}
# AWS CloudWatch Logs PutRetentionPolicy positive retention values (0 = never expire; N -> 0 requires review).
_LOG_RETENTION_DAYS = frozenset({
    1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653,
})
# Bounded numeric directions verified against hashicorp/terraform-provider-aws v6.75.0: (lo, hi, "longer"|"shorter").
_BOUNDS: dict[str, tuple[int, int, str]] = {
    "backups": (1, 35, "longer"),              # aws_db_instance.backup_retention_period (0 -> N reboots RDS)
    "rotation": (90, 2560, "shorter"),         # aws_kms_key.rotation_period_in_days
    "kms_window": (7, 30, "longer"),           # aws_kms_key.deletion_window_in_days
    "hops": (1, 64, "shorter"),                # aws_instance.metadata_options.http_put_response_hop_limit
    "sqs_retention": (60, 1209600, "longer"),  # aws_sqs_queue.message_retention_seconds
    "secret_window": (7, 30, "longer"),        # aws_secretsmanager_secret.recovery_window_in_days
    "redshift_days": (1, 35, "longer"),        # aws_redshift_cluster.automated_snapshot_retention_period
}
# Path -> stronger value or direction, provider default. Disk encryption can depend on the account or image.
SETTINGS: dict[str, dict[str, tuple[Any, Any]]] = {
    "aws_db_instance": {
        "backup_retention_period": ("backups", 0), "storage_encrypted": (_BOOL_REVIEW, False),
        "deletion_protection": (True, False), "kms_key_id": _REVIEW,
        "skip_final_snapshot": (False, False), "delete_automated_backups": (False, True),
        "final_snapshot_identifier": _KEY, "master_user_secret_kms_key_id": _KEY,
        "iam_database_authentication_enabled": (True, False), "enabled_cloudwatch_logs_exports": ("logs", []),
    },
    "aws_kms_key": {"enable_key_rotation": (True, False), "is_enabled": (_BOOL_REVIEW, True),
                    "deletion_window_in_days": ("kms_window", 30), "rotation_period_in_days": ("rotation", 365)},
    "aws_kms_alias": {"target_key_id": _KEY},
    "aws_sqs_queue": {"kms_master_key_id": _REVIEW, "sqs_managed_sse_enabled": (True, True),
                      "message_retention_seconds": ("sqs_retention", 345600)},
    "aws_sns_topic": {"kms_master_key_id": _REVIEW},
    "aws_secretsmanager_secret": {"recovery_window_in_days": ("secret_window", 30), "kms_key_id": _REVIEW},
    "aws_secretsmanager_secret_policy": {"block_public_policy": (True, False)},
    "aws_dynamodb_table": {
        "point_in_time_recovery.enabled": (True, False), "deletion_protection_enabled": (True, False),
        "server_side_encryption.enabled": (True, False), "server_side_encryption.kms_key_arn": _REVIEW,
    },
    "aws_ecr_repository": {
        "image_tag_mutability": ("IMMUTABLE", "MUTABLE"), "image_scanning_configuration.scan_on_push": (True, False),
        "force_delete": (False, False), "encryption_configuration.encryption_type": ("review", "AES256"),
        "encryption_configuration.kms_key": _REVIEW,
    },
    "aws_ebs_volume": {**_DISK_FORCENEW, "final_snapshot": (True, False)},
    "aws_instance": {
        **{f"root_block_device.{key}": rule for key, rule in {**_DISK_FORCENEW, "delete_on_termination": (False, True)}.items()},
        **{f"ebs_block_device.{key}": rule for key, rule in {**_DISK, "delete_on_termination": (False, True)}.items()},
        **_HOPS,
    },
    "aws_s3_bucket": {"force_destroy": (False, False), "object_lock_enabled": (_BOOL_REVIEW, False),
                      "object_lock_configuration.object_lock_enabled": _REVIEW, "logging.target_bucket": _KEY,
                      "versioning.enabled": (True, False), "versioning.mfa_delete": (True, False)},
    "aws_cloudwatch_log_group": {"kms_key_id": _REVIEW, "retention_in_days": ("retention", 0),
                                 "skip_destroy": (True, False)},
    "aws_ssm_parameter": {"type": ("review", _UNKNOWN), "key_id": _REVIEW},
    "aws_redshift_cluster": {"encrypted": (True, _UNKNOWN), "kms_key_id": _KEY, "logging.enable": (True, False),
                             "automated_snapshot_retention_period": ("redshift_days", 1), "skip_final_snapshot": (False, False),
                             "final_snapshot_identifier": _KEY},
}


_NUMERIC = frozenset({"retention", "longer", "shorter", *_BOUNDS})
_LIFECYCLE = {("aws_s3_bucket", "lifecycle_rule"), ("aws_s3_bucket_lifecycle_configuration", "rule")}


def _literal(value: Any, direction: Any) -> Any:
    """HCL keeps the outer quotes. Plan strings already have them removed."""
    if not isinstance(value, str):
        return value
    text = value[1:-1] if value.startswith('"') and value.endswith('"') else value
    if (isinstance(direction, bool) or direction == _BOOL_REVIEW) and text in ("true", "false"):
        return text == "true"
    if direction in _NUMERIC and re.fullmatch(r"0|[1-9][0-9]{0,8}", text):
        return int(text)
    return value


def number(value: Any) -> Any:
    """Counts and variable defaults accept only HCL literals."""
    return _literal(value, "longer") if isinstance(value, str) and value.startswith('"') else value


def _lifecycle_rule(rule: dict) -> dict:
    action_fields = {"days": "longer", "noncurrent_days": "longer", "newer_noncurrent_versions": "longer",
                     "days_after_initiation": "longer", "expired_object_delete_marker": True}
    result = dict(rule)
    for key, direction in (("enabled", True), ("abort_incomplete_multipart_upload_days", "longer")):
        if key in rule:
            result[key] = _literal(rule[key], direction)
    for action in ("expiration", "noncurrent_version_expiration", "transition", "noncurrent_version_transition",
                   "abort_incomplete_multipart_upload"):
        blocks = rule.get(action)
        if isinstance(blocks, list) and all(isinstance(block, dict) for block in blocks):
            result[action] = [
                {k: _literal(v, action_fields.get(k)) for k, v in block.items()}
                for block in blocks]
    return result


def _rules(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(rule, dict) for rule in value)


def renamed_rules(kind: str, name: str, old: Any, new: Any) -> bool:
    """Whether lifecycle rules only got other IDs. The IDs must stay plain, different names, or AWS refuses the rules."""
    if (kind, name) not in _LIFECYCLE or not _rules(old) or not _rules(new):
        return False
    for side in (old, new):
        ids = [rule["id"].strip('"') if isinstance(rule.get("id"), str) else "" for rule in side]
        if not all(ids) or len(set(ids)) != len(ids) or any("${" in text or "%{" in text for text in ids):
            return False

    def contents(side: list) -> list[str]:
        return sorted(json.dumps(_lifecycle_rule({k: v for k, v in rule.items() if k != "id"}), sort_keys=True, default=str)
                      for rule in side)

    return contents(old) == contents(new)


def equal_setting(kind: str, name: str, old: Any, new: Any) -> bool:
    """Whether both texts give Terraform the same value, such as `7` and `"7"` for a number."""
    if (kind, name) in _LIFECYCLE:
        return _rules(old) and _rules(new) and [_lifecycle_rule(r) for r in old] == [_lifecycle_rule(r) for r in new]
    rules = SETTINGS.get(kind, {})
    if name in rules:
        direction = rules[name][0]
        if not isinstance(direction, bool) and direction != _BOOL_REVIEW and direction not in _NUMERIC:
            return False
        a, b = (_literal(v, direction) for v in (old, new))
        return type(a) is type(b) and a == b
    fields = {path.split(".")[1]: rule[0] for path, rule in rules.items() if path.startswith(name + ".")}
    if not fields or not all(isinstance(side, list) and all(isinstance(r, dict) for r in side) for side in (old, new)):
        return False
    a, b = (json.dumps([{k: _literal(v, fields.get(k)) for k, v in r.items()} for r in side], sort_keys=True, default=str)
            for side in (old, new))
    return a == b


def keeps_more(rule: tuple[Any, Any], old: Any, new: Any) -> bool:
    better, default = rule
    old, new = (_literal(v, better) for v in (old, new))
    old, new = (v[1:-1] if isinstance(v, str) and v.startswith('"') and v.endswith('"') else v for v in (old, new))
    old, new = (default if value is None else value for value in (old, new))
    if type(new) is int and new < 0:   # no setting of these takes it
        return False
    if type(old) is type(new) and old == new:
        return True
    if better in ("review", _BOOL_REVIEW):
        return False
    if old is _UNKNOWN or new is _UNKNOWN:
        return new == better   # the best there is, whatever it was
    if better == "key":
        return old == "" and isinstance(new, str) and bool(new) and (
            "${" not in new or bool(re.fullmatch(r"\$\{aws_kms_(key|alias)\.[\w-]+\.(id|arn|key_id)\}", new)))
    if better == "logs":
        return (isinstance(old, list) and isinstance(new, list)
                and all(isinstance(v, str) and "${" not in v for v in old + new) and set(old) <= set(new))
    if type(old) is int and type(new) is int:
        if better == "retention":
            return old in _LOG_RETENTION_DAYS and new in _LOG_RETENTION_DAYS and old < new
        if better in _BOUNDS:
            lo, hi, kind = _BOUNDS[better]
            if better == "hops" and new == 1:
                return False   # containers on the server can no longer reach the metadata service
            return (lo <= old < new <= hi) if kind == "longer" else (lo <= new < old <= hi)
        return better == "longer" and old < new or better == "shorter" and old > new
    if isinstance(better, bool):
        return new is better and isinstance(old, bool)
    if better == "KMS":
        return (old, new) in (("AES256", "KMS"), ("AES256", "KMS_DSSE"), ("KMS", "KMS_DSSE"))
    return better == "IMMUTABLE" and new == better


def values(body: Mapping[str, Any], path: str) -> dict[Any, Any]:
    """Match extra disks by device name, even if Terraform changes their order."""
    name, _, field = path.partition(".")
    value = body.get(name)
    # SQS-managed encryption and a KMS key are mutually exclusive.
    if name == "sqs_managed_sse_enabled" and body.get("kms_master_key_id") not in (None, "", '""'):
        value = True
    if not field or value is None:
        return {0: value}
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        return {0: value}
    return {(str(item["device_name"]) if name == "ebs_block_device" and "device_name" in item else i): item.get(field)
            for i, item in enumerate(value)}


def _unknown(mask: Any, path: str) -> bool:
    if isinstance(mask, list):
        return any(_unknown(item, path) for item in mask)
    if isinstance(mask, dict):
        name, _, rest = path.partition(".")
        return _unknown(mask.get(name), rest) if path else any(_unknown(item, "") for item in mask.values())
    return bool(mask)


def _lifecycle_can_delete_earlier(before: Mapping[str, Any], after: Mapping[str, Any], unknown: Any) -> bool:
    """Whether inline S3 lifecycle_rule blocks were added or changed in a way that can delete objects earlier."""
    if _unknown(unknown, "lifecycle_rule"):
        return True
    old, new = before.get("lifecycle_rule"), after.get("lifecycle_rule")
    if old == new or not new or equal_setting("aws_s3_bucket", "lifecycle_rule", old, new) \
            or renamed_rules("aws_s3_bucket", "lifecycle_rule", old, new):
        return False
    if not isinstance(new, list) or not all(isinstance(r, dict) for r in new):
        return True
    new = [_lifecycle_rule(r) for r in new]
    if all(r.get("enabled") is False for r in new):
        return False
    if not isinstance(old, list) or len(old) != len(new) or not all(isinstance(r, dict) for r in old):
        return True
    for left, right in zip(map(_lifecycle_rule, old), new):
        if left == right or right.get("enabled") is False:
            continue
        if left.get("enabled") is not True or right.get("enabled") is not True:
            return True
        if {k: v for k, v in left.items() if k not in ("expiration", "noncurrent_version_expiration")} != {
            k: v for k, v in right.items() if k not in ("expiration", "noncurrent_version_expiration")
        }:
            return True
        for exp in ("expiration", "noncurrent_version_expiration"):
            a, b = left.get(exp), right.get(exp)
            if a == b or not b:
                continue
            if not (isinstance(a, list) and isinstance(b, list) and len(a) == len(b) == 1
                    and isinstance(a[0], dict) and isinstance(b[0], dict) and a[0].keys() == b[0].keys() == {"days"}
                    and type(a[0]["days"]) is int and type(b[0]["days"]) is int and 0 < a[0]["days"] < b[0]["days"]):
                return True
    return False


def weaker(kind: str, before: Mapping[str, Any], after: Mapping[str, Any], unknown: Any = None) -> list[str]:
    found = []
    for path, rule in SETTINGS.get(kind, {}).items():
        old, new = values(before, path), values(after, path)
        if _unknown(unknown, path) or any(not keeps_more(rule, old.get(k), new.get(k)) for k in old.keys() | new.keys()):
            found.append(path)
    if kind == "aws_s3_bucket" and _lifecycle_can_delete_earlier(before, after, unknown):
        found.append("lifecycle_rule")
    return found


def label(path: str) -> str:
    words = path.replace("_", " ").replace(".", " ").replace("kms", "KMS").replace("iam ", "IAM ")
    words = words.replace("metadata options http put response hop limit",
                          "the hop limit of the instance metadata (more hops let containers reach the role's credentials)")
    return words.replace("is enabled", "whether the key is enabled").replace("sqs managed sse", "SQS managed encryption")


PLAIN_REASON: dict[str, str] = {
    "backup retention period": "automatic backups are switched off or kept for a shorter time",
    "storage encrypted": "database encryption is switched off or changed",
    "deletion protection": "deletion protection is switched off",
    "deletion protection enabled": "deletion protection is switched off",
    "KMS key id": "the KMS encryption key is removed or changed",
    "KMS master key id": "the KMS encryption key is removed or changed",
    "master user secret KMS key id": "the KMS encryption key for the master password secret is removed or changed",
    "server side encryption KMS key arn": "the table KMS encryption key is removed or changed",
    "encryption configuration KMS key": "the repository KMS encryption key is removed or changed",
    "key id": "the KMS encryption key is removed or changed",
    "skip final snapshot": "no final snapshot is taken before deletion",
    "delete automated backups": "automated backups are deleted when the database is removed",
    "final snapshot identifier": "the final snapshot name is removed or changed",
    "IAM database authentication enabled": "IAM database sign-in is switched off",
    "enabled cloudwatch logs exports": "database log exports are reduced",
    "enable key rotation": "automatic KMS key rotation is switched off",
    "whether the key is enabled": "the KMS key is disabled",
    "deletion window in days": "the KMS key deletion wait window is shorter",
    "rotation period in days": "the KMS key rotation period is longer",
    "target key id": "the KMS alias points to a different key",
    "SQS managed encryption enabled": "queue encryption is switched off",
    "message retention seconds": "queue messages are kept for a shorter time",
    "recovery window in days": "the secret recovery window is shorter",
    "block public policy": "public policy blocking on the secret is switched off",
    "point in time recovery enabled": "point-in-time recovery is switched off",
    "server side encryption enabled": "table encryption is switched off",
    "image tag mutability": "container image tags can be overwritten",
    "image scanning configuration scan on push": "container image scanning on push is switched off",
    "force delete": "the repository can be deleted even when it holds images",
    "encryption configuration encryption type": "repository encryption is downgraded from KMS",
    "encrypted": "disk encryption is switched off or changed",
    "root block device encrypted": "root disk encryption is switched off or changed",
    "ebs block device encrypted": "disk encryption is switched off or changed",
    "root block device KMS key id": "the root disk encryption key is removed or changed",
    "ebs block device KMS key id": "the disk encryption key is removed or changed",
    "root block device delete on termination": "the root disk is deleted when the server stops",
    "ebs block device delete on termination": "the disk is deleted when the server stops",
    "final snapshot": "no final snapshot is taken before the volume is deleted",
    "the hop limit of the instance metadata (more hops let containers reach the role's credentials)": (
        "containers on the server may be able to reach its IAM role credentials"
    ),
    "force destroy": "the bucket can be deleted even when it holds objects",
    "object lock enabled": "object lock protection is switched off or changed",
    "object lock configuration object lock enabled": "object lock protection is switched off or changed",
    "logging target bucket": "bucket access logging is switched off or changed",
    "logging enable": "cluster access logging is switched off",
    "versioning enabled": "bucket versioning is switched off",
    "versioning mfa delete": "MFA delete on the bucket is switched off",
    "lifecycle rule": "bucket lifecycle rules may delete objects earlier",
    "retention in days": "log retention is shorter",
    "skip destroy": "the log group can now be deleted by Terraform",
    "type": "the parameter is no longer stored as an encrypted SecureString",
    "automated snapshot retention period": "automated snapshots are kept for a shorter time",
    "replace_triggered_by": "a linked resource changed and may force replacement (replace_triggered_by)",
    "data protection": "data protection settings changed",
}


def explain_reason(reason: str) -> str:
    return PLAIN_REASON.get(reason, f"{reason} may be weaker")


def explain_reasons(reasons: list[str]) -> str:
    unique = list(dict.fromkeys(explain_reason(reason) for reason in reasons))
    return "; ".join(unique)


def review_note(address: str, reasons: list[str]) -> Diagnostic:
    return Diagnostic(CHANGED_SETTING, f"{address}: {explain_reasons(reasons)}. Confirm that this is intended.", resource=address)


def _first_key(kind: str, path: str, address: str, old: Mapping[str, Any], configuration: PlanReferences) -> bool:
    """A key where there was none. The plan does not know its name yet when it is made in the same change.

    A plan tells which values an expression uses, not how. So this must be the name of one key and nothing
    else: no variable, no second key, no other setting that a condition could ask for.
    """
    return SETTINGS[kind].get(path) is _KEY and old.get(path, "") in ("", None) and bool(
        configuration.sources(address, path, _KEY_TYPES, only=("arn", "id", "key_id", "target_key_arn", "target_key_id")))


def plan_review(entry: Mapping[str, Any], masks: Mapping[str, list[Any]], configuration: PlanReferences) -> list[str]:
    kind, change = str(entry.get("type")), entry.get("change") or {}
    actions = change.get("actions") or []
    if kind not in SETTINGS or entry.get("mode", "managed") != "managed":
        return []
    if "update" not in actions and not {"create", "delete"} <= set(actions):
        return []
    old, new = change.get("before"), change.get("after")
    kept = change.get(REVIEW)
    # Older reduced plans only recorded a yes or no for databases.
    if (not isinstance(old, dict) or not isinstance(new, dict) or change.get("blastradius_rds_review") is True
            or kept == ["data protection"]):
        return ["data protection"]
    address = str(entry.get("address"))
    unknown = masks.get(address)
    found = [path for path in weaker(kind, old, new, unknown)
             if not (_unknown(unknown, path) and _first_key(kind, path, address, old, configuration))]
    known = [label(path) for path in SETTINGS[kind] if path in found or isinstance(kept, list) and label(path) in kept]
    extra = [label(path) for path in found if path not in SETTINGS[kind]]
    if isinstance(kept, list):
        extra.extend(item for item in kept if isinstance(item, str) and item not in known and item not in extra)
    return known + extra
