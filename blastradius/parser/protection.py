"""Protection of data on resources that stay. Reduced plans keep only the review reasons."""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Mapping

from blastradius.parser.models import Diagnostic
from blastradius.parser.plan_addresses import PlanReferences

CHANGED_SETTING = "UNREAD_SETTING_CHANGED"
WEAKER_SETTING = "WEAKER_SETTING"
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


# What it means when both values are known and the new one protects less.
PLAIN: dict[str, str] = {
    "backup_retention_period": "automatic backups are kept for a shorter time",
    "storage_encrypted": "database encryption is switched off",
    "deletion_protection": "deletion protection is switched off",
    "deletion_protection_enabled": "deletion protection is switched off",
    "skip_final_snapshot": "no final snapshot is taken before the database is deleted",
    "delete_automated_backups": "automatic backups are deleted together with the database",
    "iam_database_authentication_enabled": "sign-in to the database with IAM is switched off",
    "enabled_cloudwatch_logs_exports": "fewer database logs are exported",
    "enable_key_rotation": "automatic rotation of the key is switched off",
    "is_enabled": "the key is disabled",
    "deletion_window_in_days": "the waiting time before the key is deleted is shorter",
    "rotation_period_in_days": "the time between two rotations of the key is longer",
    "sqs_managed_sse_enabled": "queue encryption is switched off",
    "message_retention_seconds": "messages are kept for a shorter time",
    "recovery_window_in_days": "a deleted secret can be restored for a shorter time",
    "block_public_policy": "a public policy on the secret is no longer refused",
    "point_in_time_recovery.enabled": "point-in-time recovery is switched off",
    "server_side_encryption.enabled": "encryption with a KMS key is switched off",
    "image_tag_mutability": "image tags can be overwritten",
    "image_scanning_configuration.scan_on_push": "new images are no longer scanned",
    "force_delete": "the repository can be deleted while it holds images",
    "encryption_configuration.encryption_type": "the repository no longer uses a KMS key for encryption",
    "encrypted": "disk encryption is switched off",
    "root_block_device.encrypted": "encryption of the root disk is switched off",
    "ebs_block_device.encrypted": "encryption of a disk is switched off",
    "root_block_device.delete_on_termination": "the root disk is deleted when the server is terminated",
    "ebs_block_device.delete_on_termination": "a disk is deleted when the server is terminated",
    "final_snapshot": "no final snapshot is taken before the disk is deleted",
    "metadata_options.http_put_response_hop_limit": "containers on the server may reach the credentials of its role",
    "force_destroy": "the bucket can be deleted while it holds objects",
    "object_lock_enabled": "object lock is switched off",
    "logging.enable": "access logging is switched off",
    "versioning.enabled": "versioning of the bucket is switched off",
    "versioning.mfa_delete": "objects can be deleted without MFA",
    "retention_in_days": "logs are kept for a shorter time",
    "skip_destroy": "Terraform can now delete the log group",
    "type": "the parameter is no longer stored encrypted",
    "automated_snapshot_retention_period": "automatic snapshots are kept for a shorter time",
}
_OFF_AT_ZERO = {"backup_retention_period": "automatic backups are switched off",
                "automated_snapshot_retention_period": "automatic snapshots are switched off"}


def protects_less(rule: tuple[Any, Any], old: Any, new: Any) -> bool:
    """Whether both values are known and the new one certainly protects less.

    A setting that was removed is not certain: for some of them the provider keeps the last value.
    """
    better, default = rule
    old, new = (_literal(v, better) for v in (old, new))
    old, new = (v[1:-1] if isinstance(v, str) and v.startswith('"') and v.endswith('"') else v for v in (old, new))
    old = default if old is None else old
    if new is None or old is _UNKNOWN:
        return False
    if better == _BOOL_REVIEW:
        return old is True and new is False
    if isinstance(better, bool):
        return old is better and new is (not better)
    if better == "logs":
        return (isinstance(old, list) and isinstance(new, list)
                and all(isinstance(v, str) and "${" not in v for v in old + new) and set(new) < set(old))
    if better in _NUMERIC:
        if type(old) is not int or type(new) is not int or new < 0:
            return False
        if better == "retention":   # zero keeps logs forever
            return new > 0 and (old == 0 or new < old)
        shorter = better == "shorter" or better in _BOUNDS and _BOUNDS[better][2] == "shorter"
        return new > old if shorter else new < old
    return default != "" and (old, new) in (("IMMUTABLE", "MUTABLE"), ("KMS", "AES256"), ("KMS_DSSE", "AES256"),
                          ("SecureString", "String"), ("SecureString", "StringList"))


def _plain(path: str, rule: tuple[Any, Any], old: Any, new: Any) -> str:
    old, new = (_literal(v, rule[0]) for v in (rule[1] if old is None else old, new))
    if new == 0 and path in _OFF_AT_ZERO:
        return f"{_OFF_AT_ZERO[path]} (before: {old})"
    words = PLAIN[path]
    if rule[0] in _NUMERIC:
        return words + (f" (now {new}, before without an end)" if rule[0] == "retention" and old == 0 else f" (before {old}, now {new})")
    return words


def explained(kind: str, paths: Iterable[str], before: Mapping[str, Any], after: Mapping[str, Any],
              unknown: Any = None) -> tuple[list[str], list[str]]:
    """What is certainly weaker, in plain words, and the settings that a person has to look at."""
    certain, open_ = [], []
    for path in paths:
        rule = SETTINGS.get(kind, {}).get(path)
        old, new = values(before, path), values(after, path)
        if rule is None or path not in PLAIN or _unknown(unknown, path):
            open_.append(label(path))
            continue
        pairs = [(old.get(key), new.get(key)) for key in sorted(old.keys() | new.keys(), key=str)]
        weak = [pair for pair in pairs if protects_less(rule, *pair)]
        if weak:
            certain.append(_plain(path, rule, *weak[0]))
        # Every other pair is an open point, also beside a certain one. Several disks have the same setting.
        rest = [new_value for old_value, new_value in pairs
                if (old_value, new_value) not in weak and not keeps_more(rule, old_value, new_value)]
        if rule[0] == "hops" and any(_literal(value, "hops") == 1 for value in rest):
            open_.append("the hop limit of 1: containers on the server can no longer reach the instance metadata")
        elif rule[0] == _BOOL_REVIEW and any(_literal(value, _BOOL_REVIEW) is True for value in rest):
            open_.append(f"{label(path)}: switching it on can replace or interrupt the resource")
        elif rest or not weak:
            open_.append(label(path))
    return certain, open_


def without_certain(kind: str, path: str, before: Mapping[str, Any], after: Mapping[str, Any]) -> tuple[Any, Any]:
    """The values of a setting on both sides, without the disks for which it certainly protects less."""
    rule, old, new = SETTINGS.get(kind, {}).get(path), values(before, path), values(after, path)
    told = {key for key in old.keys() & new.keys() if rule is not None and protects_less(rule, old[key], new[key])}
    return tuple({key: value for key, value in side.items() if key not in told} for side in (old, new))  # type: ignore[return-value]


def weaker_note(address: str, reasons: list[str]) -> Diagnostic:
    """`compare` turns it into a finding. It is read, so the analysis stays complete."""
    return Diagnostic(WEAKER_SETTING, "; ".join(dict.fromkeys(reasons)), resource=address)


def review_note(address: str, reasons: list[str]) -> Diagnostic:
    return Diagnostic(CHANGED_SETTING, f"{address} may lose protection. Check {', '.join(reasons)}.", resource=address)


def _first_key(kind: str, path: str, address: str, old: Mapping[str, Any], configuration: PlanReferences) -> bool:
    """A key where there was none. The plan does not know its name yet when it is made in the same change.

    A plan tells which values an expression uses, not how. So this must be the name of one key and nothing
    else: no variable, no second key, no other setting that a condition could ask for.
    """
    return SETTINGS[kind].get(path) is _KEY and old.get(path, "") in ("", None) and bool(
        configuration.sources(address, path, _KEY_TYPES, only=("arn", "id", "key_id", "target_key_arn", "target_key_id")))


def _plan_paths(entry: Mapping[str, Any], unknown: Any, configuration: PlanReferences) -> list[str] | None:
    """The settings of a changed resource that may protect less. None when it cannot be compared."""
    kind, change = str(entry.get("type")), entry.get("change") or {}
    actions = change.get("actions") or []
    if kind not in SETTINGS or entry.get("mode", "managed") != "managed":
        return []
    if "update" not in actions and not {"create", "delete"} <= set(actions):
        return []
    old, new = change.get("before"), change.get("after")
    # Older reduced plans only recorded a yes or no for databases.
    if (not isinstance(old, dict) or not isinstance(new, dict) or change.get("blastradius_rds_review") is True
            or change.get(REVIEW) == ["data protection"]):
        return None
    address = str(entry.get("address"))
    return [path for path in weaker(kind, old, new, unknown)
            if not (_unknown(unknown, path) and _first_key(kind, path, address, old, configuration))]


def _kept(entry: Mapping[str, Any], said: list[str]) -> list[str]:
    """What a reduced plan recorded. It does not hold the values any more."""
    kept = (entry.get("change") or {}).get(REVIEW)
    return [item for item in kept if isinstance(item, str) and item not in said] if isinstance(kept, list) else []


def plan_review(entry: Mapping[str, Any], masks: Mapping[str, list[Any]], configuration: PlanReferences) -> list[str]:
    """The names of these settings, for a reduced plan."""
    found = _plan_paths(entry, masks.get(str(entry.get("address"))), configuration)
    if found is None:
        return ["data protection"]
    names = [label(path) for path in found]
    names += _kept(entry, names)
    order = [label(path) for path in SETTINGS.get(str(entry.get("type")), {})]
    return sorted(names, key=lambda name: order.index(name) if name in order else len(order))


def plan_notes(entry: Mapping[str, Any], masks: Mapping[str, list[Any]], configuration: PlanReferences) -> list[Diagnostic]:
    address = str(entry.get("address"))
    unknown = masks.get(address)
    found = _plan_paths(entry, unknown, configuration)
    if found is None:
        return [review_note(address, ["data protection"])]
    change = entry.get("change") or {}
    if isinstance(change.get(REVIEW), list):   # a reduced plan: most values are gone, so nothing is certain
        names = [label(path) for path in found]
        names += _kept(entry, names)
        return [review_note(address, names)] if names else []
    certain, open_ = explained(str(entry.get("type")), found, change.get("before") or {}, change.get("after") or {}, unknown)
    return [*([weaker_note(address, certain)] if certain else []), *([review_note(address, open_)] if open_ else [])]
