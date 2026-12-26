"""Types that open nothing, but whose settings are not evaluated: in a plan, only a new or untouched one is quiet.

A change can lose data, switch off encryption or stop logs. Which setting does so is not
listed here, because such a list is never complete. Any difference needs review, except in
the settings of `_HARMLESS`. Terraform files do not say what happens to a resource, so there
these types stay unsupported.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from blastradius.parser.blocks import Block, value_digest
from blastradius.parser.coverage import PLAN_INERT_TYPES

_BUCKET, _SECRET = "aws_s3_bucket", "aws_secretsmanager_secret"
_VERSION = "aws_secretsmanager_secret_version"
# Not even a digest of these leaves a plan. A new random value or time can replace what is made with it.
SECRET_TYPES = frozenset({_VERSION, *(kind for kind in PLAN_INERT_TYPES if not kind.startswith("aws_"))})
# A new one of these changes how the other keeps what it holds: the setting that names it, and its type.
_PART_OF = {**dict.fromkeys((f"{_BUCKET}_lifecycle_configuration", f"{_BUCKET}_versioning", f"{_BUCKET}_logging"),
                            ("bucket", _BUCKET)), _VERSION: ("secret_id", _SECRET)}
# A new one acts on something that can exist already, such as servers or a network, or AWS writes over
# an existing one with the same name instead of refusing it.
_ACTS_ON_OTHERS = frozenset({
    "aws_autoscaling_policy", "aws_autoscaling_schedule", "aws_appautoscaling_policy", "aws_appautoscaling_scheduled_action",
    "aws_main_route_table_association", "aws_egress_only_internet_gateway", "aws_s3_bucket_intelligent_tiering_configuration",
    "aws_cloudwatch_event_rule", "aws_cloudwatch_composite_alarm", "aws_cloudwatch_dashboard",
    "aws_cloudwatch_log_metric_filter", "aws_s3_bucket_metric",
    "aws_budgets_budget"})   # writes to whoever it names
TRACKED_SETTINGS = "blastradius_settings"   # in a reduced plan: the digest in place of the settings
_HARMLESS = frozenset({"timeouts", "description", "read_capacity", "write_capacity", "billing_mode"})
_OWN = "own "                     # belongs to a bucket or secret that the plan makes
_PERHAPS_OWN = "perhaps own "     # the same, if the Terraform files say so
_IMPORTED = "imported "           # new here, but it exists in AWS; never quiet
_COPY = "copy of other data "     # new, but filled with data that exists
_FROM_OTHER_DATA = re.compile(r"restore_|import_table|snapshot")


RDS_REVIEW = "blastradius_rds_review"  # Keep only the decision in a reduced plan.
RDS_SETTINGS = frozenset({"backup_retention_period", "storage_encrypted", "deletion_protection", "kms_key_id",
                          "skip_final_snapshot", "delete_automated_backups"})
# The value that keeps more data, and what AWS uses without the setting.
_KEEPS = {"deletion_protection": (True, False), "skip_final_snapshot": (False, False), "delete_automated_backups": (False, True)}


def longer_backups(old: Any, new: Any) -> bool:
    return type(old) is int and type(new) is int and 0 < old < new <= 35


def keeps_more(name: str, old: Any, new: Any) -> bool:
    """Whether a database keeps at least as much when it is deleted as before."""
    better, default = _KEEPS[name]
    old, new = (default if value is None else value for value in (old, new))
    return new is better or old is new


def changed_database(before: Mapping[str, Any], after: Mapping[str, Any]) -> bool:
    for name in RDS_SETTINGS:
        old, new = before.get(name), after.get(name)
        if type(old) is type(new) and old == new:
            continue
        stronger = longer_backups(old, new) if name == "backup_retention_period" else (
            name in _KEEPS and keeps_more(name, old, new))
        if not stronger:
            return True
    return False


def database_review(change: Mapping[str, Any]) -> bool:
    """Whether an updated or replaced database can lose protection. A new or removed one is judged elsewhere."""
    unknown = change.get("after_unknown") or {}
    old, new = change.get("before"), change.get("after")
    actions = change.get("actions") or []
    return change.get(RDS_REVIEW) is True or ("update" in actions or {"create", "delete"} <= set(actions)) and (
        not isinstance(unknown, dict) or any(unknown.get(key) for key in RDS_SETTINGS)
        or not isinstance(old, dict) or not isinstance(new, dict) or changed_database(old, new))


def settings_digest(values: Mapping[str, Any]) -> str:
    copies = any(_FROM_OTHER_DATA.match(name) and value for name, value in values.items())
    return (_COPY if copies else "") + value_digest(
        {name: value for name, value in values.items() if name not in _HARMLESS}, {})


def from_other_data(unknown: object) -> list[str]:
    """Settings that fill a new resource with data that exists, out of those a plan does not know yet."""
    names = unknown if isinstance(unknown, dict) else {"restore_source_name": unknown}
    return sorted(name for name, mark in names.items() if mark and _FROM_OTHER_DATA.match(name))


def plan_digests(entries: Iterable[Mapping[str, Any]], changes: Iterable[Mapping[str, Any]], phase: str) -> dict[str, str]:
    """Digest of each tracked resource on one side of a plan; one that cannot be compared differs from the other side."""
    details = {str(change.get("address")): change.get("change") or {} for change in changes}
    managed = [entry for entry in entries if entry.get("mode", "managed") == "managed"]
    names = {(kind, (entry.get("values") or {}).get(name)) for entry in managed for kind, name in (
        (_BUCKET, "bucket"), (_SECRET, "id"), (_SECRET, "arn")) if entry.get("type") == kind}
    # With a bucket that exists already, a new setting could be for that one.
    existing = {str(entry.get("type")) for entry in managed
                if details.get(str(entry.get("address")), {}).get("actions") != ["create"]
                or details[str(entry.get("address"))].get("importing")}
    found = {}
    for entry in managed:
        kind, address, values = str(entry.get("type")), str(entry.get("address")), entry.get("values")
        if kind == "aws_db_instance":
            if database_review(details.get(address, {})):
                found[address] = phase
            continue
        if kind not in PLAN_INERT_TYPES:
            continue
        detail = details.get(address, {})
        done = detail.get("actions") or []
        values = values if isinstance(values, dict) else {}
        setting, parent = _PART_OF.get(kind, ("", ""))
        prefix = ""
        if parent and parent not in existing:
            prefix = _PERHAPS_OWN if values.get(setting) is None else _OWN if (parent, values[setting]) in names else ""
        if detail.get("importing"):
            prefix = _IMPORTED
        reduced = values.get(TRACKED_SETTINGS)
        settings = reduced if isinstance(reduced, str) else settings_digest(values)
        if "create" in done and not parent and kind not in SECRET_TYPES and (
                settings.startswith(_COPY) or not values or from_other_data(detail.get("after_unknown"))):
            prefix = _COPY   # or a reduced plan that had to leave the settings out
        if kind in SECRET_TYPES:
            digest = "untouched" if done == ["no-op"] else f"not comparable ({phase})"
        elif {"create", "delete"} & set(done) or not values:
            digest = f"not comparable ({phase})"
        else:
            digest = settings
        found[address] = prefix + digest
    return found


def own_by_files(tracked: Mapping[str, str], blocks: Mapping[str, Block]) -> dict[str, str]:
    """The digests, with the settings that the files give to a bucket or secret by its plain address."""
    found = dict(tracked)
    for address, digest in tracked.items():
        block = blocks.get(address)
        setting, parent = _PART_OF.get(address.split(".")[0], ("", ""))
        if (digest.startswith(_PERHAPS_OWN) and block is not None and not block.duplicate and isinstance(block.body, dict)
                and re.fullmatch(rf"\$\{{{parent}\.[\w-]+\.(?:id|arn|bucket)\}}", str(block.body.get(setting)))):
            found[address] = _OWN + digest[len(_PERHAPS_OWN):]
    return found


def exported_settings(resource_type: str, values: Mapping[str, Any]) -> dict[str, str]:
    """What a reduced plan holds of a tracked resource."""
    if not values:
        return {}
    setting = _PART_OF.get(resource_type, ("",))[0]
    kept = {setting: values[setting]} if isinstance(values.get(setting), str) else {}
    if resource_type not in SECRET_TYPES:
        already = values.get(TRACKED_SETTINGS)
        kept[TRACKED_SETTINGS] = already if isinstance(already, str) else settings_digest(values)
    return kept


def changed_settings(before: Mapping[str, str], after: Mapping[str, str], types: Mapping[str, str],
                     renamed: Mapping[str, str]) -> list[str]:
    """Addresses of tracked resources that change, go, or act on what exists. `types` names the type of each address."""
    now = {renamed.get(address, address): digest for address, digest in before.items()}
    # A removed table or stream is reported on its own.
    found = {address for address, digest in now.items() if after.get(address) != digest
             and (address in after or types.get(address) not in ("aws_dynamodb_table", "aws_kinesis_stream"))}
    found |= {address for address, digest in after.items() if address not in now and (
        types.get(address) in _ACTS_ON_OTHERS or digest.startswith(_COPY)
        or types.get(address) in _PART_OF and not digest.startswith(_OWN))}
    return sorted(found | {address for address, digest in after.items() if digest.startswith(_IMPORTED)})
