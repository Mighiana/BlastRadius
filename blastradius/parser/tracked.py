"""Types that open nothing, but whose settings are not evaluated: only a new or untouched one is quiet.

A change can lose data, switch off encryption or stop logs. Which setting does so is not
listed here, because such a list is never complete. Any difference needs review, except in
the settings of `_HARMLESS`.
"""

from __future__ import annotations

import json
import re
from typing import Any, Container, Iterable, Mapping

from blastradius.parser.blocks import Block, value_digest
from blastradius.parser.plan_addresses import PlanReferences

LIFECYCLE = "aws_s3_bucket_lifecycle_configuration"
TRACKED_TYPES = frozenset({
    LIFECYCLE, "aws_s3_bucket_versioning", "aws_s3_bucket_logging", "aws_s3_bucket_intelligent_tiering_configuration",
    "aws_dynamodb_table", "aws_kinesis_stream", "aws_ecs_cluster",
    "aws_rds_cluster_parameter_group", "aws_elasticache_parameter_group",
    "aws_cloudwatch_composite_alarm", "aws_cloudwatch_event_rule", "aws_cloudwatch_log_metric_filter",
    "aws_main_route_table_association", "aws_egress_only_internet_gateway", "aws_s3_bucket_metric",
    "aws_cloudwatch_dashboard", "aws_cloudwatch_log_stream", "aws_elasticache_subnet_group", "aws_redshift_subnet_group",
    "aws_autoscaling_policy", "aws_autoscaling_schedule", "aws_appautoscaling_policy", "aws_appautoscaling_scheduled_action",
    "aws_budgets_budget", "aws_resourcegroups_group", "aws_secretsmanager_secret_version",
})
_SECRET = "aws_secretsmanager_secret"
SECRET_TYPES = frozenset({"aws_secretsmanager_secret_version"})
# A new one of these changes how the other keeps what it holds: the setting that names it, and its type.
_PART_OF = {LIFECYCLE: ("bucket", "aws_s3_bucket"), "aws_s3_bucket_versioning": ("bucket", "aws_s3_bucket"),
            "aws_s3_bucket_logging": ("bucket", "aws_s3_bucket"),
            "aws_secretsmanager_secret_version": ("secret_id", _SECRET)}
# A new one acts on something that can exist already, such as servers or a network.
_ACTS_ON_OTHERS = frozenset({
    "aws_autoscaling_policy", "aws_autoscaling_schedule", "aws_appautoscaling_policy", "aws_appautoscaling_scheduled_action",
    "aws_main_route_table_association", "aws_s3_bucket_intelligent_tiering_configuration"})
TRACKED_SETTINGS = "blastradius_settings"   # in a reduced plan: the digest in place of the settings
_HARMLESS = frozenset({"tags", "tags_all", "timeouts", "description", "read_capacity", "write_capacity", "billing_mode"})
_WHOLE_ID = re.compile(r"\$\{(\w+\.[\w-]+)\.(?:id|bucket|arn)\}")
_RESOURCE = re.compile(r"aws_\w+\.")   # the ID of random_uuid is a value, not a name
_OWN = "own "
_OPEN = "outside the files "
_IMPORTED = "imported "   # new here, but it exists in AWS
# What decides which bucket or key an ID stands for.
_NAMING = ("bucket", "bucket_prefix", "name", "name_prefix", "count", "for_each", "provider")


def settings_digest(values: Mapping[str, Any], blocks: Mapping[str, Block] | None = None) -> str:
    kept = {name: value for name, value in values.items() if name not in _HARMLESS}
    return value_digest(kept, blocks or {})


def file_digest(resource_type: str, name: str, body: object, blocks: Mapping[str, Block], managed: Container[str]) -> str:
    values = {k: v for k, v in body.items() if k not in _HARMLESS} if isinstance(body, dict) else {}
    setting, parent = _PART_OF.get(resource_type, ("", ""))
    match = _WHOLE_ID.fullmatch(str(values.get(setting)))
    own = match is not None and match[1].startswith(parent + ".") and match[1] in managed
    behind, outside = _behind(f"{resource_type}.{name}", blocks)
    imported = any(block.type == "import" and re.search(rf"(?<![\w.-]){re.escape(f'{resource_type}.{name}')}(?![\w-])", json.dumps(block.body, default=str)) for block in blocks.values())
    return (_OWN if own else "") + (_OPEN if outside else "") + (_IMPORTED if imported else "") + value_digest(
        [values, behind], {})


def _behind(address: str, blocks: Mapping[str, Block]) -> tuple[list[Any], bool]:
    """Every block that this one depends on, over any number of steps.

    Also whether any part comes from outside the Terraform files, where a change is not seen. The value of a
    variable can too, but one that is the same on both sides here is set in the same way for both.
    """
    seen: dict[str, Any] = {}
    outside, pending = address not in blocks, [address]
    while pending:
        name = pending.pop()
        block = blocks.get(name)
        if name in seen or block is None:
            continue
        outside |= block.outside or block.everything or block.duplicate
        body = block.body
        if name == address:
            seen[name] = None
        elif block.kind == "variable" and isinstance(body, dict):
            seen[name] = [body.get("default"), dict(block.overrides)]
        else:
            seen[name] = block.fingerprint
        text = json.dumps(body, sort_keys=True, default=str)
        # With an ID, it matters which bucket or key it is, not what is set there.
        for other in block.references:
            target = blocks.get(other)
            if _RESOURCE.match(other) and target is not None and isinstance(target.body, dict):
                naming = {key: target.body.get(key) for key in _NAMING}
                seen[f"name of {other}"] = value_digest(naming, blocks)
                written = json.dumps(naming, default=str)
                pending.extend(part for part in target.references if part in written)
        pending.extend(other for other in block.references if not _RESOURCE.match(other) or re.search(
            rf"(?<![\w.-]){re.escape(other)}(?![\w-])(?!(?:\[[^\]]*\])?\.(?:id|arn|bucket)\b)", text)
            or not re.search(rf"(?<![\w.-]){re.escape(other)}(?![\w-])", text))
    seen.pop(address, None)
    return sorted(seen.items()), outside


def plan_digests(entries: Iterable[Mapping[str, Any]], changes: Iterable[Mapping[str, Any]], phase: str,
                 configuration: PlanReferences) -> dict[str, str]:
    """Digest of each tracked resource on one side of a plan; one that cannot be compared differs from the other side."""
    actions = {str(change.get("address")): (change.get("change") or {}).get("actions") or [] for change in changes}
    imported = {str(change.get("address")) for change in changes if (change.get("change") or {}).get("importing")
                or "update" in actions[str(change.get("address"))]}
    managed = [entry for entry in entries if entry.get("mode", "managed") == "managed"]
    names = {(kind, (entry.get("values") or {}).get(name)) for entry in managed for kind, name in (
        ("aws_s3_bucket", "bucket"), (_SECRET, "id"), (_SECRET, "arn")) if entry.get("type") == kind}
    found = {}
    for entry in managed:
        kind, address, values = str(entry.get("type")), str(entry.get("address")), entry.get("values")
        if kind not in TRACKED_TYPES:
            continue
        done = actions.get(address, [])
        setting, parent = _PART_OF.get(kind, ("", ""))
        values = values if isinstance(values, dict) else {}
        if values.get(setting) is None:   # not known yet: the configuration says which bucket or secret it is
            named = configuration.expressions(address).get(setting) if parent else None
            references = named.get("references") if isinstance(named, dict) else None
            own = bool(references) and configuration.targets(address, references or [], (parent,)) is not None
        else:
            own = (parent, values[setting]) in names
        if kind in SECRET_TYPES:   # not even a digest of a secret leaves a plan
            digest = "untouched" if done == ["no-op"] else f"not comparable ({phase})"
        elif {"create", "delete"} <= set(done) or not values:
            digest = f"not comparable ({phase})"
        else:
            reduced = values.get(TRACKED_SETTINGS)
            digest = reduced if isinstance(reduced, str) else settings_digest(values)
        found[address] = (_OWN if own else "") + (_IMPORTED if address in imported else "") + digest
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
                     renamed: Mapping[str, str], kept_types: Container[str]) -> list[str]:
    """Addresses of tracked resources that change or go. `types` names the type of each address,
    and `kept_types` holds the types of what stays."""
    now = {renamed.get(address, address): digest for address, digest in before.items()}
    # A removed table or stream is reported on its own.
    found = {address for address, digest in now.items() if after.get(address) != digest
             and (address in after or types.get(address) not in ("aws_dynamodb_table", "aws_kinesis_stream"))}
    found |= {address for address, digest in after.items() if address in now and _OPEN in digest}
    found |= {address for address, digest in after.items() if address not in now and types.get(address) in _PART_OF
              and (_PART_OF[types[address]][1] in kept_types or not digest.startswith(_OWN))}
    found |= {address for address, digest in after.items() if address not in now and (
        types.get(address) in _ACTS_ON_OTHERS or _IMPORTED in digest)}
    return sorted(found)
