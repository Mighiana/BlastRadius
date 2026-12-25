"""Types that open nothing, but whose settings are not evaluated: only a new or untouched one is quiet.

A change can lose data, switch off encryption or stop logs. Which setting does so is not
listed here, because such a list is never complete. Any difference needs review, except in
the settings of `_HARMLESS`.
"""

from __future__ import annotations

import re
from typing import Any, Container, Iterable, Mapping

from blastradius.parser.blocks import Block, value_digest

LIFECYCLE = "aws_s3_bucket_lifecycle_configuration"
TRACKED_TYPES = frozenset({
    LIFECYCLE, "aws_s3_bucket_versioning", "aws_s3_bucket_logging", "aws_s3_bucket_intelligent_tiering_configuration",
    "aws_dynamodb_table", "aws_kinesis_stream", "aws_ecs_cluster",
    "aws_rds_cluster_parameter_group", "aws_elasticache_parameter_group",
    "aws_cloudwatch_composite_alarm", "aws_cloudwatch_event_rule", "aws_cloudwatch_log_metric_filter",
    "aws_main_route_table_association", "aws_egress_only_internet_gateway", "aws_s3_bucket_metric",
    "aws_cloudwatch_dashboard", "aws_cloudwatch_log_stream", "aws_elasticache_subnet_group", "aws_redshift_subnet_group",
    "aws_autoscaling_policy", "aws_autoscaling_schedule", "aws_appautoscaling_policy", "aws_appautoscaling_scheduled_action",
    "aws_budgets_budget", "aws_resourcegroups_group",
})
# A new one acts on something that can exist already, such as servers or a network.
_ACTS_ON_OTHERS = frozenset({
    "aws_autoscaling_policy", "aws_autoscaling_schedule", "aws_appautoscaling_policy", "aws_appautoscaling_scheduled_action",
    "aws_main_route_table_association", "aws_s3_bucket_intelligent_tiering_configuration"})
TRACKED_SETTINGS = "blastradius_settings"   # in a reduced plan: the digest in place of the settings
_HARMLESS = frozenset({"tags", "tags_all", "timeouts", "description", "read_capacity", "write_capacity", "billing_mode"})
_OWN_BUCKET = re.compile(r"\$\{(aws_s3_bucket\.[\w-]+)\.(?:id|bucket)\}")
_OWN = "own bucket "


def settings_digest(values: Mapping[str, Any], blocks: Mapping[str, Block] | None = None) -> str:
    return value_digest({name: value for name, value in values.items() if name not in _HARMLESS}, blocks or {})


def file_digest(resource_type: str, body: object, blocks: Mapping[str, Block], managed: Container[str]) -> str:
    values = body if isinstance(body, dict) else {}
    bucket = _OWN_BUCKET.fullmatch(str(values.get("bucket")))
    own = resource_type == LIFECYCLE and bucket is not None and bucket[1] in managed
    return (_OWN if own else "") + settings_digest(values, blocks)


def plan_digests(entries: Iterable[Mapping[str, Any]], changes: Iterable[Mapping[str, Any]], phase: str) -> dict[str, str]:
    """Digest of each tracked resource on one side of a plan; one that cannot be compared differs from the other side."""
    again = {str(change.get("address")) for change in changes
             if {"create", "delete"} <= set((change.get("change") or {}).get("actions") or [])}
    managed = [entry for entry in entries if entry.get("mode", "managed") == "managed"]
    buckets = {(entry.get("values") or {}).get("bucket") for entry in managed if entry.get("type") == "aws_s3_bucket"}
    found = {}
    for entry in managed:
        address, values = str(entry.get("address")), entry.get("values")
        if entry.get("type") not in TRACKED_TYPES:
            continue
        if address in again or not values or not isinstance(values, dict):
            found[address] = f"not comparable ({phase})"
            continue
        reduced = values.get(TRACKED_SETTINGS)
        # The name of a bucket is unknown in a plan only when the plan makes that bucket.
        own = entry["type"] == LIFECYCLE and (values.get("bucket") is None or values["bucket"] in buckets)
        found[address] = (_OWN if own else "") + (reduced if isinstance(reduced, str) else settings_digest(values))
    return found


def changed_settings(before: Mapping[str, str], after: Mapping[str, str], types: Mapping[str, str],
                     renamed: Mapping[str, str], keeps_a_bucket: bool) -> list[str]:
    """Addresses of tracked resources that change or go. `types` names the type of each address."""
    now = {renamed.get(address, address): digest for address, digest in before.items()}
    # A removed table or stream is reported on its own.
    found = {address for address, digest in now.items() if after.get(address) != digest
             and (address in after or types.get(address) not in ("aws_dynamodb_table", "aws_kinesis_stream"))}
    # A new rule can delete what is in a bucket that exists.
    found |= {address for address, digest in after.items() if address not in now and types.get(address) == LIFECYCLE
              and (keeps_a_bucket or not digest.startswith(_OWN))}
    found |= {address for address in after if address not in now and types.get(address) in _ACTS_ON_OTHERS}
    return sorted(found)
