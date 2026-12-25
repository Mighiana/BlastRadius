"""Settings that cannot change what is reachable, and plans that change nothing else.

A project often has parts that this tool does not read, such as a load balancer. They ask
for review, because the change could have made them reachable. That is impossible when every
single change is on the list below: a longer timeout opens no door. The question is never
what an unread part is connected to, only what the change does. Everything that is not
listed, such as a new or removed resource, needs review as before.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Iterator, Mapping

from blastradius.security.rules import SENSITIVE_TAG_KEYS

# Sizes, times and numbers. Not listed on purpose: what is kept as a backup, protection
# against deletion, program code, environment values, schedules and network settings.
HARMLESS_SETTINGS: Mapping[str, frozenset[str]] = {
    "aws_sqs_queue": frozenset({"delay_seconds", "visibility_timeout_seconds", "message_retention_seconds",
                                "receive_wait_time_seconds", "max_message_size"}),
    "aws_cloudwatch_log_group": frozenset({"retention_in_days"}),
    "aws_cloudwatch_metric_alarm": frozenset({"threshold", "period", "evaluation_periods", "datapoints_to_alarm",
                                              "alarm_description"}),
    "aws_lambda_function": frozenset({"memory_size", "timeout"}),
    "aws_lambda_event_source_mapping": frozenset({"batch_size", "maximum_batching_window_in_seconds"}),
    "aws_instance": frozenset({"instance_type"}),
    "aws_ebs_volume": frozenset({"size", "iops", "throughput"}),
    "aws_db_instance": frozenset({"instance_class", "allocated_storage", "max_allocated_storage", "iops",
                                  "backup_window", "maintenance_window"}),
    "aws_rds_cluster": frozenset({"preferred_backup_window", "preferred_maintenance_window"}),
    "aws_rds_cluster_instance": frozenset({"instance_class", "preferred_maintenance_window"}),
    "aws_dynamodb_table": frozenset({"read_capacity", "write_capacity"}),
    "aws_elasticache_cluster": frozenset({"node_type", "maintenance_window", "snapshot_window"}),
    "aws_elasticache_replication_group": frozenset({"node_type", "maintenance_window", "snapshot_window"}),
    "aws_lb": frozenset({"idle_timeout"}),
    "aws_lb_target_group": frozenset({"deregistration_delay", "slow_start"}),
    "aws_ecs_service": frozenset({"deployment_maximum_percent", "health_check_grace_period_seconds"}),
    "aws_autoscaling_group": frozenset({"default_cooldown", "health_check_grace_period"}),
    "aws_cloudfront_distribution": frozenset({"comment", "price_class"}),
}
# How many of something run. From or to zero starts or stops it, so both numbers must be above zero.
COUNTS: Mapping[str, frozenset[str]] = {
    "aws_ecs_service": frozenset({"desired_count"}),
    "aws_autoscaling_group": frozenset({"min_size", "max_size", "desired_capacity"}),
    "aws_appautoscaling_target": frozenset({"min_capacity", "max_capacity"}),
}
# `description` is free text on these types. A security group is not listed: Terraform
# replaces the group when its description changes.
DESCRIPTION_TYPES = frozenset({"aws_iam_role", "aws_kms_key", "aws_lambda_function"})
TAG_ATTRIBUTES = ("tags", "tags_all")

HARMLESS_CHANGE = "blastradius_harmless_change"   # in a reduced plan, which does not hold the settings themselves
# Set by AWS on every update, and not known before.
_STAMPS = {"aws_lambda_function": frozenset({"last_modified"})}
_PLAIN_KEY = re.compile(r"[A-Za-z0-9 _-]+")
# A setting or a text that selects by tag. Not `staging` or `etag`.
_READS_TAGS = re.compile(r"(?<![a-z])tag|Tag|TAG|(?i:(?:resource|request|principal|object)tag)")

_ENCODED = re.compile(r"[A-Za-z0-9+/\s]{16,}={0,2}\s*")
START_SCRIPTS = frozenset({"user_data", "user_data_base64"})
# These hold the word, but do not select anything by the tags of a resource.
_ONLY_COPIES = frozenset({"copy_tags_to_snapshot", "propagate_tags", "image_tag_mutability"})


def harmless_setting(kind: str, name: str, old: Any, new: Any) -> bool:
    """Whether this setting of this type can go from `old` to `new` without any effect on reachability."""
    if name in COUNTS.get(kind, ()):
        return all(isinstance(n, int) and not isinstance(n, bool) and n > 0 for n in (old, new))
    return name in HARMLESS_SETTINGS.get(kind, ()) or name == "description" and kind in DESCRIPTION_TYPES


def _sensitive_key(key: str) -> bool:
    name = key.strip().lower()
    # AWS Systems Manager chooses the servers to update by the tag "Patch Group".
    return (name in SENSITIVE_TAG_KEYS or name == "sensitivity" or "dataclass" in name
            or re.sub(r"[ _-]", "", name) == "patchgroup")


def neutral_tags(before: Mapping[str, Any], after: Mapping[str, Any]) -> bool:
    """No changed key can carry meaning for this tool or for AWS."""
    changed = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    # Keys such as `kubernetes.io/cluster/x` or `aws:...` are read by controllers and services.
    return all(_PLAIN_KEY.fullmatch(key) and not _sensitive_key(key) for key in changed)


def harmless_change(data: Mapping[str, Any]) -> bool:
    """Whether a plan changes nothing but listed settings and plain tags. Every doubt answers no."""
    told = data.get(HARMLESS_CHANGE)
    reduced = isinstance(told, bool)
    if told is False:
        return False
    # Terraform before 1.8 does not say whether the plan covers the whole change.
    if (data.get("complete") is not True or data.get("errored") or data.get("deferred_changes")
            or data.get("action_invocations") or data.get("deferred_action_invocations")
            or not data.get("prior_state") or not data.get("planned_values")):
        return False
    outputs = data.get("output_changes") or {}
    if not isinstance(outputs, dict) or any(
            not isinstance(output, dict) or output.get("actions") != ["no-op"] for output in outputs.values()):
        return False
    entries = data.get("resource_changes") or []
    # Terraform names the provider of every resource. A plan that was reduced by an earlier version
    # does not have it, and does not show which settings were left out.
    if not reduced and not all(entry.get("provider_name") for entry in entries):
        return False
    changed = retagged = False
    for entry in entries:
        change = entry.get("change") or {}
        if (entry.get("mode", "managed") != "managed" or entry.get("previous_address") or entry.get("deposed")
                or change.get("importing")):
            return False
        before, after = change.get("before"), change.get("after")
        if change.get("actions") == ["no-op"]:
            if before != after or _marked(change.get("after_unknown")):
                return False
            continue
        if change.get("actions") != ["update"] or not isinstance(before, dict) or not isinstance(after, dict):
            return False
        names = _harmless_update(str(entry.get("type")), change, before, after)
        # A reduced plan leaves settings out. The full plan was looked at when it was made.
        if names is None or not names and not reduced:
            return False
        changed = True
        retagged |= bool(names & set(TAG_ATTRIBUTES))
    if not changed:
        return False   # nothing changed: this is an analysis of one configuration, and its gaps stand
    if not reduced and not _managed((data["prior_state"].get("values") or {}).get("root_module")) <= {
            str(entry.get("address")) for entry in entries}:
        return False   # a resource whose plan is not shown
    return not retagged or not _selects_by_tag(data, entries)


def _harmless_update(kind: str, change: Mapping[str, Any], before: Mapping[str, Any],
                     after: Mapping[str, Any]) -> set[str] | None:
    """The settings that change, or None when one of them is not harmless."""
    if (change.get("before_sensitive") or {}) != (change.get("after_sensitive") or {}):
        return None
    unknown = change.get("after_unknown") or {}
    if not isinstance(unknown, dict):
        return None
    stamps = _STAMPS.get(kind, frozenset())
    if any(_marked(mask) and name not in stamps for name, mask in unknown.items()):
        return None
    names = set()
    for name in before.keys() | after.keys():
        old, new = before.get(name), after.get(name)
        if old == new and type(old) is type(new) or name in stamps and _marked(unknown.get(name)):
            continue
        if name in TAG_ATTRIBUTES:
            if not all(isinstance(value, dict) for value in (old or {}, new or {})) or not neutral_tags(old or {}, new or {}):
                return None
        elif not harmless_setting(kind, name, old, new):
            return None
        names.add(name)
    return names


def _marked(value: Any) -> bool:
    if isinstance(value, dict):
        return any(map(_marked, value.values()))
    if isinstance(value, list):
        return any(map(_marked, value))
    return value is True


def _managed(module: Any) -> set[str]:
    found = set()
    pending = [module or {}]
    while pending:
        current = pending.pop()
        found |= {str(r.get("address")) for r in current.get("resources") or [] if r.get("mode", "managed") == "managed"}
        pending.extend(current.get("child_modules") or [])
    return found


def _selects_by_tag(data: Mapping[str, Any], entries: list[Mapping[str, Any]]) -> bool:
    """Whether a policy, a selector or a lookup in this plan depends on tags."""
    for entry in entries:
        for side in ("before", "after"):
            values = (entry.get("change") or {}).get(side)
            if isinstance(values, dict) and _reads_tags({k: v for k, v in values.items() if k not in TAG_ATTRIBUTES}):
                return True
    return any(_reads_tags(r) for r in _lookups((data.get("configuration") or {}).get("root_module")))


def _lookups(module: Any) -> Iterator[Any]:
    """The settings of data sources, in every module."""
    if not isinstance(module, dict):
        return
    for resource in module.get("resources") or []:
        if resource.get("mode") == "data":
            yield resource.get("expressions")
    for call in (module.get("module_calls") or {}).values():
        yield from _lookups((call or {}).get("module"))


def _reads_tags(value: Any) -> bool:
    if isinstance(value, dict):
        return any(key not in _ONLY_COPIES and (key, item) != ("instance_metadata_tags", "disabled")
                   and item not in (None, "", [], {}, False)
                   and (_READS_TAGS.search(str(key)) or _reads_tags(item) or key in START_SCRIPTS and not readable(item))
                   for key, item in value.items())
    if isinstance(value, list):
        return any(map(_reads_tags, value))
    return isinstance(value, str) and any(_READS_TAGS.search(text) for text in (value, decoded(value)))


def decoded(text: str) -> str:
    """The text behind base64, or nothing."""
    if not _ENCODED.fullmatch(text):
        return ""
    try:
        return base64.b64decode("".join(text.split()), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return ""


def readable(script: Any) -> bool:
    """Whether a start script can be read. A plan can hold only its hash, and it can be compressed."""
    return isinstance(script, str) and (bool(decoded(script)) or not re.fullmatch(r"[0-9a-f]{40}", script)
                                        and not _ENCODED.fullmatch(script))
