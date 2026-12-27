"""Settings that cannot change what is reachable, and plans that change nothing else.

A project often has parts that this tool does not read, such as a load balancer. They ask
for review, because the change could have made them reachable. That is impossible when every
single change is on the list below: a longer timeout opens no door. The question is never
what an unread part is connected to, only what the change does. The same holds for a new
resource that is empty and gives nobody access, such as a private bucket: whoever may reach
it finds nothing. Everything that is not listed needs review as before.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Iterable, Iterator, Mapping

from blastradius.parser.plan_addresses import parse_address
from blastradius.parser.provider_tags import marks_data
from blastradius.parser.protection import SETTINGS, equal_setting, keeps_more, number, renamed_rules, weaker
from blastradius.parser.tracked import TRACKED_SETTINGS

# Sizes, times and numbers. Not listed on purpose: what is kept as a backup, protection
# against deletion, program code, environment values and network settings. For schedules see `not_less_often`.
HARMLESS_SETTINGS: Mapping[str, frozenset[str]] = {
    "aws_sqs_queue": frozenset({"delay_seconds", "visibility_timeout_seconds", "message_retention_seconds",
                                "receive_wait_time_seconds", "max_message_size"}),
    "aws_cloudwatch_log_group": frozenset({"retention_in_days"}),
    "aws_sns_topic": frozenset({"display_name"}),
    "aws_budgets_budget": frozenset({"limit_amount"}),   # but not who gets the messages
    "aws_cloudwatch_metric_alarm": frozenset({"threshold", "period", "evaluation_periods", "datapoints_to_alarm",
                                              "alarm_description"}),
    "aws_lambda_function": frozenset({"memory_size", "timeout", "architectures"}),
    "aws_lambda_event_source_mapping": frozenset({"batch_size", "maximum_batching_window_in_seconds"}),
    "aws_instance": frozenset({"instance_type"}),
    "aws_launch_template": frozenset({"instance_type"}),
    "aws_launch_configuration": frozenset({"instance_type"}),
    "aws_route53_record": frozenset({"ttl"}),
    "aws_ebs_volume": frozenset({"size", "type", "iops", "throughput"}),
    "aws_db_instance": frozenset({"instance_class", "allocated_storage", "max_allocated_storage", "iops", "storage_type", "storage_throughput",
                                  "backup_window", "maintenance_window"}),
    "aws_rds_cluster": frozenset({"preferred_backup_window", "preferred_maintenance_window"}),
    "aws_rds_cluster_instance": frozenset({"instance_class", "preferred_maintenance_window"}),
    "aws_dynamodb_table": frozenset({"read_capacity", "write_capacity"}),
    "aws_elasticache_cluster": frozenset({"node_type", "maintenance_window", "snapshot_window"}),
    "aws_elasticache_replication_group": frozenset({"node_type", "maintenance_window", "snapshot_window"}),
    "aws_lb": frozenset({"idle_timeout"}),
    "aws_lb_target_group": frozenset({"deregistration_delay", "slow_start", "health_check"}),
    "aws_ecs_task_definition": frozenset({"cpu", "memory"}),
    "aws_ecs_service": frozenset({"deployment_maximum_percent", "health_check_grace_period_seconds"}),
    "aws_autoscaling_group": frozenset({"default_cooldown", "health_check_grace_period"}),
    "aws_cloudfront_distribution": frozenset({"comment", "price_class"}),
    "aws_kinesis_stream": frozenset({"shard_count"}),
    # Which page a website shows first or for an error.
    "aws_s3_bucket_website_configuration": frozenset({"index_document", "error_document"}),
}
# Outgoing traffic lets nobody in. Where servers may connect to is not judged (docs/coverage.md).
OUTGOING: Mapping[str, frozenset[str]] = {
    "aws_security_group": frozenset({"egress"}),
    "aws_vpc_security_group_egress_rule": frozenset({
        "cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "ip_protocol", "prefix_list_id",
        "referenced_security_group_id", "description"}),
}
# How many of something run. From or to zero starts or stops it, so both numbers must be above zero.
COUNTS: Mapping[str, frozenset[str]] = {
    "aws_ecs_service": frozenset({"desired_count"}),
    "aws_autoscaling_group": frozenset({"min_size", "max_size", "desired_capacity"}),
    "aws_appautoscaling_target": frozenset({"min_capacity", "max_capacity"}),
}
# Settings that a new resource may have. One that gives access or takes over existing data is
# not listed, so a new resource that uses it needs review.
ALARM = "aws_cloudwatch_metric_alarm"
NEW_RESOURCES: Mapping[str, frozenset[str]] = {
    "aws_s3_bucket": frozenset({"bucket", "bucket_prefix", "force_destroy", "tags"}),
    "aws_s3_bucket_public_access_block": frozenset({
        "bucket", "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"}),
    "aws_s3_account_public_access_block": frozenset({
        "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"}),
    "aws_s3_bucket_versioning": frozenset({"bucket", "versioning_configuration"}),
    # Signs requests only for a distribution that names it, and none does yet.
    "aws_cloudfront_origin_access_control": frozenset({
        "name", "description", "origin_access_control_origin_type", "signing_behavior", "signing_protocol"}),
    "aws_s3_bucket_server_side_encryption_configuration": frozenset({"bucket", "rule"}),
    "aws_sqs_queue": HARMLESS_SETTINGS["aws_sqs_queue"] | {
        "name", "name_prefix", "fifo_queue", "content_based_deduplication", "sqs_managed_sse_enabled", "kms_master_key_id", "tags"},
    "aws_sns_topic": frozenset({"name", "name_prefix", "display_name", "fifo_topic", "content_based_deduplication",
                                "kms_master_key_id", "tags"}),
    "aws_dynamodb_table": frozenset({"name", "billing_mode", "hash_key", "range_key", "attribute", "read_capacity",
                                     "write_capacity", "point_in_time_recovery", "server_side_encryption", "ttl", "tags"}),
    "aws_cloudwatch_log_group": frozenset({"name", "name_prefix", "retention_in_days", "kms_key_id", "tags"}),
    "aws_shield_protection": frozenset({"name", "resource_arn", "tags"}),   # against floods of traffic
    # An empty zone answers nothing until a record sends a name to it. Not one inside a network.
    "aws_route53_zone": frozenset({"name", "comment", "force_destroy", "delegation_set_id", "tags"}),
    "aws_iam_group": frozenset({"name", "path"}),   # nobody is in it, and it allows nothing
    ALARM: frozenset({
        "alarm_name", "alarm_description", "comparison_operator", "evaluation_periods", "datapoints_to_alarm", "metric_name",
        "namespace", "period", "statistic", "extended_statistic", "threshold", "unit", "dimensions", "treat_missing_data",
        "metric_query", "threshold_metric_id",
        "alarm_actions", "ok_actions", "insufficient_data_actions", "actions_enabled", "tags"}),
    **dict.fromkeys(("random_id", "random_string", "random_pet", "random_integer"), frozenset({
        "byte_length", "prefix", "length", "special", "upper", "lower", "numeric", "number", "separator", "min", "max",
        "min_lower", "min_upper", "min_numeric", "min_special", "override_special"})),
}
# What the provider fills in itself. A plan of a new resource calls these unknown when the project does not set them.
_FILLED_IN = {
    "aws_s3_bucket": {
        "acceleration_status", "acl", "bucket_domain_name", "bucket_regional_domain_name", "cors_rule", "grant", "hosted_zone_id",
        "lifecycle_rule", "logging", "object_lock_configuration", "object_lock_enabled", "policy", "replication_configuration",
        "request_payer", "server_side_encryption_configuration", "versioning", "website", "website_domain", "website_endpoint"},
    "aws_sqs_queue": {"deduplication_scope", "fifo_throughput_limit", "kms_data_key_reuse_period_seconds", "policy",
                      "redrive_allow_policy", "redrive_policy", "url"},
    "aws_sns_topic": {"beginning_archive_time", "fifo_throughput_scope", "owner", "policy", "signature_version", "tracing_config"},
    "aws_dynamodb_table": {"stream_arn", "stream_label", "stream_view_type"},
    "aws_cloudwatch_log_group": {"log_group_class"},
    "aws_cloudfront_origin_access_control": {"etag"},
    # Without `account_id` the block is for the account of the provider; for any account it only protects more.
    "aws_s3_account_public_access_block": {"account_id"},
    ALARM: {"evaluate_low_sample_count_percentiles"},
    **dict.fromkeys(("random_id", "random_string", "random_pet", "random_integer"), {"b64_std", "b64_url", "dec", "hex", "result"}),
}
_ALWAYS_FILLED_IN = {"id", "arn", "region", "tags_all"}
_BLOCK = "aws_s3_bucket_public_access_block"
_ACCOUNT_BLOCK = "aws_s3_account_public_access_block"
_TOPIC = re.compile(r"arn:[\w-]+:sns:|\$\{aws_sns_topic\.[\w-]+\.arn\}\Z")
# `description` is free text on these types. A security group is not listed: Terraform
# replaces the group when its description changes. The description of one rule changes in place.
DESCRIPTION_TYPES = frozenset({"aws_iam_role", "aws_kms_key", "aws_lambda_function", "aws_security_group_rule",
                               "aws_vpc_security_group_ingress_rule", "aws_cloudwatch_event_rule",
                               "aws_secretsmanager_secret", "aws_ssm_parameter",
                               "aws_elasticache_replication_group", "aws_scheduler_schedule",
                               "aws_api_gateway_rest_api", "aws_apigatewayv2_api"})
TAG_ATTRIBUTES = ("tags", "tags_all")

TAGS_CHANGE = "blastradius_tags_change"
HARMLESS_CHANGE = "blastradius_harmless_change"   # in a reduced plan, which does not hold the settings themselves
# Set by AWS on every update, and not known before.
_STAMPS = {"aws_lambda_function": frozenset({"last_modified"})}
# Policies by AWS that say nothing about tags, read in the AWS managed policy reference in December 2026.
POLICIES_WITHOUT_TAGS = frozenset(f"arn:aws:iam::aws:policy/{name}" for name in (
    "AmazonSSMManagedInstanceCore", "CloudWatchAgentServerPolicy", "AmazonEC2ContainerRegistryReadOnly", "AmazonS3ReadOnlyAccess",
    "AmazonEKSWorkerNodePolicy", "AmazonEKS_CNI_Policy", "service-role/AWSLambdaBasicExecutionRole",
    "service-role/AWSLambdaVPCAccessExecutionRole", "service-role/AmazonECSTaskExecutionRolePolicy"))
_PLAIN_KEY = re.compile(r"[A-Za-z0-9 _-]+")
# A setting or a text that selects by tag. Not `staging` or `etag`.
_READS_TAGS = re.compile(r"(?<![a-z])tag|Tag|TAG|(?i:(?:resource|request|principal|object)tag)")

_ENCODED = re.compile(r"[A-Za-z0-9+/\s]{16,}={0,2}\s*")
START_SCRIPTS = frozenset({"user_data", "user_data_base64"})
# These hold the word, but do not select anything by the tags of a resource.
ONLY_COPIES = frozenset({"copy_tags_to_snapshot", "propagate_tags", "image_tag_mutability"})


# Older names of the load balancer types. The AWS provider treats them as the same resources.
LB_ALIASES: Mapping[str, str] = {f"aws_alb{rest}": f"aws_lb{rest}" for rest in (
    "", "_listener", "_listener_rule", "_listener_certificate", "_target_group", "_target_group_attachment")}


SCHEDULES = frozenset({("aws_cloudwatch_event_rule", "schedule_expression"), ("aws_scheduler_schedule", "schedule_expression")})
_RATE = re.compile(r"rate\((\d{1,6}) (minute|hour|day)s?\)")
_CRON = re.compile(r"cron\((\d{1,2}) (\d{1,2}) ([^()]+)\)")
_MINUTES = {"minute": 1, "hour": 60, "day": 1440}


def not_less_often(kind: str, old: Any, new: Any) -> bool:
    """Whether a job runs as often as before or more often: a shorter `rate`, or the same days at another time.

    The second only for a rule of EventBridge, which counts in UTC. A schedule can have a time zone, and an
    hour that does not exist on the day when the clocks change.
    """
    if not isinstance(old, str) or not isinstance(new, str):
        return False
    was, now = _RATE.fullmatch(old), _RATE.fullmatch(new)
    if was and now:
        return 0 < int(now[1]) * _MINUTES[now[2]] <= int(was[1]) * _MINUTES[was[2]]
    was, now = _CRON.fullmatch(old), _CRON.fullmatch(new)
    return bool(was and now) and kind == "aws_cloudwatch_event_rule" and was[3] == now[3] and all(int(t[1]) < 60 and int(t[2]) < 24 for t in (was, now))   # type: ignore[index]


_DISK = ("volume_size", "volume_type", "iops", "throughput")


def _larger_disk(old: Any, new: Any) -> bool:
    """The disks of a search domain or the first disk of a server grow or get another type, and nothing else in the block changes."""
    sides = [side[0] if isinstance(side, list) and len(side) == 1 and isinstance(side[0], dict) else None for side in (old, new)]
    if None in sides:
        return False
    sizes = [number(side.get("volume_size")) for side in sides]   # type: ignore[union-attr]
    rest = [{key: value for key, value in side.items() if key not in _DISK}   # type: ignore[union-attr]
            for side in sides]
    return sides[0] != sides[1] and rest[0] == rest[1] and (sides[0].get("volume_size") == sides[1].get("volume_size")   # type: ignore[union-attr]
                                    or all(type(size) is int for size in sizes) and 0 < sizes[0] < sizes[1])


def harmless_setting(kind: str, name: str, old: Any, new: Any) -> bool:
    """Whether this setting of this type can go from `old` to `new` without any effect on reachability."""
    kind = LB_ALIASES.get(kind, kind)
    if old != new and (equal_setting(kind, name, old, new) or renamed_rules(kind, name, old, new)):
        return True
    if name in OUTGOING.get(kind, ()) or only_described(kind, name, old, new):
        return True
    if name == "timeouts" and kind.startswith("aws_"):   # how long Terraform waits; AWS never gets it
        return True
    if kind in ("aws_db_instance", "aws_rds_cluster") and name == "backup_retention_period":
        old, new = map(number, (old, new))
        return type(old) is int and old > 0 and type(new) is int and old != new and keeps_more(SETTINGS["aws_db_instance"][name], old, new)
    if kind in ("aws_db_instance", "aws_rds_cluster") and name == "deletion_protection":
        return keeps_more(SETTINGS["aws_db_instance"][name], old, new)
    if (kind, name) in SCHEDULES:
        return not_less_often(kind, *(side.strip('"') if isinstance(side, str) else side for side in (old, new)))
    if kind in ("aws_opensearch_domain", "aws_elasticsearch_domain") and name == "ebs_options" or (
            kind == "aws_instance" and name == "root_block_device"):
        return _larger_disk(old, new)
    if kind == "aws_lb" and name == "enable_deletion_protection":
        return new is True
    if kind in _STRONGER and name in _STRONGER[kind]:
        return not weaker(kind, {name: old}, {name: new}) and _only_protection(kind, name, old, new)
    if kind == "aws_dynamodb_table" and name == "billing_mode":
        return all(value in ("PROVISIONED", "PAY_PER_REQUEST") for value in (old, new))
    if kind == "aws_cloudfront_distribution" and name in ("default_cache_behavior", "ordered_cache_behavior"):
        return _behaviors(old, new)
    if (kind, name) in _TIGHTER:
        return _TIGHTER[kind, name](old, new)
    if name in COUNTS.get(kind, ()):
        return all(isinstance(n, int) and not isinstance(n, bool) and n > 0 for n in map(number, (old, new)))
    return name in HARMLESS_SETTINGS.get(kind, ()) or name == "description" and kind in DESCRIPTION_TYPES


def only_described(kind: str, name: str, old: Any, new: Any) -> bool:
    """Whether only the descriptions of the same incoming rules differ."""
    if (kind, name) != ("aws_security_group", "ingress") or not all(
            isinstance(side, list) and all(isinstance(rule, dict) for rule in side) for side in (old, new)):
        return False
    was, now = (sorted(json.dumps({key: value for key, value in rule.items() if key != "description"}, sort_keys=True, default=str)
                       for rule in side) for side in (old, new))
    return was == now


# Switched on in place, without a new resource.
_STRONGER = {"aws_dynamodb_table": {"point_in_time_recovery", "deletion_protection_enabled", "server_side_encryption"},
             "aws_kms_key": {"enable_key_rotation"},
             "aws_ecr_repository": {"image_scanning_configuration", "image_tag_mutability"}}


def _only_protection(kind: str, name: str, old: Any, new: Any) -> bool:
    """Whether nothing else in the same block changes, such as for how many days it can be recovered."""
    if name in SETTINGS[kind]:
        return True
    known = {path.partition(".")[2] for path in SETTINGS[kind] if path.startswith(name + ".")}
    rest = [[{key: value for key, value in item.items() if key not in known} for item in side or [] if isinstance(item, dict)]
            for side in (old, new)]
    return all(side is None or isinstance(side, list) and len(side) <= 1 for side in (old, new)) and (
        not old or not new or json.dumps(rest[0], sort_keys=True) == json.dumps(rest[1], sort_keys=True))


def _text(value: Any) -> Any:
    """A string as Terraform files and plans both give it: files keep the quotes of a literal."""
    return value[1:-1] if isinstance(value, str) and len(value) > 1 and value[0] == value[-1] == '"' else value


def _one(old: Any, new: Any) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The single block on both sides, such as `metadata_options`. A missing block is empty."""
    sides = [[] if side is None else side for side in (old, new)]
    if not all(isinstance(side, list) and len(side) <= 1 and all(isinstance(i, dict) for i in side) for side in sides):
        return None
    return sides[0][0] if sides[0] else {}, sides[1][0] if sides[1] else {}


def _only(old: Any, new: Any, name: str, stricter: Any) -> bool:
    """One block, there before and after, where only `name` changes and `stricter(was, now)` says yes."""
    found = _one(old, new)
    if found is None or not old or not new:
        return False
    left, right = found
    rest = [json.dumps({k: v for k, v in side.items() if k != name}, sort_keys=True) for side in (left, right)]
    if rest[0] != rest[1]:
        return False
    return left.get(name) != right.get(name) and bool(stricter(_text(left.get(name)), _text(right.get(name))))


def _switched_on(old: Any, new: Any) -> bool:
    return new is True and old in (False, None)


# CloudFront answers plain HTTP (allow-all), sends it on to HTTPS (redirect-to-https) or refuses it (https-only).
_VIEWER_PROTOCOLS = ("allow-all", "redirect-to-https", "https-only")
# Each security policy supports a subset of the protocols and ciphers of the one before it.
_TLS_POLICIES = ("SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016", "TLSv1.2_2018", "TLSv1.2_2019", "TLSv1.2_2021")
# CloudFront gives a key group an ID such as 1a2b3c4d-1a2b-1a2b-1a2b-1a2b3c4d5e6f.
_KEY_GROUP = re.compile(r"\$\{aws_cloudfront_key_group\.[\w-]+\.id\}|[A-Za-z0-9][A-Za-z0-9-]*")


def _later(order: tuple[str, ...]) -> Any:
    return lambda old, new: old in order and new in order and order.index(old) < order.index(new)


def _key_groups_added(old: Any, new: Any) -> bool:
    """Signed URLs or cookies become required where anyone could view before. Never one more key group."""
    return old in (None, []) and isinstance(new, list) and bool(new) and all(
        isinstance(group, str) and _KEY_GROUP.fullmatch(_text(group)) for group in new)


def _behaviors(old: Any, new: Any) -> bool:
    """Compare in order. Even moving an unchanged path can select another origin.

    Cache times may change together. A stricter viewer rule must be the only change of its behavior.
    """
    if not isinstance(old, list) or not isinstance(new, list) or not old or len(old) != len(new):
        return False
    changed = False
    for left, right in zip(old, new):
        if not isinstance(left, dict) or not isinstance(right, dict):
            return False
        keys = {key for key in left.keys() | right.keys()
                if json.dumps(left.get(key), sort_keys=True) != json.dumps(right.get(key), sort_keys=True)}
        if not keys:
            continue
        changed = True
        value, other = left.get(min(keys)), right.get(min(keys))
        # With trusted signers beside it, one more key group would be one more way in.
        if keys == {"trusted_key_groups"} and not left.get("trusted_signers") and not right.get("trusted_signers"):
            if not _key_groups_added(value, other):
                return False
        elif keys == {"viewer_protocol_policy"}:
            if not _later(_VIEWER_PROTOCOLS)(_text(value), _text(other)):
                return False
        elif not keys <= {"default_ttl", "max_ttl"} or not left.keys() >= keys or not right.keys() >= keys or any(
                type(n) is not int or n <= 0 for key in keys for n in (left[key], right[key])):
            return False
    return changed


def _geo(old: Any, new: Any) -> bool:
    """A geographic restriction that lets fewer countries in: a new one, more blocked or fewer allowed countries."""
    outer = _one(old, new)
    if outer is None or not old or not new or set(outer[0]) != {"geo_restriction"} or set(outer[1]) != {"geo_restriction"}:
        return False
    inner = _one(outer[0]["geo_restriction"], outer[1]["geo_restriction"])
    if inner is None or not inner[0] or not inner[1] or not set(inner[0]) | set(inner[1]) <= {"restriction_type", "locations"}:
        return False
    kinds = [_text(side.get("restriction_type")) for side in inner]
    places = [side.get("locations") or [] for side in inner]
    if not all(isinstance(side, list) and all(isinstance(p, str) and re.fullmatch(r"[A-Z]{2}", _text(p)) for p in side)
               for side in places):
        return False
    was, now = ({_text(p) for p in side} for side in places)
    if kinds[0] == "none":
        return kinds[1] in ("blacklist", "whitelist") and bool(now) and not was
    return kinds[0] == kinds[1] and was != now and (
        kinds[1] == "blacklist" and was < now or kinds[1] == "whitelist" and bool(now) and now < was)


_PUBLIC_ACCESS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
# In place and only ever stricter. Each is proven in the pull request that added it.
_TIGHTER: Mapping[tuple[str, str], Any] = {
    ("aws_s3_bucket_versioning", "versioning_configuration"): lambda old, new: _only(
        old, new, "status", lambda was, now: was in ("Suspended", "Disabled") and now == "Enabled"),
    ("aws_s3_bucket", "versioning"): lambda old, new: _only(old, new, "enabled", _switched_on),
    **{(kind, name): _switched_on for kind in (_BLOCK, _ACCOUNT_BLOCK)
       for name in _PUBLIC_ACCESS},
    **{(kind, "metadata_options"): lambda old, new: _only(old, new, "http_tokens", lambda was, now: was in ("optional", None)
                                                         and now == "required") for kind in ("aws_instance", "aws_launch_template")},
    ("aws_sqs_queue", "sqs_managed_sse_enabled"): lambda old, new: old is False and new is True,
    ("aws_cloudtrail", "enable_log_file_validation"): _switched_on,
    ("aws_cloudfront_distribution", "viewer_certificate"): lambda old, new: _only(
        old, new, "minimum_protocol_version", _later(_TLS_POLICIES)),
    ("aws_cloudfront_distribution", "restrictions"): _geo,
}


def harmless_new(kind: str, settings: Iterable[str], values: Mapping[str, Any], own_bucket: bool,
                 same_encryption: bool = False) -> bool:
    """Whether a new resource with these settings is empty and gives nobody access.

    `values` holds plain values. `own_bucket` says that the bucket it belongs to is new as well.
    `same_encryption` says that the bucket exists and is encrypted with S3 keys (AES256) already.
    """
    if kind not in NEW_RESOURCES or not set(settings) <= NEW_RESOURCES[kind]:
        return False
    if kind == "aws_s3_bucket_server_side_encryption_configuration" and not own_bucket:
        # It can replace the key of a bucket that exists. Writing down the encryption it has already changes nothing.
        return same_encryption and only_s3_keys(values.get("rule"))
    if kind == "aws_s3_bucket_versioning":
        # Switched on it only protects data, whichever bucket it is for.
        blocks = values.get("versioning_configuration")
        blocks = blocks if isinstance(blocks, list) else [blocks]
        return len(blocks) == 1 and isinstance(blocks[0], dict) and all(
            _text(value) == "Enabled" if name == "status" else not value for name, value in blocks[0].items()) and "status" in blocks[0]
    if kind == ALARM:
        # An alarm can stop a server or start a function. A message to a topic is fine.
        for name in ("alarm_actions", "ok_actions", "insufficient_data_actions"):
            actions = values.get(name)
            if actions is not None and not (isinstance(actions, list) and all(
                    isinstance(action, str) and _TOPIC.match(action) for action in actions)):
                return False
    # Switching all four on can only take access away, also from a bucket that exists.
    return kind not in (_BLOCK, _ACCOUNT_BLOCK) or all(values.get(name) is True for name in _PUBLIC_ACCESS)


def only_s3_keys(rule: Any) -> bool:
    """One rule of encryption with keys of S3 (AES256): no KMS key, no bucket key, nothing else."""
    rules = rule if isinstance(rule, list) else [rule]
    if len(rules) != 1 or not isinstance(rules[0], dict) or any(
            value not in (None, False, [], "") for name, value in rules[0].items() if name != "apply_server_side_encryption_by_default"):
        return False
    default = rules[0].get("apply_server_side_encryption_by_default")
    default = default if isinstance(default, list) and len(default) == 1 and isinstance(default[0], dict) else [{}]
    return _text(default[0].get("sse_algorithm")) == "AES256" and all(
        value in (None, "") for name, value in default[0].items() if name != "sse_algorithm")


def _sensitive_key(key: str) -> bool:
    # AWS Systems Manager chooses the servers to update by the tag "Patch Group".
    return marks_data(key) or re.sub(r"[ _-]", "", key.strip().lower()) == "patchgroup"


def neutral_tags(before: Mapping[str, Any], after: Mapping[str, Any]) -> bool:
    """No changed key can carry meaning for this tool or for AWS."""
    changed = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    # Keys such as `kubernetes.io/cluster/x` or `aws:...` are read by controllers and services.
    return all(_PLAIN_KEY.fullmatch(key) and not _sensitive_key(key) for key in changed)


def defers(data: Mapping[str, Any]) -> bool:
    """Whether Terraform left a part of the change for a later plan. A value in another form counts as such a part."""
    return data.get("deferred_changes") is not None and data["deferred_changes"] != []


def harmless_change(data: Mapping[str, Any]) -> bool:
    """Whether a plan changes nothing but listed settings and plain tags. Every doubt answers no."""
    told = data.get(HARMLESS_CHANGE)
    reduced = isinstance(told, bool)
    if told is False:
        return False
    # Terraform before 1.8 does not say whether the plan covers the whole change.
    if (data.get("complete") is not True or data.get("errored") or defers(data)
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
    retagged = False
    for entry in entries:
        change = entry.get("change") or {}
        if (entry.get("mode", "managed") != "managed" or entry.get("previous_address") or entry.get("deposed")
                or change.get("importing") is not None):
            return False
        before, after = change.get("before"), change.get("after")
        if change.get("actions") == ["no-op"]:
            if before != after or _marked(change.get("after_unknown")):
                return False
            continue
        if change.get("actions") == ["create"]:
            if before is not None or not isinstance(after, dict) or not _harmless_creation(data, entry, change, reduced):
                return False
            retagged |= bool(after.get("tags") or after.get("tags_all"))
            continue
        if change.get("actions") != ["update"] or not isinstance(before, dict) or not isinstance(after, dict):
            return False
        if reduced:
            before, after = ({k: v for k, v in side.items() if k != TRACKED_SETTINGS} for side in (before, after))
        names = _harmless_update(str(entry.get("type")), change, before, after)
        # A reduced plan leaves settings out, or keeps only their digest. The full plan was looked at when it was made.
        if names is None or not names and not reduced:
            return False
        retagged |= bool(names & set(TAG_ATTRIBUTES))
    if not reduced and not _managed((data["prior_state"].get("values") or {}).get("root_module")) <= {
            str(entry.get("address")) for entry in entries}:
        return False   # a resource whose plan is not shown
    return not retagged or not _selects_by_tag(data, entries)


def changes_tags(data: Mapping[str, Any]) -> bool:
    """Whether a harmless plan changes tags, or could."""
    told = data.get(TAGS_CHANGE)
    if isinstance(told, bool):
        return told   # a reduced plan does not show every setting
    for entry in data.get("resource_changes") or []:
        change = entry.get("change") or {}
        if change.get("actions") == ["no-op"]:
            continue
        before, after = change.get("before") or {}, change.get("after") or {}
        if not isinstance(before, dict) or not isinstance(after, dict) or before == after or any(
                before.get(name) != after.get(name) for name in TAG_ATTRIBUTES):
            return True
    return False


def _harmless_creation(data: Mapping[str, Any], entry: Mapping[str, Any], change: Mapping[str, Any], reduced: bool) -> bool:
    after, unknown = change.get("after"), change.get("after_unknown")
    if not isinstance(after, dict) or not isinstance(unknown, dict) or entry.get("action_reason"):
        return False
    providers = (data.get("configuration") or {}).get("provider_config") or {}
    defaults = any("default_tags" in (provider.get("expressions") or {}) for provider in providers.values())
    for name in TAG_ATTRIBUTES:
        tags = after.get(name) or {}
        # Without any tag Terraform calls the combined tags unknown.
        none = name == "tags_all" and unknown.get(name) is True and not after.get("tags") and not defaults
        if _marked(unknown.get(name)) and not none or not isinstance(tags, dict) or not neutral_tags({}, tags):
            return False
    # The configuration says which settings the project wrote, except those in a `dynamic` block. They show in the values.
    kind, written = str(entry.get("type")), _written(data, str(entry.get("address")))
    listed = NEW_RESOURCES.get(kind, frozenset()) | _ALWAYS_FILLED_IN | {TRACKED_SETTINGS}
    if any(name not in listed and value not in (None, False, "", 0) and value != [] and value != {} for name, value in after.items()):
        return False
    if any(_marked(mark) for name, mark in unknown.items() if name not in listed | _FILLED_IN.get(kind, set())):
        return False
    if written is None or any(_marked(unknown.get(name)) for name in written if name.endswith("_actions")):
        return False
    status = "versioning_configuration"
    if reduced and status not in after:
        after = {**after, status: [{"status": "Enabled"}]}   # left out; the full plan was looked at when it was made
    if reduced and kind == _ACCOUNT_BLOCK and not after.keys() & set(_PUBLIC_ACCESS):
        after = {**after, **dict.fromkeys(_PUBLIC_ACCESS, True)}   # the same
    bucket = after.get("bucket")
    # A reduced plan leaves the encryption of the bucket out. The full plan was looked at when it was made.
    same = reduced or _encrypted_with_s3_keys(data, bucket)
    return harmless_new(kind, written, after, _own_bucket(data, bucket), same)


def _encrypted_with_s3_keys(data: Mapping[str, Any], name: Any) -> bool:
    """Whether the bucket with this name stays in the plan, and AWS reported it encrypted with keys of S3 (AES256)."""
    if not isinstance(name, str) or not name:
        return False
    found = [change for entry in data.get("resource_changes") or [] for change in [entry.get("change") or {}]
             if entry.get("type") == "aws_s3_bucket" and entry.get("mode", "managed") == "managed"
             and isinstance(change.get("before"), dict) and change["before"].get("bucket") == name]
    if len(found) != 1 or found[0].get("actions") not in (["no-op"], ["update"]):
        return False
    before, after = found[0]["before"], found[0].get("after") or {}
    configured = [before.get("server_side_encryption_configuration"), after.get("server_side_encryption_configuration")]
    return all(isinstance(side, list) and len(side) == 1 and isinstance(side[0], dict) and only_s3_keys(side[0].get("rule"))
               for side in configured)


def _own_bucket(data: Mapping[str, Any], name: Any) -> bool:
    """Whether the plan creates the bucket with this name. A name that is not known yet can be any bucket."""
    return isinstance(name, str) and bool(name) and any(
        entry.get("type") == "aws_s3_bucket" and change.get("actions") == ["create"] and (change.get("after") or {}).get("bucket") == name
        for entry in data.get("resource_changes") or [] for change in [entry.get("change") or {}])


def _written(data: Mapping[str, Any], address: str) -> dict[str, Any] | None:
    """The settings that the Terraform files give to a resource. None when that is not known."""
    owner = parse_address(address)
    module: Any = (data.get("configuration") or {}).get("root_module")
    if owner is None:
        return None
    for name, _ in owner.modules:
        call = ((module or {}).get("module_calls") or {}).get(name) or {}
        module = call.get("module")
    found = [r for r in (module or {}).get("resources") or [] if r.get("address") == f"{owner.type}.{owner.name}"]
    if len(found) != 1 or found[0].get("provisioners") or not isinstance(found[0].get("expressions") or {}, dict):
        return None
    return dict(found[0].get("expressions") or {})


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
        return any(key not in ONLY_COPIES and (key, item) != ("instance_metadata_tags", "disabled")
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
