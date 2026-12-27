"""Resources that cannot give anybody access to AWS, whatever is changed in them.

An address in DNS, a dashboard or a monitor of another service can be wrong, but it opens no server
and shows no data. A type belongs here only when that holds for every one of its settings, and when
no stored data is lost with it.
"""

from __future__ import annotations

import re
from typing import Optional

from blastradius.parser.blocks import Block
from blastradius.parser.traced import same_value

_TYPES = frozenset({
    "aws_acm_certificate_validation", "aws_athena_named_query", "aws_cloudwatch_dashboard",
    "aws_cloudwatch_query_definition", "aws_placement_group",
    "aws_resourcegroups_group", "aws_route53_health_check", "aws_route53_record",
})
# Other records can give someone a right: NS and DS a part of the domain, MX the mail, CAA certificates, TXT and some
# CNAME records the proof that a service may act for the domain. Such a proof has `_` or one of these words in it.
_ADDRESS = re.compile(r'"(?:A|AAAA|CNAME)"', re.IGNORECASE)
_PROOF = re.compile(r"(?:^|[.\"}])_|\\u|dkim|verif|validat|googlehosted|amazonses", re.IGNORECASE)
# `api.${var.domain}`: what the record is for can be seen.
_WRITTEN_NAME = re.compile(r'"(?:[a-z0-9*-]+(?:[.$][^"]*)?)?"', re.IGNORECASE)
# Settings of those that cannot say who gets the messages.
_NO_RECEIVER = frozenset({"name", "title", "type", "query", "tags", "priority", "monitor_thresholds"})
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# Checks, charts and pauses of services that only watch. Their users, keys, webhooks and exports are not listed.
_WATCHING = re.compile(
    r"(?:datadog|newrelic|statuscake|pingdom|uptimerobot|checkly|honeycombio|betteruptime|grafana|pagerduty)_"
    r"(?:monitor|monitor_json|dashboard|dashboard_json|one_dashboard|downtime|downtime_schedule|service_level_objective|"
    r"alert_policy|nrql_alert_condition|uptime_check|check|query|maintenance_window|metric_metadata)")
_RECORDS = frozenset({"aws_route53_record", "netlify_dns_record", "google_dns_record_set"})


def _texts(value: object) -> list[str]:
    if isinstance(value, dict):
        return [text for item in value.values() for text in _texts(item)]
    return [text for item in value for text in _texts(item)] if isinstance(value, list) else [value] if isinstance(value, str) else []


def _same_receivers(block: Block, before: Optional[Block]) -> bool:
    """Whether nobody new can get the messages. A new resource may name a channel, but no address and no unknown value."""
    if before is not None:
        return isinstance(before.body, dict) and all(
            name in _NO_RECEIVER or same_value(block.body.get(name), before.body.get(name)) for name in block.body.keys() | before.body.keys())
    return not any(_EMAIL.search(text) or any(sign in text for sign in ("${", "%{", "\\u", "\\U")) for name, value in block.body.items()
                   if name not in _NO_RECEIVER | {"count", "for_each"} for text in _texts(value))


def gives_no_access(block: Block, before: Optional[Block] = None) -> bool:
    """`before` is the same resource before the change, or itself when it is removed: a new address gets its messages."""
    if block.kind != "resource" or not isinstance(block.body, dict) or {"provisioner", "connection"} & block.body.keys():
        return False
    if any(name == "policy" or name.endswith("_policy") for name in block.body):   # it would be a type that gives rights after all
        return False
    if block.type in _RECORDS:
        kind = block.body.get("type")
        if not isinstance(kind, str) or not _ADDRESS.fullmatch(kind):
            return False
        return kind.upper() != '"CNAME"' or bool(_WRITTEN_NAME.fullmatch(str(block.body.get("name")))) and not any(
            map(_PROOF.search, _texts(block.body)))
    if block.type in _TYPES:
        return True
    return bool(_WATCHING.fullmatch(block.type)) and _same_receivers(block, before)


def value_matters(block: Block, name: str) -> bool:
    """Whether a value that changes behind this setting can name a new receiver, or turn an alias into a proof."""
    if block.type in _RECORDS:
        return str(block.body.get("type")).upper() == '"CNAME"'
    return bool(_WATCHING.fullmatch(block.type)) and name not in _NO_RECEIVER
