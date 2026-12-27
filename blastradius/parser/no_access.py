"""Resources that cannot give anybody access to AWS, whatever is changed in them.

A DNS record, a dashboard or a monitor of another service can be wrong, but it opens no server
and shows no data. A type belongs here only when that holds for every one of its settings.
"""

from __future__ import annotations

import re

from blastradius.parser.blocks import Block

_TYPES = frozenset({
    "aws_acm_certificate_validation", "aws_athena_named_query", "aws_budgets_budget", "aws_cloudwatch_dashboard",
    "aws_cloudwatch_query_definition", "aws_cloudwatch_log_stream", "aws_placement_group",
    "aws_resourcegroups_group", "aws_route53_health_check", "aws_route53_record",
})
# A record that hands a part of a domain to other name servers, or chooses who receives the mail.
_DELEGATES = re.compile(r'"(?:NS|DS|MX)"', re.IGNORECASE)
# Checks, charts and pauses of services that only watch. Their users, keys, webhooks and exports are not listed.
_WATCHING = re.compile(
    r"(?:datadog|newrelic|statuscake|pingdom|uptimerobot|checkly|honeycombio|betteruptime|grafana|pagerduty)_"
    r"(?:monitor|monitor_json|dashboard|dashboard_json|one_dashboard|downtime|downtime_schedule|service_level_objective|"
    r"alert_policy|nrql_alert_condition|uptime_check|check|query|maintenance_window|metric_metadata)")
_RECORDS = frozenset({"aws_route53_record", "netlify_dns_record", "google_dns_record_set"})


def gives_no_access(block: Block) -> bool:
    if block.kind != "resource" or not isinstance(block.body, dict) or {"provisioner", "connection"} & block.body.keys():
        return False
    if any(name == "policy" or name.endswith("_policy") for name in block.body):   # it would be a type that gives rights after all
        return False
    if block.type in _RECORDS:
        kind = block.body.get("type")
        # Written down, or the same for every record of a list whose types cannot be seen here.
        return isinstance(kind, str) and not _DELEGATES.fullmatch(kind) and "${" not in kind
    return block.type in _TYPES or bool(_WATCHING.fullmatch(block.type))
