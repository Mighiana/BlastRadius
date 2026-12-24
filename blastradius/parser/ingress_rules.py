"""Security group rules declared as their own resource, outside the group block."""

from __future__ import annotations

import re

from blastradius.parser.models import TerraformResource
from blastradius.parser.values import as_list, references

RULE_TYPES = ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule")

# Key naming the standalone rule resource an ingress entry was merged from.
RULE_SOURCE = "_blastradius_rule"

_ADDRESS = re.compile(r"(aws_[a-z0-9_]+)\.([\w-]+)(?:\[.*\])?$")
_MAX_SHOWN = 8


def standalone_ingress(resource: TerraformResource) -> dict | None:
    """A standalone rule resource in the shape of an inline `ingress` block."""
    if resource.type == "aws_security_group_rule" and resource.get("type") == "ingress":
        rule = {name: resource.get(name) for name in
                ("protocol", "from_port", "to_port", "cidr_blocks", "ipv6_cidr_blocks")}
    elif resource.type == "aws_vpc_security_group_ingress_rule":
        rule = {
            "protocol": resource.get("ip_protocol"),
            "from_port": resource.get("from_port"),
            "to_port": resource.get("to_port"),
            "cidr_blocks": as_list(resource.get("cidr_ipv4")),
            "ipv6_cidr_blocks": as_list(resource.get("cidr_ipv6")),
        }
    else:
        return None
    return {**rule, RULE_SOURCE: resource.address}


def linked_groups(value: object, groups: list[TerraformResource]) -> list[TerraformResource]:
    addresses = references(value)
    identifiers = [v for v in as_list(value) if isinstance(v, str) and v]
    return [g for g in groups if g.address in addresses or g.get("id") in identifiers]


def rule_source_lines(rule: dict) -> tuple[str, list[str]] | None:
    """The header and settings of a standalone rule, as its own resource declares them."""
    match = _ADDRESS.search(str(rule.get(RULE_SOURCE) or ""))
    if match is None:
        return None
    resource_type, name = match.groups()
    separate = resource_type == "aws_vpc_security_group_ingress_rule"
    settings = [] if separate else ['type = "ingress"']
    settings.append(f'{"ip_protocol" if separate else "protocol"} = "{rule.get("protocol")}"')
    settings.extend(f"{port} = {rule[port]}" for port in ("from_port", "to_port") if rule.get(port) is not None)
    for listed, single in (("cidr_blocks", "cidr_ipv4"), ("ipv6_cidr_blocks", "cidr_ipv6")):
        cidrs = [str(c) for c in as_list(rule.get(listed))]
        if cidrs and separate:
            settings.append(f'{single} = "{cidrs[0]}"')
        elif cidrs:
            more = ", ..." if len(cidrs) > _MAX_SHOWN else ""
            settings.append(f"{listed} = [" + ", ".join(f'"{c}"' for c in cidrs[:_MAX_SHOWN]) + more + "]")
    return f'resource "{resource_type}" "{name}"', settings
