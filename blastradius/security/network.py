"""Changes to public addressing and default routes on existing resources."""

import re
from dataclasses import dataclass, field
from ipaddress import ip_network

from blastradius.parser.coverage import NETWORK_ATTRIBUTES
from blastradius.parser.models import Diagnostic, Risk, TerraformResource
from blastradius.parser.plan_addresses import parse_address
from blastradius.parser.values import as_list, named_resource
from blastradius.security.exposures import ExposureFinding

NETWORK_PATH = "internet_path"
_REASONS = {
    "associate_public_ip_address": "The server now requests a public IP address.",
    "map_public_ip_on_launch": "New servers in this subnet now get public IP addresses by default.",
    "instance": "The Elastic IP is now attached to a server.",
    "network_interface": "The Elastic IP is now attached to a network interface.",
    "instance_id": "An Elastic IP is now associated with this existing server.",
}


@dataclass
class Settings:
    # None means that the value could not be read.
    values: dict[str, bool | None] = field(default_factory=dict)
    associated_instance: str = ""


def _reference(value: object) -> str:
    # A resolved plan target may include its parent modules.
    if isinstance(value, str) and value.startswith("module.") and parse_address(value):
        return value
    return named_resource(value)


def _default(route: object, prefix: str, field: str, destination: str) -> bool | None:
    if not isinstance(route, dict):
        return None
    target = route.get(prefix + field)
    if not target:
        return False
    gateway = route.get("gateway_id")
    target_address = parse_address(_reference(gateway))
    if not gateway or gateway == "local" or target_address and target_address.type != "aws_internet_gateway":
        return False
    if re.fullmatch(r"(?:nat|vpce|tgw|pcx|eigw|vgw)-[\w-]+", str(gateway)):
        return False
    try:
        if ip_network(str(target), strict=False) != ip_network(destination):
            return False
    except ValueError:
        return None
    if target_address or re.fullmatch(r"igw-[\w-]+", str(gateway)):
        return True
    return None


def settings(resources: list[TerraformResource]) -> dict[str, Settings]:
    """Record true, false or unreadable separately for each setting and IP family."""
    result: dict[str, Settings] = {}
    instances = {r.get("id"): r.address for r in resources
                 if r.type == "aws_instance" and isinstance(r.get("id"), str) and r.get("id")}
    for r in resources:
        if r.type not in NETWORK_ATTRIBUTES or r.get("count") in (0, "0"):
            continue
        state = result[r.address] = Settings()
        if r.type == "aws_eip_association":
            value = r.get("instance_id")
            state.associated_instance = named_resource(value) or instances.get(str(value), "")
        elif r.type in ("aws_route", "aws_route_table", "aws_default_route_table"):
            inline = r.type != "aws_route"
            routes = as_list(r.get("route")) if inline else [r.attributes]
            for field, cidr in (("cidr_block", "0.0.0.0/0"), ("ipv6_cidr_block", "::/0")):
                values = [_default(route, "" if inline else "destination_", field, cidr) for route in routes]
                state.values[cidr] = True if True in values else None if None in values else False
        else:
            for key in NETWORK_ATTRIBUTES[r.type]:
                value = r.get(key)
                if r.type == "aws_eip":
                    known = _reference(value) or re.fullmatch(r"(?:i|eni)-[\w-]+", str(value))
                    state.values[key] = False if not value else True if known else None
                else:
                    state.values[key] = False if value is None else {"true": True, "false": False}.get(str(value).lower())
    return result


def _finding(address: str, key: str, subject: str = "") -> ExposureFinding:
    reason = _REASONS.get(key, f"The default route for {key} now uses an internet gateway.")
    return ExposureFinding(
        kind=NETWORK_PATH, title=f"{subject or address} gains a path to the internet", detail=reason,
        current=f"{key} = true" if key in ("associate_public_ip_address", "map_public_ip_on_launch") else reason,
        fix="Confirm that this resource needs internet access.",
        severity=Risk.MEDIUM, resource=address, subject=subject or address, scope=key)


def changes(before: dict[str, Settings], after: dict[str, Settings],
            renamed: dict[str, str], *, plan: bool) -> tuple[list[ExposureFinding], list[Diagnostic]]:
    old = {renamed.get(address, address): state for address, state in before.items()}
    findings, gaps = [], []
    for address, state in sorted(after.items()):
        if address not in old:
            server = state.associated_instance
            if server in old and server in after and "associate_public_ip_address" in old[server].values:
                findings.append(_finding(address, "instance_id", server))
            continue
        for key, value in state.values.items():
            previous = old[address].values.get(key)
            if previous is None:
                continue
            if value is None:
                attr = "route" if "/" in key else key
                code = "UNKNOWN_PLAN_VALUE" if plan else "UNRESOLVED_EXPRESSION"
                gaps.append(Diagnostic(code, "Internet access can no longer be determined.",
                                       resource=address, attribute=attr))
            elif value and not previous:
                findings.append(_finding(address, key))
    return findings, list(dict.fromkeys(gaps))
