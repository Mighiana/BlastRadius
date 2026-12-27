"""Changes to public addressing and default routes on existing resources."""

import re
from dataclasses import dataclass, field
from ipaddress import ip_network
from typing import Collection

from blastradius.parser.coverage import NETWORK_ATTRIBUTES, PUBLIC_ADDRESS_SETTINGS, TABLE_METADATA
from blastradius.parser.models import Diagnostic, ParsedConfig, Risk, TerraformResource
from blastradius.parser.plan_addresses import parse_address
from blastradius.parser.plan_parser import CREATED
from blastradius.parser.traced import reached, same_value, with_instance_inputs
from blastradius.parser.values import as_list, named_resource
from blastradius.security.exposures import ExposureFinding

NETWORK_PATH = "internet_path"
_REASONS = {
    "associate_public_ip_address": "The server now requests a public IP address.",
    "map_public_ip_on_launch": "New servers in this subnet now get public IP addresses by default.",
    "network_configuration.assign_public_ip": "New tasks in this service get public IP addresses.",
    "network_interfaces.associate_public_ip_address": "Servers launched with this template request a public IP address.",
    "internal": "The load balancer now faces the internet.",
    "instance": "The Elastic IP is now attached to a server.",
    "network_interface": "The Elastic IP is now attached to a network interface.",
    "subnet_id": "This existing subnet now uses a table with a default route to an internet gateway.",
    "vpc_id": "The new main route table for this existing VPC has a default route to an internet gateway.",
    "instance_id": "An Elastic IP is now associated with this existing server.",
}


@dataclass
class Settings:
    # None means that the value could not be read.
    values: dict[str, bool | None] = field(default_factory=dict)
    route_resource: str = ""   # the first route of a table that is not a resource of its own
    owner: str = ""            # the resource that the table or server belongs to, when the text names one
    takes_over: bool = False   # a default table always exists before Terraform manages it
    created: bool = False      # a plan shows that the table or server is new
    table: str = ""
    server: str = ""
    association: dict[str, str] | None = None
    targets: dict[str, str] = field(default_factory=dict)   # what an Elastic IP is attached to
    unchecked: dict[str, object] = field(default_factory=dict)
    sources: dict[str, list[object]] = field(default_factory=dict)
    copies: list[object] = field(default_factory=list)      # `count` and `for_each`


def _reference(value: object) -> str:
    # A resolved plan target may include its parent modules.
    if isinstance(value, str) and value.startswith("module.") and parse_address(value):
        return value
    return named_resource(value)


_TABLES = ("aws_route_table", "aws_default_route_table")
_FAMILIES = {
    "cidr_block": ("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"),
    "ipv6_cidr_block": ("::/0", "::/1", "8000::/1"),
}


_RESOURCE = re.compile(r"(?<![\w.])(aws_[a-z0-9_]+\.[A-Za-z_][\w-]*)")


def _owner(value: object, resource: TerraformResource, types: tuple[str, ...], declared: Collection[str]) -> str:
    """`aws_route_table.t` for `aws_route_table.t[count.index].id`, or "" when something else takes part."""
    text = str(value or "")
    if "each.value" in text:
        text += f" {resource.get('for_each')}"
    if re.search(r"(?<![\w.])(?:data|var|local|module|path|terraform)\.", text):
        return ""
    if '"' in re.sub(r'\[[^\[\]]*\]|""', "", text):   # `try(aws_route_table.t[0].id, "rtb-1")`
        return ""
    names = set(_RESOURCE.findall(text))
    owner = names.pop() if len(names) == 1 else ""
    return owner if owner in declared and owner.split(".")[0] in types else ""


def _destination(route: object, key: str) -> str | None:
    """Internet gateway destination, empty for other routes, None if unreadable."""
    if not isinstance(route, dict):
        return None
    target = route.get(key)
    gateway = route.get("gateway_id")
    if not target or not gateway or gateway == "local":
        return ""
    address = parse_address(_reference(gateway))
    if address and address.type != "aws_internet_gateway":
        return ""
    if re.fullmatch(r"(?:nat|vpce|tgw|pcx|eigw|vgw)-[\w-]+", str(gateway)):
        return ""
    try:
        network = ip_network(str(target), strict=False)
    except ValueError:
        return None
    if network.prefixlen > 1:
        return ""
    if address or re.fullmatch(r"igw-[\w-]+", str(gateway)):
        return str(network)
    return None


def _routes(state: Settings, routes: list[tuple[object, str]]) -> None:
    for key, (whole, low, high) in _FAMILIES.items():
        covered = {_destination(route, prefix + key) for route, prefix in routes}
        default = whole in covered or {low, high} <= covered
        state.values[whole] = True if default else None if None in covered else False


def _ids(resources: list[TerraformResource], types: tuple[str, ...]) -> dict[str, str]:
    result: dict[str, str] = {}
    for resource in resources:
        identity = resource.get("id")
        if resource.type in types and isinstance(identity, str) and identity:
            result[identity] = resource.address if identity not in result else ""
    return result


def _public(value: object, path: str) -> bool | None:
    if "." in path:
        field_name = path.split(".")[1]
        flags = {_public(item.get(field_name), field_name) if isinstance(item, dict) else None
                 for item in as_list(value)}
        return True if True in flags else None if None in flags else False
    flag = False if value is None else {"true": True, "false": False}.get(str(value).lower())
    return not flag if path == "internal" and flag is not None else flag


def settings(resources: list[TerraformResource], config: ParsedConfig) -> dict[str, Settings]:
    blocks = config.blocks or {}
    overridden = {a.removeprefix("var.") for a, b in blocks.items() if b.overrides}
    active = [r for r in resources if r.type in NETWORK_ATTRIBUTES and r.get("count") not in (0, "0")]
    instances = _ids(active, ("aws_instance",))
    tables = _ids(active, _TABLES)
    networks = _ids(active, ("aws_subnet", "aws_vpc"))
    table_addresses = {r.address for r in active if r.type in _TABLES}
    result = {r.address: Settings() for r in active if r.type != "aws_route"}
    routes: dict[str, list[tuple[object, str]]] = {}
    for r in active:
        block = blocks.get(r.address)
        body = block.body if block and isinstance(block.body, dict) else {}
        if r.type == "aws_route":
            target = r.get("route_table_id")
            table = _reference(target) or tables.get(str(target), "")
            if table not in table_addresses:
                # The same text names the same table, unless it changes from one instance to the next.
                same = target and not re.search(r"\b(?:count|each)\.|\(known after apply\)|" + re.escape(CREATED), str(target))
                table = str(target) if same else r.address
            state = result.setdefault(table, Settings())
            if table not in table_addresses:
                state.route_resource = state.route_resource or r.address
                state.owner = _owner(target, r, (*_TABLES, "aws_vpc"), blocks)
                state.created = target == CREATED
            routes.setdefault(table, []).append((r.attributes, "destination_"))
            state.sources.setdefault("route", []).append([with_instance_inputs(body, k) for k in NETWORK_ATTRIBUTES[r.type]])
            continue

        state = result[r.address]
        state.copies = [body.get("count"), body.get("for_each")]
        if r.type in ("aws_route_table_association", "aws_main_route_table_association"):
            key, table_key = NETWORK_ATTRIBUTES[r.type]
            target, table = r.get(key), r.get(table_key)
            if not target and (not table or key == "subnet_id" and r.get("gateway_id")):
                continue  # Gateway association or an older plan with neither ID.
            kind = "aws_subnet" if key == "subnet_id" else "aws_vpc"
            state.owner = networks.get(str(target)) or _owner(target, r, (kind,), blocks) or _reference(target)
            state.created = target == CREATED
            state.table = tables.get(str(table)) or _owner(table, r, _TABLES, blocks) or _reference(table) or str(table or "")
            state.sources = {k: with_instance_inputs(body, k) for k in (key, table_key)}
            state.association = {key: str(target), table_key: str(table)}
            continue

        if r.type in _TABLES:
            if r.type == "aws_default_route_table":
                table_id = r.get("default_route_table_id")
                state.takes_over = True
                state.owner, state.created = _owner(table_id, r, ("aws_vpc",), blocks), table_id == CREATED
            routes.setdefault(r.address, []).extend((item, "") for item in as_list(r.get("route")))
            state.sources.setdefault("route", []).append(with_instance_inputs(body, "route"))
            if r.type == "aws_default_route_table" and block:
                state.unchecked = {k: v for k, v in r.attributes.items() if k not in TABLE_METADATA and k != "route"}
            dynamic = [d["route"] for d in as_list(r.get("dynamic")) if isinstance(d, dict) and "route" in d]
            if dynamic:
                state.unchecked["dynamic"] = dynamic
            for key in state.unchecked:
                state.sources[key] = with_instance_inputs(body, key)
            continue

        if r.type in ("aws_eip", "aws_eip_association"):
            value = r.get("instance" if r.type == "aws_eip" else "instance_id")
            state.server = _reference(value) or instances.get(str(value), "")
            state.owner, state.created = _owner(value, r, ("aws_instance",), blocks), value == CREATED
        if r.type == "aws_eip_association":
            state.association = {}
        for key in NETWORK_ATTRIBUTES[r.type]:
            path = PUBLIC_ADDRESS_SETTINGS.get(r.type, key)
            state.sources[path] = with_instance_inputs(body, key)
            value = r.get(key)
            if state.association is not None:
                if value:
                    state.association[key] = state.server if key == "instance_id" and state.server else str(value)
            elif overridden.intersection(config.assumed_defaults.get((r.address, key), {})):
                state.values[path] = None
            elif r.type == "aws_eip":
                known = _reference(value) or re.fullmatch(r"(?:i|eni)-[\w-]+", str(value))
                state.values[key] = False if not value else True if known else None
                state.targets[key] = state.server if key == "instance" and state.server else str(value) if known else ""
            else:
                state.values[path] = _public(value, path)
    for address, entries in routes.items():
        _routes(result[address], entries)
    return result


def _finding(address: str, key: str, subject: str = "") -> ExposureFinding:
    reason = _REASONS.get(key, f"The default route for {key} now uses an internet gateway.")
    if key == "associate_public_ip_address" and "aws_launch_configuration." in address:
        reason = "Servers launched with this configuration request a public IP address."
    current, fix = reason, "Confirm that this resource needs internet access."
    if key in PUBLIC_ADDRESS_SETTINGS.values() or key == "map_public_ip_on_launch":
        public, private = ("false", "true") if key == "internal" else ("true", "false")
        current, fix = f"{key} = {public}", f"Set {key} to {private}."
    return ExposureFinding(
        kind=NETWORK_PATH, title=f"{subject or address} gains a path to the internet", detail=reason,
        current=current, fix=fix,
        severity=Risk.MEDIUM, resource=address, subject=subject or address, scope=key)


_DEFAULTS = tuple(whole for whole, _, _ in _FAMILIES.values())
_PER_INSTANCE = re.compile(r"\b(?:count|each)\.|\(known after apply\)|" + re.escape(CREATED))


def _target(link: Settings, renamed: dict[str, str]) -> str:
    """The subnet or VPC as the text names it, under its new name."""
    target = next(iter((link.association or {}).values()), "")
    return target.replace(link.owner, renamed.get(link.owner, link.owner), 1) if link.owner else target


def _same_copies(old: Settings, new: Settings, changed: set[str]) -> bool:
    return same_value(old.copies, new.copies) and not reached(new.copies, changed)


def _no_fewer(old: Settings, new: Settings, changed: set[str]) -> bool:
    """The same copies, or a larger plain number of them."""
    numbers = [side.copies[0] if side.copies and side.copies[1] is None else None for side in (old, new)]
    return _same_copies(old, new, changed) or all(type(n) is int for n in numbers) and numbers[0] <= numbers[1]   # type: ignore[operator]


def _links(side: dict[str, Settings], renamed: dict[str, str]) -> dict[str, Settings]:
    """{subnet or VPC: its link}. Without what differs per instance."""
    return {_target(state, renamed): state for state in side.values()
            if state.association and "route_table_id" in state.association and not _PER_INSTANCE.search(_target(state, renamed))}


def changes(before: dict[str, Settings], after: dict[str, Settings],
            renamed: dict[str, str], *, plan: bool, changed: set[str],
            existing: set[str]) -> tuple[list[ExposureFinding], list[Diagnostic]]:
    """`existing` are the addresses in the files before the change. A plan names new ones itself."""
    def name(address: str, state: Settings) -> str:
        if state.owner and address not in renamed:
            return address.replace(state.owner, renamed.get(state.owner, state.owner), 1)
        return renamed.get(address, address)

    old = {name(address, state): state for address, state in before.items()}
    existing = {renamed.get(address, address) for address in existing}
    findings: list[ExposureFinding] = []
    gaps: list[Diagnostic] = []
    code = "UNKNOWN_PLAN_VALUE" if plan else "UNRESOLVED_EXPRESSION"
    linked, still = _links(before, renamed), _links(after, {})
    for address, link in sorted(before.items()):
        if not link.association or "route_table_id" not in link.association:
            continue
        address, table = renamed.get(address, address), before.get(link.table)
        kept, target = after.get(address), _target(link, renamed)
        if table and any(table.values.get(d) for d in _DEFAULTS) or link.owner in before and renamed.get(link.owner, link.owner) not in after:
            continue   # nothing to gain, or the subnet goes too
        if _PER_INSTANCE.search(target):
            # Which of them stay cannot be compared one by one: the same text for the same copies is the same.
            left = any(_target(s, {}) == target and _no_fewer(link, s, changed) for s in after.values() if s.association)
            subnets = before.get(link.owner), after.get(renamed.get(link.owner, link.owner))
            left = left or kept is not None and None not in subnets and not _same_copies(*subnets, changed)   # type: ignore[arg-type]
        else:
            left = target in still
        if not left:
            what = "network goes back to its first main" if "vpc_id" in link.association else "subnet uses the main"
            gaps.append(Diagnostic(code, f"Without this association the {what} route table, which can have a route to the internet.",
                                   resource=address, attribute="route_table_id"))
    for address, state in sorted(after.items()):
        prior = old.get(address)
        address = state.route_resource or address
        if state.association and "route_table_id" in state.association:
            key = "subnet_id" if "subnet_id" in state.association else "vpc_id"
            if state.created or state.owner in after and state.owner not in old:
                continue
            if prior and prior.association:
                # Keep the index expression when comparing repeated associations.
                targets = dict(prior.association)
                for attr, ref in ((key, prior.owner), ("route_table_id", prior.table)):
                    if ref in renamed:
                        targets[attr] = targets[attr].replace(ref, renamed[ref], 1)
                if targets == state.association and all(
                        same_value(prior.sources[k][1:], state.sources[k][1:]) and not reached(state.sources[k], changed)
                        for k in targets):
                    continue
            table = after.get(state.table)
            defaults = [table.values.get(whole) for whole in _DEFAULTS] if table else []
            former = linked.get(state.association[key], Settings())
            if former.table and not reached(state.sources, changed):   # the same network may already have such a table, under another link
                was = before.get(former.table)
                if renamed.get(former.table, former.table) == state.table or table and was and not table.route_resource and all(
                        now is False or now and was.values.get(whole) for whole, now in zip(_DEFAULTS, defaults)):
                    continue
            if True in defaults:
                findings.append(_finding(address, key, state.owner))
            elif not table or table.route_resource or "dynamic" in table.unchecked or None in defaults:
                gaps.append(Diagnostic(code, "Cannot tell whether the selected table has a default route to an internet gateway.",
                                       resource=address, attribute="route_table_id"))
            continue
        if prior is None:
            if state.created or state.owner and state.owner not in existing:
                continue
            server = state.server if state.server in after else state.owner
            if server in after and "associate_public_ip_address" in after[server].values:
                if server in old:
                    findings.append(_finding(address, "instance_id", server))
            elif state.association is not None:
                gaps.append(Diagnostic(code, "Cannot match the Elastic IP association to a server in this input.",
                                       resource=address, attribute=next(iter(state.association), "instance_id")))
            elif target := next((k for k in ("instance", "network_interface") if state.values.get(k, False) is not False), ""):
                gaps.append(Diagnostic(code, "Cannot match the new Elastic IP to a server in this input.",
                                       resource=address, attribute=target))
            elif state.route_resource or state.takes_over:
                # The table exists already, in this input or outside it.
                known = old[state.owner].values if state.owner in old else {}
                findings += [_finding(address, key) for key, value in state.values.items() if value and not known.get(key)]
                if None in state.values.values():
                    gaps.append(Diagnostic(code, "Internet access cannot be determined for the new route.",
                                           resource=address, attribute="route"))
            continue
        if state.association is not None:
            targets = {k: renamed.get(v, v) for k, v in (prior.association or {}).items()}
            if targets != state.association or any(
                    # The target itself is compared above, under its new name. The rest is its collection.
                    reached(state.sources[k], changed) or not same_value(prior.sources.get(k, [])[1:], state.sources[k][1:])
                    for k in state.association):
                gaps.append(Diagnostic(code, "The Elastic IP association target changed.", resource=address,
                                       attribute=next(iter(state.association or targets))))
        for key in sorted(state.unchecked.keys() | prior.unchecked.keys()):
            if not same_value(prior.unchecked.get(key), state.unchecked.get(key)) or reached(state.sources.get(key), changed):
                reason = ("A dynamic route block changed and cannot be expanded." if key == "dynamic"
                          else "An unchecked default route table setting changed.")
                gaps.append(Diagnostic(code, reason, resource=address, attribute=key))
        for key, value in state.values.items():
            previous = prior.values.get(key)
            attr = "route" if "/" in key else key
            unread = previous is None and (
                reached(state.sources.get(attr), changed) or not same_value(prior.sources.get(attr), state.sources.get(attr)))
            if value is None and previous is False or value is not False and unread:
                gaps.append(Diagnostic(code, "Internet access cannot be determined for the changed setting.",
                                       resource=address, attribute=attr))
            elif value and (previous is False or state.targets.get(key, "") != renamed.get(prior.targets.get(key, ""), prior.targets.get(key, ""))):
                findings.append(_finding(address, key))
            elif value and state.route_resource and not state.owner and reached(state.sources["route"], changed):
                gaps.append(Diagnostic(code, "The route may now belong to another table.", resource=address, attribute="route"))
    return findings, list(dict.fromkeys(gaps))
