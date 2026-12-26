"""Terraform plan JSON parser.

Source-mode analysis answers "what relationships exist in these Terraform
files?". Plan-mode analysis answers "what change is Terraform actually
proposing?" - and one plan file contains *both* sides of that question, so a
single `terraform show -json plan.out` yields a full before/after comparison.

    terraform plan -out plan.out
    terraform show -json plan.out > plan.json

The output of this module is the same `ParsedConfig` the HCL parser produces,
so the graph builder, rules, scoring and diff engine are reused unchanged.

The hard part is that plan JSON stores *resolved values* (`sg-0a1b2c`), not
Terraform addresses. Relationships are recovered in two passes:

  1. value matching against an index of ids/names/ARNs - what Terraform resolved
     is certain, whatever else the expression mentions.
  2. `configuration` references - only for values that are unknown until apply or
     match nothing (see `plan_addresses` for modules, `count` and `for_each`).

Recovered relationships are written back into the attributes in the same
`aws_type.name.attr` form the HCL parser emits, so nothing downstream has to
know which parser was used.
"""

from __future__ import annotations

import re
import json
import copy
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from blastradius.parser.models import Diagnostic, ParsedConfig, TerraformResource
from blastradius.parser.plan_defaults import REFERENCE_ATTRS, left_to_aws, settle, starts_empty
from blastradius.parser.plan_addresses import PlanReferences, alias, parse_address, restore, without_keys
from blastradius.parser.coverage import (
    ACCESS_ATTRIBUTES, DATABASE_TYPES, INERT_TYPES, NETWORK_ATTRIBUTES, NETWORK_FIELDS, PLAN_INERT_TYPES, POLICY_CHECKED_ATTRIBUTES,
    RULE_ATTRIBUTES, SECURITY_ATTRIBUTES, TABLE_METADATA, config_diagnostics, safe_source,
)
from blastradius.parser.harmless import changes_tags, defers, harmless_change
from blastradius.parser.ingress_rules import RULE_TYPES
from blastradius.parser.limits import (
    MAX_RESOURCES, InputLimitError, check_structure, check_text_depth, read_bounded,
)
from blastradius.parser.terraform_parser import EXPOSURE_TYPES, SUPPORTED_TYPES
from blastradius.parser.protection import plan_notes
from blastradius.parser.tracked import plan_digests
from blastradius.parser.values import DuplicateKeyError, flat, nested, unique_object

PathLike = str | Path

ENCRYPTION = "aws_s3_bucket_server_side_encryption_configuration"
DEFAULT_ENCRYPTION = "apply_server_side_encryption_by_default"

# Identifying attribute values used to match a resolved value back to a resource.
_IDENTITY_ATTRS = ("id", "arn", "name", "bucket")


# Resource types whose settings the engine reads.
KNOWN_TYPES = frozenset(SUPPORTED_TYPES) | frozenset(EXPOSURE_TYPES) | INERT_TYPES | PLAN_INERT_TYPES

# Addresses with settings that `plan_export` left out because Terraform marks them as sensitive.
HIDDEN_VALUES = "blastradius_hidden_values"
IMPORTED_UNCHANGED = "IMPORTED_UNCHANGED"
# Written by the reducer, which drops the settings that prove an import leaves its resource as it is.
IMPORT_UNCHANGED_MARK = "blastradius_import_unchanged"
FORGOTTEN = "NO_LONGER_MANAGED"
GROUP_REPLACED = "GROUP_REPLACED"
UNREAD_TABLES = "blastradius_unread_tables"

# Parts of a plan whose field names are the setting names of a resource, such as `configuration`.
_FREE_FIELDS = ("after_unknown", "before_sensitive", "after_sensitive", "sensitive_values",
                "before_identity", "after_identity", "identity", "identity_values")

_READ_SECTIONS = frozenset({"planned_values", "prior_state", "proposed_unknown", "resource_changes", "configuration"})


class PlanParseError(ValueError):
    """The supplied file is not usable Terraform plan JSON."""


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def load_plan(path: PathLike) -> Dict[str, Any]:
    try:
        text = read_bounded(Path(path))
        check_text_depth(text)
        data = json.loads(text, object_pairs_hook=unique_object)
    except FileNotFoundError as error:
        raise PlanParseError(f"Plan file not found: {Path(path).name}") from error
    except (json.JSONDecodeError, RecursionError, UnicodeError, DuplicateKeyError) as error:
        raise PlanParseError("Plan file is not valid JSON") from error
    except InputLimitError as error:
        raise PlanParseError(str(error)) from error
    check_plan(data, Path(path).name)
    return data


def check_plan(data: object, name: str = "The input") -> None:
    """Raise unless `data` is the JSON of a plan that Terraform finished."""
    if not isinstance(data, dict):
        raise PlanParseError(f"Plan file is not a JSON object: {name}")
    if "planned_values" not in data and "resource_changes" not in data:
        raise PlanParseError(
            f"{name} does not look like `terraform show -json` output "
            "(no planned_values or resource_changes)"
        )
    if data.get("errored") is True:
        raise PlanParseError(f"{name} is a plan that ended with an error, so it is not complete")


def validate_shape(data: Mapping[str, Any], *, bounded: bool = True) -> None:
    """Raise unless every part of the plan that is read has the right JSON type."""
    try:
        if bounded:
            check_structure(data)
    except InputLimitError as error:
        raise PlanParseError(str(error)) from error
    object_fields = {"planned_values", "prior_state", "values", "root_module",
                     "configuration", "expressions", "module_calls", "module", "change",
                     "proposed_unknown", "before", "after"}
    list_fields = {"resources", "resource_changes", "child_modules", "references"}
    # Changes of outputs, variables and drift are not read, and can hold any name and value.
    pending: list[Mapping[str, Any]] = [{key: value for key, value in data.items() if key in _READ_SECTIONS}]
    entries = 0
    while pending:
        item = pending.pop()
        for key, value in item.items():
            if key in object_fields and value is not None and not isinstance(value, dict):
                raise PlanParseError(f"Plan {key} must be an object")
            if key in list_fields and value is not None and not isinstance(value, list):
                raise PlanParseError(f"Plan {key} must be an array")
            if key in ("resources", "resource_changes"):
                entries += len(value or [])
                if bounded and entries > MAX_RESOURCES * 4:
                    raise PlanParseError("Plan exceeds resource budget")
                for entry in value or []:
                    if not isinstance(entry, dict):
                        raise PlanParseError(f"Plan {key} entries must be objects")
                    for identity in ("type", "name", "address", "mode"):
                        if identity in entry and not isinstance(entry[identity], str):
                            raise PlanParseError(f"Resource {identity} must be a string")
            if key == "values" and isinstance(value, dict) and "root_module" in value:
                pending.append(value)
                continue
            if key in ("values", "before", "after", *_FREE_FIELDS):
                continue
            if key in ("constant_value", "expressions", "variables", "provider_config"):
                continue
            if key == "outputs" and isinstance(value, dict):   # the keys are names of the project's own choice
                pending.extend({"expression": v.get("expression")} for v in value.values() if isinstance(v, dict))
            elif key == "module_calls" and isinstance(value, dict):   # here too: a module can be called "resources"
                if not all(isinstance(v, dict) for v in value.values()):
                    raise PlanParseError("Module calls must be objects")
                pending.extend(value.values())
            elif isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                if key in list_fields - {"references"} and not all(isinstance(v, dict) for v in value):
                    raise PlanParseError(f"Plan {key} entries must be objects")
                if key == "references" and not all(isinstance(v, str) for v in value):
                    raise PlanParseError("Plan references must be strings")
                pending.extend(v for v in value if isinstance(v, dict))


def _has_unknown(value: object) -> bool:
    if isinstance(value, dict):
        return any(_has_unknown(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_unknown(v) for v in value)
    return value is True


def _unknown_attributes(resource_type: str) -> tuple[str, ...]:
    links = tuple(name for kind, name in REFERENCE_ATTRS if kind == resource_type)
    read = (SECURITY_ATTRIBUTES.get(resource_type) or POLICY_CHECKED_ATTRIBUTES.get(resource_type)
            or RULE_ATTRIBUTES.get(resource_type, ()))
    return tuple(dict.fromkeys((*read, *links)))


def _unknown_diagnostics(data: dict, source: str) -> list[Diagnostic]:
    findings = []
    masks = []
    configuration = PlanReferences((data.get("configuration") or {}).get("root_module") or {}, ())
    changes = {str(c.get("address")): c for c in data.get("resource_changes") or []}
    for entry in data.get("resource_changes") or []:
        masks.append((entry.get("address", ""), entry.get("type", ""),
                      (entry.get("change") or {}).get("after_unknown")))
    root = (data.get("proposed_unknown") or {}).get("root_module") or {}
    for entry in _iter_module_resources(root):
        masks.append((entry.get("address", ""), entry.get("type", ""), entry.get("values")))
    for address, resource_type, mask in masks:
        if mask is True:
            mask = dict.fromkeys(_unknown_attributes(resource_type), True)
        if not isinstance(mask, dict):
            continue
        for attribute, value in mask.items():
            if attribute in _unknown_attributes(resource_type) and _has_unknown(value):
                if value is True and left_to_aws(changes.get(address) or {}, attribute, configuration.configured(address)):
                    continue
                if attribute == "assume_role_policy":
                    findings.append(Diagnostic(
                        "TRUST_POLICY_UNRESOLVED",
                        "Who can assume this role could not be decided: the trust policy is not known until apply.",
                        resource=address, attribute=attribute, source_file=source))
                    continue
                if resource_type in POLICY_CHECKED_ATTRIBUTES and attribute == "policy":
                    findings.append(Diagnostic(
                        "RESOURCE_POLICY_UNRESOLVED",
                        "Who this policy lets in could not be decided: the policy is not known until apply.",
                        resource=address, attribute=attribute, source_file=source))
                    continue
                findings.append(Diagnostic("UNKNOWN_PLAN_VALUE", "Plan contains an unknown security-relevant value.",
                                           resource=address, attribute=attribute, source_file=source))
    return findings


def _iter_module_resources(module: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    """Walk a values module tree, including nested child modules."""
    for resource in module.get("resources", []) or []:
        yield resource
    for child in module.get("child_modules", []) or []:
        yield from _iter_module_resources(child)


def _values_resources(data: Dict[str, Any], phase: str) -> List[Dict[str, Any]]:
    """Resources for the requested phase, as `{address,type,name,values}` dicts."""
    if phase == "after":
        root = (data.get("planned_values") or {}).get("root_module") or {}
        resources = list(_iter_module_resources(root)) or _from_resource_changes(data, "after")
        # `removed { lifecycle { destroy = false } }`: the resource stays in AWS as it is.
        forgotten = _forgotten(data)
        prior = ((data.get("prior_state") or {}).get("values") or {}).get("root_module") or {}
        kept = [r for r in _iter_module_resources(prior) if str(r.get("address")) in forgotten]
        return resources + kept if len(kept) == len(forgotten) else resources + _from_resource_changes(
            {"resource_changes": [c for c in data.get("resource_changes") or [] if str(c.get("address")) in forgotten]}, "before")

    prior = ((data.get("prior_state") or {}).get("values") or {}).get("root_module") or {}
    resources = list(_iter_module_resources(prior))
    if resources:
        return resources
    return _from_resource_changes(data, "before")


def _marks_unknown(mask: Any) -> bool:
    if isinstance(mask, dict):
        return any(_marks_unknown(v) for v in mask.values())
    if isinstance(mask, list):
        return any(_marks_unknown(v) for v in mask)
    return mask is not False and mask is not None


def unchanged_import(entry: Mapping[str, Any], data: Mapping[str, Any]) -> bool:
    """Every fact the plan offers proves that the import leaves the existing resource as it is."""
    change = entry.get("change") or {}
    importing = change.get("importing")
    return (change.get("actions") == ["no-op"] and isinstance(importing, dict) and isinstance(importing.get("id"), str)
            and "before" in change and change.get("before") == change.get("after")
            and not _marks_unknown(change.get("after_unknown") or {}) and not entry.get("previous_address")
            and not entry.get("deposed") and data.get("complete") is True and not defers(data)
            and data.get("applyable") is not False
            and (change.get(IMPORT_UNCHANGED_MARK) is True or "blastradius_harmless_change" not in data))


def _forgotten(data: Dict[str, Any]) -> Dict[str, str]:
    """{address: type} of the resources that Terraform stops managing but does not destroy."""
    return {str(c.get("address")): str(c.get("type")) for c in data.get("resource_changes") or []
            if (c.get("change") or {}).get("actions") == ["forget"] and c.get("mode", "managed") == "managed"
            and not c.get("deposed")}


def _forgotten_deposed(data: Dict[str, Any]) -> List[str]:
    """Old objects that a replacement left behind, which Terraform now stops managing."""
    return sorted({str(c.get("address")) for c in data.get("resource_changes") or []
                   if (c.get("change") or {}).get("actions") == ["forget"] and c.get("deposed")})


def _after_moves(data: Dict[str, Any], entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Prior resources under the address the plan moves them to.

    Terraform keeps the real resource when its address changes (`moved` blocks), so an
    old path through it is not a new path.
    """
    present = {str(entry.get("address")) for entry in entries}
    moves = {}
    for change in data.get("resource_changes") or []:
        old, new = change.get("previous_address"), change.get("address")
        if isinstance(old, str) and isinstance(new, str) and old in present and new not in present:
            moves[old] = change
    targets = Counter(str(change.get("address")) for change in moves.values())
    moved = []
    for entry in entries:
        change = moves.get(str(entry.get("address")))
        if change and change.get("type") == entry.get("type") and targets[str(change.get("address"))] == 1:
            entry = {**entry, "address": change["address"], "name": change.get("name")}
        moved.append(entry)
    return moved


def _from_resource_changes(data: Dict[str, Any], side: str) -> List[Dict[str, Any]]:
    """Reconstruct one side of the change from `resource_changes`."""
    resources = []
    for change in data.get("resource_changes", []) or []:
        values = (change.get("change") or {}).get(side)
        if values is None:
            continue
        resources.append(
            {
                "address": change.get("address", ""),
                "type": change.get("type", ""),
                "name": change.get("name", ""),
                "mode": change.get("mode", "managed"),
                "values": values,
            }
        )
    return resources


# ---------------------------------------------------------------------------
# Relationship recovery
# ---------------------------------------------------------------------------
def _expression_references(expression: Any) -> List[str]:
    """Pull `references` out of an expression, including list-nested ones."""
    references: List[str] = []
    if isinstance(expression, dict):
        raw_references = expression.get("references", []) or []
        if not isinstance(raw_references, list) or not all(isinstance(r, str) for r in raw_references):
            raise PlanParseError("Plan expression references must be strings")
        for reference in raw_references:
            if reference not in references:
                references.append(reference)
        for name, nested in expression.items():
            if name == "constant_value":
                continue
            if isinstance(nested, (list, dict)):
                for item in _expression_references(nested):
                    if item not in references:
                        references.append(item)
    elif isinstance(expression, list):
        for item in expression:
            for reference in _expression_references(item):
                if reference not in references:
                    references.append(reference)
    return references


def _resource_address(reference: str) -> Optional[str]:
    """`aws_security_group.web.id` -> `aws_security_group.web`."""
    parts = reference.split(".")
    if len(parts) >= 2 and parts[0].startswith("aws_"):
        return f"{parts[0]}.{parts[1]}"
    return None


def _build_identity_index(
    resources: List[TerraformResource],
) -> Dict[str, Dict[str, str]]:
    """`{type: {identifying value: address}}` for value-based matching."""
    index: Dict[str, Dict[str, str]] = {}
    ambiguous: set[tuple[str, str]] = set()
    for resource in resources:
        bucket = index.setdefault(resource.type, {})
        for attribute in _IDENTITY_ATTRS:
            value = resource.get(attribute)
            if isinstance(value, str) and value:
                if value in bucket and bucket[value] != resource.address:
                    ambiguous.add((resource.type, value))
                bucket.setdefault(value, resource.address)
    for resource_type, value in ambiguous:
        index[resource_type].pop(value, None)
    return index


# Stands for the part of a list that is known only after apply.
_UNKNOWN_LINK = "(known after apply)"


@dataclass(frozen=True)
class _Links:
    """What one side of the plan offers for recovering relationships."""

    index: Dict[str, Dict[str, str]]
    configuration: Optional[PlanReferences]
    aliases: Dict[str, str]          # {alias: real address}
    short: Dict[str, str]            # {real address: alias}
    addresses: frozenset[str]        # real addresses

    def references(self, address: str, attribute: str) -> List[str]:
        if self.configuration is None:
            return []
        return _expression_references(self.configuration.expressions(address).get(attribute))

    def named(self, references: List[str], types: Tuple[str, ...]) -> List[str]:
        """Resources that exist once in the root module and are named directly."""
        found = [_resource_address(r) for r in references]
        return list(dict.fromkeys(
            a for a in found if a and a.split(".")[0] in types and a in self.addresses))

    def direct(self, address: str, references: List[str], types: Tuple[str, ...]) -> List[str]:
        """`named`, if the owner is such a resource too and nothing else takes part in the value."""
        parsed = parse_address(address)
        if parsed is None or parsed.modules or parsed.key is not None:
            return []
        found = [_resource_address(r) for r in references]
        if not all(a and a.split(".")[0] in types and "[" not in a for a in found):
            return []
        unique = list(dict.fromkeys(a for a in found if a))
        several = self.configuration is not None and any(self.configuration.repeated(a) for a in unique)
        return [] if several else unique


def _link_attribute(
    resource: TerraformResource,
    attribute: str,
    target_types: Tuple[str, ...],
    suffix: str,
    links: _Links,
) -> None:
    """Rewrite one attribute from resolved values to Terraform addresses."""
    known = attribute in resource.attributes
    original = resource.attributes.get(attribute)
    if known and original in (None, []):
        return  # Terraform leaves unknown values out, so this one is known to be empty.
    listed = isinstance(original, list) or attribute in ("vpc_security_group_ids", "security_groups")
    values = original if isinstance(original, list) else [original]
    real = links.aliases.get(resource.address, resource.address)

    # Pass 1: match resolved values against known ids/names/ARNs.
    addresses: List[str] = []
    unresolved: list[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        matched = [m for m in ((links.index.get(t) or {}).get(value) for t in target_types) if m]
        addresses.extend(m for m in matched if m not in addresses)
        if not matched:
            unresolved.append(value)

    # Pass 2: some of it is unknown or matches nothing, so ask the configuration what it names.
    unknown = any(value is None for value in values)
    referenced = links.references(real, attribute) if unknown or unresolved else []
    direct = links.direct(real, referenced, target_types)
    if unknown and direct and (listed or len(direct) == 1):
        addresses = list(dict.fromkeys([*addresses, *direct]))   # a known value that matches nothing stays unresolved
    elif unknown and referenced and links.configuration:
        targets = links.configuration.targets(real, referenced, target_types)
        if not targets or not (listed or len(targets) == 1):
            # Keep what is certain, and leave a value that no resource matches so the result needs review.
            targets = links.named(referenced, target_types) if listed else []
            unresolved.append(_UNKNOWN_LINK)
        addresses = list(dict.fromkeys([*addresses, *(links.short.get(t, t) for t in targets)]))
    elif unknown and addresses:
        unresolved.append(_UNKNOWN_LINK)

    if not addresses:
        return
    linked = [f"{found}.{suffix}" for found in addresses] + unresolved
    resource.attributes[attribute] = linked if listed else linked[0]


def _link_policy_documents(
    resource: TerraformResource, buckets: List[TerraformResource]
) -> None:
    """Replace concrete bucket ARNs inside a policy with Terraform addresses."""
    policy = resource.get("policy")
    if not isinstance(policy, str) or not policy:
        return
    for bucket in sorted(buckets, key=lambda b: len(str(b.get("arn") or "")), reverse=True):
        arn = bucket.get("arn")
        if isinstance(arn, str) and arn:
            policy = policy.replace(f'"{arn}"', f'"${{{bucket.address}.arn}}"')
            policy = policy.replace(f'"{arn}/', f'"${{{bucket.address}.arn}}/')
    resource.attributes["policy"] = policy


def unknown_masks(data: dict) -> dict[str, list[Any]]:
    masks: Dict[str, List[Any]] = {}
    for change in data.get("resource_changes") or []:
        masks.setdefault(str(change.get("address")), []).append((change.get("change") or {}).get("after_unknown"))
    for entry in _iter_module_resources((data.get("proposed_unknown") or {}).get("root_module") or {}):
        masks.setdefault(str(entry.get("address")), []).append(entry.get("values"))
    return masks


def unread_tables(data: dict) -> set[str]:
    """Retain changes outside the route check even when plan reduction drops their values."""
    saved = data.get(UNREAD_TABLES)
    unread = {a for a in saved if isinstance(a, str)} if isinstance(saved, list) else set()
    prior = {r["address"]: r.get("values") or {} for r in _after_moves(data, _values_resources(data, "before"))
             if r.get("type") == "aws_default_route_table"}
    if not prior:
        return unread
    masks = unknown_masks(data)
    checked = TABLE_METADATA | {"route"}
    for entry in _values_resources(data, "after"):
        address = str(entry.get("address"))
        if address not in prior:
            continue
        old, new = prior[address], entry.get("values") or {}
        if any(old.get(k) != new.get(k) for k in (old.keys() | new.keys()) - checked):
            unread.add(address)
        for mask in masks.get(address, []):
            if mask is True or isinstance(mask, dict) and any(_has_unknown(mask[k]) for k in mask.keys() - checked):
                unread.add(address)
    return unread


CREATED = "(created by this change)"
# Terraform computes these when the code leaves them out, so unknown does not mean attached.
_COMPUTED_TARGETS = ("instance", "instance_id", "network_interface", "network_interface_id")
_CREATED_LINKS = {
    "subnet_id": ("aws_subnet",), "vpc_id": ("aws_vpc",),
    "route_table_id": ("aws_route_table", "aws_default_route_table", "aws_vpc"),
    "default_route_table_id": ("aws_vpc",), "instance": ("aws_instance",), "instance_id": ("aws_instance",),
}


_NETWORK_LINKS = {
    "subnet_id": ("aws_subnet",), "vpc_id": ("aws_vpc",),
    "route_table_id": ("aws_route_table", "aws_default_route_table"),
    "gateway_id": ("aws_internet_gateway", "aws_vpn_gateway", "aws_vpc_endpoint"),
    "instance": ("aws_instance",), "instance_id": ("aws_instance",),
    "network_interface": ("aws_network_interface",),
}


def _network_values(resource: TerraformResource, address: str, masks: list[Any],
                    configuration: PlanReferences, short: dict[str, str], actions: dict[str, list[str]]) -> None:
    """Only the candidate may use configuration references for unknown plan settings."""
    configured = configuration.configured(address)

    def created(key: str) -> bool:
        """Whether an ID that is not known yet belongs to something that only this change creates.

        An instance that exists already has a known ID, so one new instance is enough. A replaced
        one gets a new ID too, but it has to be compared with what was there.
        """
        found = [actions.get(a) for a in configuration.sources(address, key, _CREATED_LINKS.get(key, ()))]
        return ["create"] in found and not any("delete" in (a or ()) for a in found)

    def fill(values: dict, key: str, unknown: bool, expression: object) -> None:
        if not unknown and key in values:
            return
        if key in _COMPUTED_TARGETS and configured is not None and key not in configured:
            return
        types = _NETWORK_LINKS.get(key)
        refs = _expression_references(expression) if types else []
        targets = configuration.targets(address, refs, types) if types and refs else None
        if targets and len(targets) == 1:
            values[key] = short.get(targets[0], targets[0])
        elif unknown or refs:
            values[key] = CREATED if unknown and created(key) else _UNKNOWN_LINK

    for key in NETWORK_ATTRIBUTES.get(resource.type, ()):
        parts = [True if m is True else m.get(key) for m in masks if m is True or isinstance(m, dict)]
        expression = configuration.expressions(address).get(key)
        if key in NETWORK_FIELDS:
            # A computed sibling (such as a subnet ID) says nothing about the public IP flag.
            parts = [item.get(NETWORK_FIELDS[key]) if isinstance(item, dict) else item
                     for part in parts for item in (part if isinstance(part, list) else [part])]
        if key != "route":
            fill(resource.attributes, key, _has_unknown(parts), expression)
            continue
        routes = resource.get(key)
        if True in parts or not isinstance(routes, list):
            if _has_unknown(parts):
                resource.attributes[key] = _UNKNOWN_LINK
            continue
        # Inline routes are a set. Never guess which gateway belongs to which destination.
        for i, route in enumerate(routes):
            if not isinstance(route, dict):
                continue
            marks = [m[i] for m in parts if isinstance(m, list) and i < len(m)]
            for name in ("cidr_block", "ipv6_cidr_block", "gateway_id"):
                unknown = any(m is True or isinstance(m, dict) and m.get(name) is True for m in marks)
                refs = nested(expression, name) if len(routes) == 1 else None
                fill(route, name, unknown, refs)


def _unknown_encryption(data: Dict[str, Any], masks: dict[str, list[Any]], resources: List[TerraformResource],
                        configuration: Optional[PlanReferences]) -> List[Diagnostic]:
    """Fill in encryption settings that a plan leaves out because they are not known yet.

    A key that the same change creates is unknown too; the configuration says which one it is, and
    the Terraform files whether it is exactly that one (`settled_by_files`).
    """
    notes: List[Diagnostic] = []
    # A replaced key keeps its address, but it is another key.
    new_keys = {str(change.get("address")) for change in data.get("resource_changes") or []
                if (change.get("change") or {}).get("actions") == ["create"]}
    for resource in resources:
        address = resource.module_address or resource.address
        unknown = [True if mask is True else mask.get("rule") if isinstance(mask, dict) else None
                   for mask in masks.get(address, ())]
        if resource.type != ENCRYPTION or not _has_unknown(unknown):
            continue
        references = _expression_references(nested(
            configuration.expressions(address).get("rule") if configuration else None,
            DEFAULT_ENCRYPTION, "kms_master_key_id"))
        keys = configuration.targets(address, references, ("aws_kms_key",)) if configuration and references else None
        key = keys[0] if keys and len(keys) == 1 and keys[0] in new_keys else _UNKNOWN_LINK
        if key != _UNKNOWN_LINK and _has_unknown(nested(unknown, DEFAULT_ENCRYPTION, "kms_master_key_id")):
            notes.append(Diagnostic("UNKNOWN_PLAN_VALUE", "Plan contains an unknown security-relevant value.",
                                    resource=address, attribute="kms_master_key_id", source_file=resource.source_file or ""))
        if True in flat(unknown) or True in flat(nested(unknown, DEFAULT_ENCRYPTION)):
            resource.attributes["rule"] = [{DEFAULT_ENCRYPTION: [
                {"sse_algorithm": _UNKNOWN_LINK, "kms_master_key_id": key}]}]
            continue
        # A bucket has one rule, so it does not matter which one a mask belongs to.
        for default in flat(nested(resource.attributes.get("rule"), DEFAULT_ENCRYPTION)):
            if isinstance(default, dict) and _has_unknown(nested(unknown, DEFAULT_ENCRYPTION, "sse_algorithm")):
                default["sse_algorithm"] = _UNKNOWN_LINK
            if isinstance(default, dict) and _has_unknown(nested(unknown, DEFAULT_ENCRYPTION, "kms_master_key_id")):
                default["kms_master_key_id"] = key
    return notes


def _relink(
    resources: List[TerraformResource], configuration: Optional[PlanReferences], aliases: Dict[str, str]
) -> None:
    links = _Links(_build_identity_index(resources), configuration, aliases,
                   {real: short for short, real in aliases.items()}, frozenset(aliases.get(r.address, r.address) for r in resources))
    buckets = [r for r in resources if r.type == "aws_s3_bucket"]
    for resource in resources:
        for (resource_type, attribute), (targets, suffix) in REFERENCE_ATTRS.items():
            if resource.type == resource_type:
                _link_attribute(resource, attribute, targets, suffix, links)
        if resource.type == "aws_apigatewayv2_route":
            _link_attribute(resource, "api_id", ("aws_apigatewayv2_api",), "id", links)
        if resource.type in ("aws_iam_role_policy", "aws_iam_policy", "aws_s3_bucket_policy"):
            _link_policy_documents(resource, buckets)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def parse_plan(data: Dict[str, Any], phase: str = "after", source: str = "plan") -> ParsedConfig:
    """Normalize one side of a plan into the standard `ParsedConfig`."""
    if phase not in ("before", "after"):
        raise ValueError(f"phase must be 'before' or 'after', not {phase!r}")

    if not isinstance(data, dict):
        raise PlanParseError("Plan must be a JSON object")
    validate_shape(data)
    source = safe_source(source)
    resources: List[TerraformResource] = []
    exposure_resources: List[TerraformResource] = []
    unsupported: List[str] = []
    aliases: Dict[str, str] = {}
    diagnostics = _unknown_diagnostics(data, source) if phase == "after" else []
    if (phase == "after" and "planned_values" not in data) or (
            phase == "before" and "prior_state" not in data and not starts_empty(data)):
        diagnostics.append(Diagnostic("PARTIAL_PLAN_SNAPSHOT",
            "This plan file only lists changed resources, so links to unchanged resources could not be checked.",
            source_file=source))

    if phase == "after" and defers(data):
        diagnostics.append(Diagnostic(
            "PARTIAL_PLAN_SNAPSHOT", "Terraform deferred some changes to a later plan, so this plan does not show them.",
            source_file=source))
    if phase == "after" and data.get("complete") is False:
        diagnostics.append(Diagnostic(
            "PARTIAL_PLAN_SNAPSHOT", "Terraform reports that this plan does not cover the whole change, "
            "for example because of -target.", source_file=source))
    diagnostics += [Diagnostic(
        FORGOTTEN, f"An old object of {address}, left behind by an earlier replacement, stays in AWS, but Terraform no "
        "longer manages it. Confirm who looks after it now.", resource=address, source_file=source)
        for address in (_forgotten_deposed(data) if phase == "after" else [])]
    unread = unread_tables(data) if phase == "after" else set()
    diagnostics += [Diagnostic(
        "UNKNOWN_PLAN_VALUE", "An unchecked default route table setting changed.",
        resource=address, source_file=source)
        for address in sorted(unread)]
    hidden = data.get(HIDDEN_VALUES) if phase == "after" else None
    diagnostics += [Diagnostic(
        "SENSITIVE_PLAN_VALUE", "A setting that Terraform marks as sensitive was left out of the plan.",
        resource=address, source_file=source)
        for address in (hidden if isinstance(hidden, list) else []) if isinstance(address, str)]

    entries = _values_resources(data, phase)
    prior = _after_moves(data, _values_resources(data, "before"))
    entries, owned = settle(entries, prior, data, phase) if phase == "after" else settle(
        prior, _values_resources(data, "after"), data, phase)
    diagnostics += [Diagnostic(
        "OWNER_GRANT_ASSUMED", "The only grant on this bucket is unchanged and is taken to be the owner's.",
        severity="info", blocks_analysis=False, resource=address, attribute="grant", source_file=source)
        for address in owned]
    if len(entries) > MAX_RESOURCES:
        raise PlanParseError(f"Plan side exceeds {MAX_RESOURCES} resources")
    inventory = {
        str(entry.get("address") or f"{entry.get('type', '')}.{entry.get('name', '')}"): str(entry.get("type") or "")
        for entry in entries if entry.get("mode", "managed") == "managed"
    }
    for entry in entries:
        if entry.get("mode", "managed") == "data":
            continue
        if entry.get("mode", "managed") != "managed":
            diagnostics.append(Diagnostic("INVALID_RESOURCE", "Plan resource mode is unsupported.", source_file=source))
            continue
        resource_type = entry.get("type") or ""
        if not resource_type:
            diagnostics.append(Diagnostic("INVALID_RESOURCE", "Plan resource type is absent.", source_file=source))
            continue
        if resource_type not in SUPPORTED_TYPES:
            if resource_type in RULE_TYPES:
                rule_address = str(entry.get("address") or "")
                if parse_address(rule_address) is None:
                    unsupported.append(f"{rule_address} (address not understood)")
            elif resource_type not in unsupported:
                unsupported.append(resource_type)
            if resource_type in ACCESS_ATTRIBUTES and entry.get("values") is None:
                diagnostics.append(Diagnostic("UNKNOWN_PLAN_VALUE", "Resource values are missing.",
                                              resource=str(entry.get("address") or ""), source_file=source))
            if resource_type in INERT_TYPES | PLAN_INERT_TYPES and "policy" in (entry.get("values") or {}):
                diagnostics.append(Diagnostic(
                    "UNSUPPORTED_CONTROL", f"A policy on {resource_type} is not evaluated.",
                    resource=str(entry.get("address") or ""), attribute="policy", source_file=source))
            _keep_for_exposure_checks(entry, source, exposure_resources)
            continue
        address = entry.get("address", "")
        if not isinstance(address, str):
            raise PlanParseError("Resource address must be a string")
        repeated = address.startswith("module.") or "[" in address
        parsed = parse_address(address) if repeated else None
        if repeated and (parsed is None or (parsed.type, parsed.name) != (resource_type, entry.get("name"))):
            unsupported.append(f"{address} (address not understood)")
            _keep_for_exposure_checks(entry, source, exposure_resources)
            continue
        short = alias(address, resource_type, inventory) if repeated else ""
        if repeated:
            aliases[short] = address
        values = entry.get("values") or {}
        if not isinstance(values, dict):
            raise PlanParseError("Resource values must be an object")
        if not repeated and address != f"{resource_type}.{entry.get('name', '')}":
            diagnostics.append(Diagnostic("INVALID_ADDRESS", "Plan resource address does not match its type/name.",
                                          resource=address, source_file=source))
        resources.append(
            TerraformResource(
                type=resource_type,
                name=entry.get("name") or "",
                attributes=copy.deepcopy(values),
                source_file=source,
                module_address=short,
            )
        )

    configuration = PlanReferences(
        (data.get("configuration") or {}).get("root_module") or {}, inventory) if phase == "after" else None
    _relink([*resources, *exposure_resources], configuration, aliases)
    if configuration:
        masks = unknown_masks(data)
        diagnostics.extend(note for entry in data.get("resource_changes") or []
                           for note in plan_notes(entry, masks, configuration))
        diagnostics.extend(
            Diagnostic(
                IMPORTED_UNCHANGED,
                f"{entry.get('address')} existed in AWS before and is only imported: the plan shows that Terraform does not "
                "change it. Its present settings were not judged as if they were new.",
                resource=str(entry.get("address")), blocks_analysis=False,
            ) if unchanged_import(entry, data) else Diagnostic(
                "UNREAD_SETTING_CHANGED",
                f"{entry.get('address')} is imported from existing AWS infrastructure. "
                "Run terraform plan and confirm Terraform does not modify or replace the existing AWS resource.",
                resource=str(entry.get("address")),
            )
            for entry in data.get("resource_changes") or []
            if (entry.get("change") or {}).get("importing") is not None and entry.get("type") not in PLAN_INERT_TYPES
            and entry.get("address")
        )
        short_names = {real: short for short, real in aliases.items()}
        actions = {str(c.get("address")): (c.get("change") or {}).get("actions") or []
                   for c in data.get("resource_changes") or []}
        for resource in [*resources, *exposure_resources]:
            real = aliases.get(resource.address, resource.address)
            _network_values(resource, real, masks.get(real, []), configuration, short_names, actions)
        diagnostics += _unknown_encryption(data, masks, exposure_resources, configuration)
    resources.sort(key=lambda r: (SUPPORTED_TYPES.index(r.type), r.name, aliases.get(r.address, "")))
    config = ParsedConfig(resources=resources, source_dir=f"{source}#{phase}",
                          unsupported=sorted(unsupported), diagnostics=diagnostics,
                          exposure_resources=exposure_resources, inventory=inventory, aliases=aliases,
                          tracked=plan_digests(entries, data.get("resource_changes") or [], phase),
                          commands=_commands(data) if phase == "after" else {}, harmless_change=harmless_change(data),
                          tags_change=changes_tags(data), forgotten=_forgotten(data) if phase == "after" else {},
                          replacements={str(c["address"]): names for c in data.get("resource_changes") or []
                                        if phase == "after" and c.get("address")
                                        and (names := replacement_settings(c.get("change") or {})) is not None})
    config.diagnostics = restore(config_diagnostics(config), aliases)
    return config


def replacement_settings(change: dict) -> list[str] | None:
    """None for other actions. A replacement may have no known cause."""
    if change.get("actions") not in (["create", "delete"], ["delete", "create"]):
        return None
    paths = change.get("replace_paths")
    # Later steps may be user-supplied map keys.
    names = {p[0] for p in paths if isinstance(p, list) and p and isinstance(p[0], str)
             and re.fullmatch(r"[a-z_][a-z0-9_]*", p[0])} if isinstance(paths, list) else set()
    before, after = change.get("before"), change.get("after")
    if isinstance(before, dict) and isinstance(after, dict) and before.get("region") != after.get("region"):
        names.add("region")
    return sorted(names)


def _commands(data: Dict[str, Any]) -> Dict[str, str]:
    """Resources this plan creates that have a provisioner; Terraform runs it when it creates them."""
    configured = set()

    def visit(module: object, prefix: str) -> None:
        if not isinstance(module, dict):
            return
        for resource in module.get("resources") or []:
            if resource.get("provisioners"):
                configured.add(prefix + str(resource.get("address") or ""))
        for name, call in (module.get("module_calls") or {}).items():
            visit(call.get("module"), f"{prefix}module.{name}.")

    visit((data.get("configuration") or {}).get("root_module"), "")
    return {
        str(entry["address"]): "created" for entry in data.get("resource_changes") or []
        if entry.get("address") and "create" in ((entry.get("change") or {}).get("actions") or [])
        and without_keys(str(entry["address"])) in configured
    }


def _keep_for_exposure_checks(entry: Dict[str, Any], source: str, kept: List[TerraformResource]) -> None:
    """Keep a resource the graph cannot model if it can be checked on its own."""
    resource_type, address, values = entry.get("type") or "", entry.get("address") or "", entry.get("values")
    if resource_type not in EXPOSURE_TYPES + SUPPORTED_TYPES or not isinstance(values, dict):
        return
    name = entry.get("name") or ""
    attributes = copy.deepcopy(values)
    if resource_type in DATABASE_TYPES:
        # Plans leave out values they do not know yet, so absent is not the default.
        attributes.setdefault("publicly_accessible", None)
    for kind, setting in (("aws_apigatewayv2_route", "authorization_type"), ("aws_api_gateway_method", "authorization")):
        if resource_type == kind:
            attributes.setdefault(setting, None)
    kept.append(TerraformResource(
        type=resource_type, name=name, attributes=attributes, source_file=source,
        module_address="" if address == f"{resource_type}.{name}" else address,
    ))


def parse_plan_file(path: PathLike, phase: str = "after") -> ParsedConfig:
    return parse_plan(load_plan(path), phase=phase, source=str(path))


def parse_plan_pair(path: PathLike) -> Tuple[ParsedConfig, ParsedConfig]:
    """Return `(before, after)` configurations from a single plan file."""
    data = load_plan(path)
    return (
        parse_plan(data, "before", source=str(path)),
        parse_plan(data, "after", source=str(path)),
    )
