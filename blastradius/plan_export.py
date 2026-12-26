"""Reduce a Terraform plan to what the analysis reads, so it can be passed between CI jobs.

    terraform show -json tfplan | python -I -m blastradius.plan_export --output plan.json

`terraform show -json` prints passwords, user data and provider settings in plain text.
The reduced plan holds resource addresses, planned actions, references and an allowlist of
settings (networks, policies, links, names and tags). Everything else is left out. A listed
setting that Terraform marks as sensitive is left out too, and the result then needs review.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from blastradius.parser.coverage import INERT_TYPES, NETWORK_ATTRIBUTES, NETWORK_FIELDS, PLAN_INERT_TYPES, POLICY_CHECKED_ATTRIBUTES, RULE_ATTRIBUTES, SECURITY_ATTRIBUTES
from blastradius.parser.harmless import HARMLESS_CHANGE, TAGS_CHANGE, changes_tags, defers, harmless_change
from blastradius.parser.provider_tags import marks_data
from blastradius.parser.limits import MAX_INPUT_BYTES
from blastradius.parser.plan_parser import (
    ENCRYPTION, HIDDEN_VALUES, KNOWN_TYPES, UNREAD_TABLES, IMPORT_UNCHANGED_MARK, replacement_settings, unchanged_import, unknown_masks, unread_tables, PlanParseError, check_plan, validate_shape,
)
from blastradius.parser.terraform_parser import EXPOSURE_TYPES
from blastradius.parser.plan_addresses import PlanReferences
from blastradius.parser.protection import REVIEW, SETTINGS, plan_review
from blastradius.parser.tracked import SECRET_TYPES, exported_settings, from_other_data
from blastradius.parser.values import DuplicateKeyError, unique_object

MAX_FULL_PLAN_BYTES = 64 * 1024 * 1024

# Settings that some check reads, for every resource type the engine knows.
KEPT_ATTRIBUTES = frozenset(
    {name for table in (SECURITY_ATTRIBUTES, POLICY_CHECKED_ATTRIBUTES, RULE_ATTRIBUTES, NETWORK_ATTRIBUTES)
     for names in table.values() for name in names}
    | {"id", "arn", "name", "bucket", "tags", "url",
       "security_group_id", "source_security_group_id", "referenced_security_group_id",
       "prefix_list_id", "prefix_list_ids", "self",
       "metadata_options", "publicly_accessible", "vpc_security_group_ids", "port", "engine", "authorization_type", "rule", "launch_template",
       "authorization", "route_key", "http_method", "api_id"}
)
# Fields inside settings that are lists of blocks.
_KEPT_FIELDS = {
    **{block: (field,) for block, field in NETWORK_FIELDS.items()},
    "route": ("cidr_block", "ipv6_cidr_block", "gateway_id"),
    "ingress": ("from_port", "to_port", "protocol", "cidr_blocks", "ipv6_cidr_blocks", "security_groups",
                "prefix_list_ids", "self"),
    "metadata_options": ("http_tokens", "http_put_response_hop_limit"),
    "launch_template": ("id", "name"),
    "rule": ("apply_server_side_encryption_by_default",),
    "apply_server_side_encryption_by_default": ("sse_algorithm", "kms_master_key_id"),
    "grant": ("id", "type", "permissions", "uri"),
    "inline_policy": ("name", "policy"),
}
_COPIED = ("format_version", "terraform_version", "complete", "errored", "applyable")
_IDENTITY = ("address", "previous_address", "mode", "type", "name", "index", "deposed")


def reduce_plan(data: Mapping[str, Any]) -> dict[str, Any]:
    """The parts of a plan that the analysis reads. Never copies an unknown field."""
    check_plan(data)
    validate_shape(data, bounded=False)
    hidden: set[str] = set()
    plan: dict[str, Any] = {name: data[name] for name in _COPIED if isinstance(data.get(name), (str, bool))}
    if defers(data):
        plan["deferred_changes"] = [
            {"reason": str(entry.get("reason") or "") if isinstance(entry, dict) else ""}
            for entry in (data["deferred_changes"] if isinstance(data["deferred_changes"], list) else [None])]
    if "planned_values" in data:
        plan["planned_values"] = _values(data["planned_values"], hidden)
    if "prior_state" in data:
        plan["prior_state"] = {"values": _values((data["prior_state"] or {}).get("values"), hidden)}
    if "resource_changes" in data:
        masks = unknown_masks(dict(data))
        configuration = PlanReferences((data.get("configuration") or {}).get("root_module") or {},
                                       [str(c.get("address")) for c in data["resource_changes"] or []])
        plan["resource_changes"] = [_change(c, hidden, masks, configuration) for c in data["resource_changes"] or []]
        for entry, kept in zip(data["resource_changes"] or [], plan["resource_changes"]):
            if unchanged_import(entry, data):
                kept["change"][IMPORT_UNCHANGED_MARK] = True
    if "proposed_unknown" in data:
        plan["proposed_unknown"] = _values(data["proposed_unknown"], hidden)
    root = (data.get("configuration") or {}).get("root_module")
    if root:
        plan["configuration"] = {"root_module": _configured_module(root)}
    # Preserve the decision without exporting arbitrary unchecked attributes.
    unread = unread_tables(dict(data))
    if unread:
        plan[UNREAD_TABLES] = sorted(unread)
    plan[HARMLESS_CHANGE] = harmless_change(data)
    plan[TAGS_CHANGE] = changes_tags(data)
    earlier = data.get(HIDDEN_VALUES)
    hidden.update(a for a in (earlier if isinstance(earlier, list) else []) if isinstance(a, str))
    if hidden:
        plan[HIDDEN_VALUES] = sorted(hidden)
    return plan


def _identity(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {name: entry[name] for name in _IDENTITY if isinstance(entry.get(name), (str, int))}


def _marked(value: object) -> bool:
    if isinstance(value, dict):
        return any(map(_marked, value.values()))
    if isinstance(value, list):
        return any(map(_marked, value))
    return value is True


def _settings(entry: Mapping[str, Any], values: object, sensitive: object, hidden: set[str]) -> object:
    if not isinstance(values, dict):
        return None
    if entry.get("mode") == "data" or entry.get("type") not in KNOWN_TYPES:
        return {}
    kind = entry.get("type")
    # Older plans may only have a settings digest for the main association.
    if (kind in INERT_TYPES | PLAN_INERT_TYPES and kind not in EXPOSURE_TYPES
            or kind == "aws_main_route_table_association" and "route_table_id" not in values):
        read: dict[str, Any] = {"policy": None} if "policy" in values else {}  # Only its presence is read.
        marks = sensitive if isinstance(sensitive, dict) else {}
        if entry.get("type") in SECRET_TYPES and sensitive is not True:   # holds only which secret it is
            read.update(exported_settings(str(entry["type"]), {k: v for k, v in values.items() if not _marked(marks.get(k))}))
        elif entry.get("type") in PLAN_INERT_TYPES and sensitive is not True and not _marked(sensitive):
            read.update(exported_settings(str(entry["type"]), values))
        return read
    kept = {}
    for name in KEPT_ATTRIBUTES & values.keys():
        if sensitive is True or isinstance(sensitive, dict) and _marked(sensitive.get(name)):
            hidden.add(str(entry.get("address")))
        elif name in SETTINGS.get(str(entry.get("type")), {}):
            # The secret policy guard is also in the policy allowlist. Preserve review for malformed values.
            if values[name] is not None and not isinstance(values[name], bool):
                hidden.add(str(entry.get("address")))
        else:
            kept[name] = _fields(name, values[name])
    every = values.get("tags_all")
    if entry.get("type") == "aws_s3_bucket" and isinstance(every, dict):   # with the default tags of the provider
        marks = {key: value for key, value in every.items() if marks_data(key)}
        # The provider computes `tags_all`, so a mark on `tags` is not repeated there.
        if marks and (_marked([sensitive.get("tags"), sensitive.get("tags_all")]) if isinstance(sensitive, dict) else _marked(sensitive)):
            hidden.add(str(entry.get("address")))
        elif marks:
            kept["tags_all"] = marks
    return dict(sorted(kept.items()))


def _fields(name: str, value: Any) -> Any:
    fields = _KEPT_FIELDS.get(name)
    if fields is None:
        return value
    if isinstance(value, list):
        return [_fields(name, item) for item in value]
    return {field: _fields(field, value[field]) for field in fields if field in value} if isinstance(value, dict) else value


def _unknown_fields(name: str, mask: Any) -> Any:
    """Which of the kept fields are unknown. Holds nothing but true and false."""
    if isinstance(mask, list):
        return [_unknown_fields(name, item) for item in mask]
    if isinstance(mask, dict) and name in _KEPT_FIELDS:
        return {field: _unknown_fields(field, mask[field]) for field in _KEPT_FIELDS[name] if field in mask}
    return _marked(mask)


def _values(values: object, hidden: set[str]) -> dict[str, Any]:
    root = values.get("root_module") if isinstance(values, dict) else None
    return {"root_module": _module(root, hidden)} if root else {}


def _module(module: Mapping[str, Any], hidden: set[str]) -> dict[str, Any]:
    kept: dict[str, Any] = {"resources": [
        {**_identity(r), "values": _settings(r, r.get("values"), r.get("sensitive_values"), hidden)}
        for r in module.get("resources") or []]}
    children = [_module(child, hidden) for child in module.get("child_modules") or []]
    return {**kept, "child_modules": children} if children else kept


def _change(entry: Mapping[str, Any], hidden: set[str], masks: Mapping[str, list[Any]],
            configuration: PlanReferences) -> dict[str, Any]:
    change = entry.get("change") or {}
    kept: dict[str, Any] = {"actions": [a for a in change.get("actions") or [] if isinstance(a, str)]}
    if names := replacement_settings(change):
        kept["replace_paths"] = [[name] for name in names]
    if reasons := plan_review(entry, masks, configuration):
        kept[REVIEW] = reasons
    if change.get("importing") is not None:
        # that it exists already, not which one it is
        importing = change["importing"]
        kept["importing"] = {"id": ""} if isinstance(importing, dict) and isinstance(importing.get("id"), str) else {}
    for side in ("before", "after"):
        if side in change:
            kept[side] = _settings(entry, change[side], change.get(f"{side}_sensitive"), hidden)
    unknown = change.get("after_unknown")
    if unknown is True:
        kept["after_unknown"] = True
    elif isinstance(unknown, dict):
        kept["after_unknown"] = {name: unknown[name] is True or [True] for name in sorted(KEPT_ATTRIBUTES & unknown.keys())
                                 if _marked(unknown[name])}
        for name in ("route", *NETWORK_FIELDS):
            if name in kept["after_unknown"]:
                kept["after_unknown"][name] = _unknown_fields(name, unknown[name])
        if entry.get("type") == ENCRYPTION and "rule" in kept["after_unknown"]:
            kept["after_unknown"]["rule"] = _unknown_fields("rule", unknown["rule"])
        if entry.get("type") in PLAN_INERT_TYPES:
            kept["after_unknown"].update(dict.fromkeys(from_other_data(unknown), True))
    return {**_identity(entry), "change": kept}


def _configured_module(module: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "resources": [
            {**_identity(r), "expressions": {
                name: _references(expression) for name, expression in sorted((r.get("expressions") or {}).items())
                if name in KEPT_ATTRIBUTES},
             **({"for_each_expression": _references(r["for_each_expression"])}
                if r.get("type") in NETWORK_ATTRIBUTES and "for_each_expression" in r else {}),
             **({"provisioners": [{}]} if r.get("provisioners") else {})}   # its presence only, never the command
            for r in module.get("resources") or []],
        "module_calls": {
            name: {"expressions": {key: _references(e) for key, e in (call.get("expressions") or {}).items()},
                   "module": _configured_module(call.get("module") or {})}
            for name, call in (module.get("module_calls") or {}).items()},
        "outputs": {
            name: {"expression": _references(output.get("expression"))}
            for name, output in (module.get("outputs") or {}).items() if isinstance(output, dict)},
    }


def _references(expression: object) -> Any:
    """The expression without literal values: only what it refers to."""
    if isinstance(expression, dict):
        kept: dict[str, Any] = {}
        for name, value in expression.items():
            if name == "references":
                kept[name] = [r for r in value if isinstance(r, str)] if isinstance(value, list) else []
            elif name != "constant_value" and isinstance(value, (dict, list)):
                kept[name] = _references(value)
        return kept
    if isinstance(expression, list):
        return [_references(item) for item in expression if isinstance(item, (dict, list))]
    return {}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m blastradius.plan_export", description=(
        "Reduce the plan JSON on standard input to what the analysis reads."))
    parser.add_argument("--output", type=Path, required=True, help="File to write the reduced plan to")
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(MAX_FULL_PLAN_BYTES + 1)
        if len(raw) > MAX_FULL_PLAN_BYTES:
            raise PlanParseError(f"Plan exceeds {MAX_FULL_PLAN_BYTES} bytes")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        text = json.dumps(reduce_plan(data), separators=(",", ":"))
        if len(text.encode()) > MAX_INPUT_BYTES:
            raise PlanParseError(f"The reduced plan still exceeds {MAX_INPUT_BYTES} bytes")
        args.output.write_text(text, encoding="utf-8")
    except PlanParseError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (ValueError, RecursionError, DuplicateKeyError, OSError, AttributeError, TypeError) as error:
        # No detail: the message of a JSON error can quote the plan.
        print(f"error: the plan could not be reduced ({type(error).__name__})", file=sys.stderr)
        return 2
    print(f"Reduced plan: {len(raw)} to {len(text.encode())} bytes")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
