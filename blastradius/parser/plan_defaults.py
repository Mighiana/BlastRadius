"""Values in a plan that only repeat something, or say that nothing is set.

After an apply, AWS reports settings that the code never wrote: an empty bucket
policy, the owner's own access to a bucket, or a role's list of the policies that
separate resources give it. Reading them as unknown settings would make every real
plan incomplete. A value is dropped here only when the plan itself proves that it
adds nothing. Values that are unknown until apply are never dropped: a plan does not
show `dynamic` blocks, so "not set in the code" cannot be proven for them.
"""

from __future__ import annotations

import json
from typing import Any, Iterable, Mapping

from blastradius.parser.values import as_list

Entry = dict[str, Any]

_RULE_CIDRS = {
    "aws_security_group_rule": (("cidr_blocks", "cidr_blocks"), ("ipv6_cidr_blocks", "ipv6_cidr_blocks")),
    "aws_vpc_security_group_ingress_rule": (("cidr_ipv4", "cidr_blocks"), ("cidr_ipv6", "ipv6_cidr_blocks")),
}


def settle(
    entries: list[Entry], other: list[Entry], data: Mapping[str, Any], phase: str
) -> tuple[list[Entry], list[str]]:
    """One side of a plan without values that add nothing. `other` is the other side.

    Also returns the buckets whose only grant was taken to be the owner's.
    """
    actions = {str(c.get("address")): (c.get("change") or {}).get("actions") or []
               for c in data.get("resource_changes") or []}
    others = {str(e.get("address")): _values(e) for e in other}
    # The planned side still shows what AWS reported before, so it can repeat what this plan changes or deletes.
    replaced = [e for e in other if phase == "after"
                and {"delete", "update"} & set(actions.get(str(e.get("address")), []))]
    managed = [*entries, *replaced]
    # A plan does not name the owner of a bucket. Two different accounts mean one is not the owner.
    grants = [g for v in _of([*entries, *other], "aws_s3_bucket") for g in as_list(v.get("grant"))]
    one_account = len({a for a in map(_account, grants) if a}) == 1
    settled, owned = [], []
    for entry in entries:
        kind, values = entry.get("type"), _values(entry)
        if not values:
            settled.append(entry)
            continue
        values = dict(values)
        address = str(entry.get("address"))
        if kind == "aws_s3_bucket":
            grant = values.get("grant")
            if one_account and grant == (others.get(address) or {}).get("grant") and _owner_only(grant):
                values["grant"] = []
                owned.append(address)
            _settle_bucket(values, managed)
        elif kind == "aws_iam_role":
            _settle_role(values, managed)
        elif kind == "aws_security_group" and phase == "after" and actions.get(address) in ([], ["no-op"], ["read"]):
            changed = [e for e in other if e.get("type") in _RULE_CIDRS
                       and set(actions.get(str(e.get("address")), [])) & {"delete", "update"}]
            values["ingress"] = _without_changed_rules(values, changed)
        settled.append({**entry, "values": values})
    return settled, owned


def _values(entry: Mapping[str, Any]) -> Mapping[str, Any]:
    values = entry.get("values")
    return values if isinstance(values, dict) else {}


def _of(entries: Iterable[Entry], *types: str) -> list[Mapping[str, Any]]:
    return [_values(e) for e in entries if e.get("type") in types]


def _same_document(first: object, second: object) -> bool:
    try:
        return bool(first) and json.loads(str(first)) == json.loads(str(second))
    except (ValueError, RecursionError):
        return False


def _account(grant: object) -> str:
    known = isinstance(grant, dict) and grant.get("type") == "CanonicalUser" and isinstance(grant.get("id"), str)
    return grant["id"] if known else ""  # type: ignore[index]


def _settle_bucket(values: dict, managed: list[Entry]) -> None:
    # `acl` is never read back from AWS; `grant` holds the access that really exists.
    if "acl" in values and values["acl"] is None and "grant" in values:
        del values["acl"]
    policy = values.get("policy")
    names = [n for n in (values.get("id"), values.get("bucket")) if n]
    if "policy" in values and (policy == "" or any(
        p.get("bucket") in names and _same_document(policy, p.get("policy"))
        for p in _of(managed, "aws_s3_bucket_policy")
    )):
        del values["policy"]


def _owner_only(grants: object) -> bool:
    """One full-control grant to an account, which is what AWS gives the owner of every bucket."""
    if not isinstance(grants, list) or len(grants) != 1 or not isinstance(grants[0], dict):
        return False
    grant = grants[0]
    return (bool(_account(grant)) and not grant.get("uri")
            and grant.get("permissions") == ["FULL_CONTROL"])


def _settle_role(values: dict, managed: list[Entry]) -> None:
    if "permissions_boundary" in values and values["permissions_boundary"] in (None, ""):
        del values["permissions_boundary"]
    names = [n for n in (values.get("id"), values.get("name")) if n]
    policies = [p for p in _of(managed, "aws_iam_role_policy") if p.get("role") in names]
    attached = [p.get("policy_arn") for p in _of(managed, "aws_iam_role_policy_attachment") if p.get("role") in names]
    inline = values.get("inline_policy")
    if isinstance(inline, list):
        values["inline_policy"] = [p for p in inline if not _repeats(p, policies)]
    arns = values.get("managed_policy_arns")
    if isinstance(arns, list):
        values["managed_policy_arns"] = [arn for arn in arns if arn not in attached or arn is None]


def _repeats(inline: object, policies: list[Mapping[str, Any]]) -> bool:
    """Whether a separate resource gives the role this same policy, or the entry is the empty placeholder."""
    if not isinstance(inline, dict):
        return False
    if inline.get("name") == "" and inline.get("policy") == "":
        return True
    return any(p.get("name") == inline.get("name") and _same_document(inline.get("policy"), p.get("policy"))
               for p in policies)


def _without_changed_rules(group: Mapping[str, Any], changed: list[Entry]) -> object:
    """The group's ingress without ranges that belong to a separate rule this plan changes or deletes.

    The rule's new value is added from the rule itself. A row that is left empty is dropped.
    """
    ingress = group.get("ingress")
    if not isinstance(ingress, list) or not group.get("id"):
        return ingress
    rows = []
    for row in ingress:
        if not isinstance(row, dict):
            rows.append(row)
            continue
        before = row
        for entry in changed:
            rule = _values(entry)
            separate = entry.get("type") == "aws_vpc_security_group_ingress_rule"
            if rule.get("security_group_id") != group["id"] or not separate and rule.get("type") != "ingress":
                continue
            protocol = rule.get("ip_protocol" if separate else "protocol")
            if (str(protocol) != str(row.get("protocol"))
                    or (rule.get("from_port"), rule.get("to_port")) != (row.get("from_port"), row.get("to_port"))):
                continue
            for name, field in _RULE_CIDRS[str(entry["type"])]:
                own = rule.get(name)
                own = own if isinstance(own, list) else [own]
                if isinstance(row.get(field), list):
                    row = {**row, field: [c for c in row[field] if c is None or c not in own]}
        if row is before or any(row.get(name) for name in
                                ("cidr_blocks", "ipv6_cidr_blocks", "security_groups", "prefix_list_ids", "self")):
            rows.append(row)
    return rows
