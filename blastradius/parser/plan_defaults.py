"""Values in a plan that only repeat something, or say that nothing is set.

After an apply, AWS reports settings that the code never wrote: an empty bucket
policy, the owner's own access to a bucket, or a role's list of the policies that
separate resources give it. Reading them as unknown settings would make every real
plan incomplete. A value is dropped here only when the plan itself proves that it
adds nothing.

A new resource also has settings that are unknown until apply only because the code does
not set them (`left_to_aws`). For a plain argument the plan proves that: it lists every
argument that is set. It does not list `dynamic` blocks, so an unknown `inline_policy`
stays unknown unless the Terraform files settle it (`settled_by_files`).
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any, Container, Iterable, Mapping, Optional

from blastradius.parser.coverage import POLICY_CHECKED_TYPES
from blastradius.parser.models import Diagnostic, ParsedConfig
from blastradius.parser.plan_addresses import without_keys
from blastradius.parser.provider_tags import with_all_tags
from blastradius.parser.tracked import own_by_files
from blastradius.parser.values import as_list, flat, named_resource, nested

Entry = dict[str, Any]

# What AWS gives a new resource when the code does not set these: nothing, or access for the
# owner's own account. `grant` is a block, but AWS refuses it while it creates a bucket,
# because ACLs are off for every new bucket.
_HARMLESS_DEFAULTS = {
    "aws_s3_bucket": {"acl", "arn", "bucket", "grant", "policy"},
    "aws_iam_role": {"managed_policy_arns"},
    "aws_security_group": {"ingress"},
    "aws_instance": {"iam_instance_profile", "security_groups"},
    "aws_kms_key": {"policy"},
    "aws_sns_topic": {"policy"},
    "aws_secretsmanager_secret": {"policy"},
    "aws_sqs_queue": {"policy", "redrive_policy", "redrive_allow_policy"},
}

_RULE_CIDRS = {
    "aws_security_group_rule": (("cidr_blocks", "cidr_blocks"), ("ipv6_cidr_blocks", "ipv6_cidr_blocks")),
    "aws_vpc_security_group_ingress_rule": (("cidr_ipv4", "cidr_blocks"), ("cidr_ipv6", "ipv6_cidr_blocks")),
}

# Attributes that hold a reference to another resource, and the attribute of
# the target that the HCL parser would have produced (`aws_x.y.<suffix>`).
REFERENCE_ATTRS: dict[tuple[str, str], tuple[tuple[str, ...], str]] = {
    ("aws_instance", "vpc_security_group_ids"): (("aws_security_group",), "id"),
    ("aws_instance", "security_groups"): (("aws_security_group",), "name"),
    ("aws_instance", "iam_instance_profile"): (("aws_iam_instance_profile",), "name"),
    ("aws_iam_instance_profile", "role"): (("aws_iam_role",), "name"),
    ("aws_iam_role_policy", "role"): (("aws_iam_role",), "id"),
    ("aws_iam_role_policy_attachment", "role"): (("aws_iam_role",), "id"),
    ("aws_iam_role_policy_attachment", "policy_arn"): (("aws_iam_policy",), "arn"),
    ("aws_iam_user_policy_attachment", "user"): (("aws_iam_user",), "name"),
    ("aws_iam_user_policy_attachment", "policy_arn"): (("aws_iam_policy",), "arn"),
    ("aws_iam_group_policy_attachment", "group"): (("aws_iam_group",), "name"),
    ("aws_iam_group_policy_attachment", "policy_arn"): (("aws_iam_policy",), "arn"),
    ("aws_iam_policy_attachment", "roles"): (("aws_iam_role",), "name"),
    ("aws_iam_policy_attachment", "users"): (("aws_iam_user",), "name"),
    ("aws_iam_policy_attachment", "groups"): (("aws_iam_group",), "name"),
    ("aws_iam_policy_attachment", "policy_arn"): (("aws_iam_policy",), "arn"),
    ("aws_iam_role", "managed_policy_arns"): (("aws_iam_policy",), "arn"),
    ("aws_iam_role", "permissions_boundary"): (("aws_iam_policy",), "arn"),
    ("aws_s3_bucket_acl", "bucket"): (("aws_s3_bucket",), "id"),
    ("aws_s3_bucket_policy", "bucket"): (("aws_s3_bucket",), "id"),
    ("aws_s3_bucket_public_access_block", "bucket"): (("aws_s3_bucket",), "id"),
    ("aws_s3_bucket_server_side_encryption_configuration", "bucket"): (("aws_s3_bucket",), "id"),
    ("aws_security_group_rule", "security_group_id"): (("aws_security_group",), "id"),
    ("aws_vpc_security_group_ingress_rule", "security_group_id"): (("aws_security_group",), "id"),
    ("aws_db_instance", "vpc_security_group_ids"): (("aws_security_group",), "id"),
    ("aws_redshift_cluster", "vpc_security_group_ids"): (("aws_security_group",), "id"),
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
        elif kind in POLICY_CHECKED_TYPES and values.get("policy") == "":
            del values["policy"]   # how AWS reports that there is none
        elif kind == "aws_iam_role":
            _settle_role(values, managed)
        elif kind == "aws_security_group" and phase == "after" and actions.get(address) in ([], ["no-op"], ["read"]):
            changed = [e for e in other if e.get("type") in _RULE_CIDRS
                       and set(actions.get(str(e.get("address")), [])) & {"delete", "update"}]
            values["ingress"] = _without_changed_rules(values, changed)
        settled.append({**entry, "values": values})
    return settled, owned


def left_to_aws(change: Mapping[str, Any], attribute: str, configured: Optional[Mapping[str, Any]]) -> bool:
    """Whether an unknown setting of a new resource is only a harmless default.

    `configured` holds the arguments that the code sets, or None when the plan does not say.
    Terraform marks a setting that the code leaves out as unknown as a whole, without a value.
    A `dynamic` block with unknown content has a value.
    """
    kind = change.get("type")
    detail = change.get("change") or {}
    after, unknown = detail.get("after"), detail.get("after_unknown")
    if (configured is None or attribute in configured or "create" not in (detail.get("actions") or [])
            or not isinstance(after, dict) or attribute in after
            or not isinstance(unknown, dict) or unknown.get(attribute) is not True
            or attribute not in _HARMLESS_DEFAULTS.get(str(kind), ())):
        return False
    if kind == "aws_instance":
        # A launch template can bring a role, and a server without any group gets the network's default one.
        return after.get("launch_template") == [] and (
            attribute != "security_groups" or bool(after.get("vpc_security_group_ids"))
            or bool(unknown.get("vpc_security_group_ids")) and "vpc_security_group_ids" in configured)
    return True


def starts_empty(data: Mapping[str, Any]) -> bool:
    """Whether Terraform left out the prior state because there is none yet."""
    changes = data.get("resource_changes")
    return (isinstance(data.get("terraform_version"), str) and "prior_state" not in data
            and "planned_values" in data and isinstance(changes, list) and bool(changes)
            and all((c.get("change") or {}).get("before") is None
                    and set((c.get("change") or {}).get("actions") or ["?"]) <= {"create", "read"} for c in changes))


_PLAIN_ADDRESS = re.compile(r"\$\{(aws_\w+\.[\w-]+)(\[[^\]]*\])?\.(?:id|name|arn|bucket)\}")
_WRITTEN_INDEX = re.compile(r"\[(?:\d+|\"[^\"]*\")\]")


def settled_by_files(plan: ParsedConfig, files: ParsedConfig, in_json: Container[str] = ()) -> ParsedConfig:
    """The plan without notes that the Terraform files answer.

    They show that an inline policy is not set, and that a link which is unknown until apply is the plain
    address of a resource: a plan lists only what an expression refers to, not what it makes of that, and
    not an ID that is written out beside it.
    Only for the root module: the files of other modules are not read. `in_json` names what `.tf.json` files
    declare; they are not read either, and can override a setting.
    """
    blocks = {address: block for address, block in (files.blocks or {}).items() if address not in in_json}
    # {(resource, attribute): the targets that the plan proves, by their full address}
    resolved = {(plan.aliases.get(r.address, r.address), attribute): sorted(
                    plan.aliases.get(target, target) for target in map(named_resource, as_list(r.get(attribute))))
                for r in [*plan.resources, *plan.exposure_resources] for kind, attribute in REFERENCE_ATTRS if kind == r.type}

    def key_of(rule: object) -> list[Any]:
        return flat(nested(rule, "apply_server_side_encryption_by_default", "kms_master_key_id"))

    keys = {plan.aliases.get(r.address, r.address): [
        plan.aliases.get(key, key) for key in map(named_resource, key_of(r.get("rule")))] or [""]
            for r in plan.exposure_resources if r.get("rule")}

    def settled(note: Diagnostic) -> bool:
        block = blocks.get(without_keys(note.resource))
        if note.code != "UNKNOWN_PLAN_VALUE" or block is None or block.duplicate or not isinstance(block.body, dict):
            return False
        if note.attribute == "inline_policy":
            return block.type == "aws_iam_role" and not {"dynamic", "inline_policy"} & block.body.keys()
        if note.attribute == "kms_master_key_id":
            targets, values = keys.get(note.resource, []), key_of(block.body.get("rule"))
        else:
            targets, values = resolved.get((note.resource, note.attribute), []), as_list(block.body.get(note.attribute))
        written = [_PLAIN_ADDRESS.fullmatch(str(value)) for value in values]
        if not targets or "" in targets or "dynamic" in block.body or len(written) != len(targets):
            return False
        # An index such as `count.index` is not known here, a written one is.
        return sorted(without_keys(target) for target in targets) == sorted(m[1] if m else "" for m in written) and all(
            m is not None and (m[2] is None or not _WRITTEN_INDEX.fullmatch(m[2]) or m[1] + m[2] in targets) for m in written)

    return replace(plan, diagnostics=[d for d in plan.diagnostics if not settled(d)],
                   tracked=own_by_files(plan.tracked, blocks))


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
    if "tags" in values and values["tags"] is None:
        values["tags"] = {}
    if "tags" in values:
        values["tags"] = with_all_tags(values["tags"], values.get("tags_all"))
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
