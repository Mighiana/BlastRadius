"""Coverage validation for normalized resources; never evaluates Terraform."""

from collections import Counter
from dataclasses import replace
from pathlib import PurePosixPath
from ipaddress import ip_network
import re

from blastradius.parser.ingress_rules import RULE_TYPES, linked_groups, standalone_ingress
from blastradius.parser.models import Diagnostic, ParsedConfig, TerraformResource
from blastradius.parser.other_files import shown
from blastradius.parser.provider_tags import decisive
from blastradius.parser.values import (
    as_list, broad_public_ranges, evaluate_policy_document, parse_policy_document, policy_references, references,
)

SECURITY_ATTRIBUTES = {
    "aws_security_group": ("ingress",),
    "aws_instance": ("vpc_security_group_ids", "security_groups", "iam_instance_profile"),
    "aws_iam_role": ("permissions_boundary", "inline_policy", "managed_policy_arns", "assume_role_policy"),
    "aws_iam_instance_profile": ("role",),
    "aws_iam_role_policy": ("role", "policy"),
    "aws_iam_policy": ("policy",),
    "aws_iam_role_policy_attachment": ("role", "policy_arn"),
    "aws_s3_bucket": ("bucket", "arn", "acl", "tags", "policy", "grant"),
    "aws_s3_bucket_acl": ("bucket", "acl", "access_control_policy"),
    "aws_s3_bucket_policy": ("bucket", "policy"),
    "aws_s3_bucket_public_access_block": (
        "bucket", "block_public_acls", "ignore_public_acls",
        "block_public_policy", "restrict_public_buckets",
    ),
}
# Policy owners and the attributes used to link separate policies.
ACCESS_ATTRIBUTES = {
    "aws_sqs_queue": ("policy", "redrive_policy", "redrive_allow_policy"),
    "aws_sqs_queue_policy": ("policy", "queue_url"),
    "aws_secretsmanager_secret": ("policy",),
    "aws_secretsmanager_secret_policy": ("policy", "secret_arn", "block_public_policy"),
    "aws_ecr_repository": ("policy", "name"),
    "aws_ecr_repository_policy": ("policy", "repository"),
}
POLICY_CHECKED_ATTRIBUTES = {
    **ACCESS_ATTRIBUTES,
    "aws_kms_key": ("policy",), "aws_sns_topic": ("policy",),
    "aws_kms_key_policy": ("policy", "key_id"), "aws_sns_topic_policy": ("policy", "arn"),
}
POLICY_CHECKED_TYPES = frozenset(POLICY_CHECKED_ATTRIBUTES)
_REFERENCE = re.compile(r"aws_[a-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?")
_TRAVERSAL = re.compile(r"(?<![\w.-])([a-z][a-z0-9]*_[a-z0-9_]+)\.([A-Za-z_][A-Za-z0-9_-]*)\.[A-Za-z_]")
_EXPRESSION = re.compile(r"\$\{|(?:var|local|module|data|each|count)\.|\b\w+\s*\(")
_ONE_ARN = re.compile(r"(\$\{)?[a-z][a-z0-9_]*\.[A-Za-z_][\w-]*(?:\[[^\[\]{}]*\])?\.arn(?(1)\})")
TABLE_METADATA = {"id", "arn", "owner_id", "tags", "tags_all", "timeouts"}
# These checks leave the rest of each resource outside coverage.
PUBLIC_ADDRESS_SETTINGS = {
    "aws_ecs_service": "network_configuration.assign_public_ip",
    "aws_lb": "internal",
    "aws_alb": "internal",
    "aws_launch_template": "network_interfaces.associate_public_ip_address",
    "aws_launch_configuration": "associate_public_ip_address",
}
NETWORK_FIELDS = dict(path.split(".") for path in PUBLIC_ADDRESS_SETTINGS.values() if "." in path)
NETWORK_ATTRIBUTES = {
    **{kind: (path.split(".")[0],) for kind, path in PUBLIC_ADDRESS_SETTINGS.items()},
    "aws_instance": ("associate_public_ip_address",),
    "aws_subnet": ("map_public_ip_on_launch",),
    "aws_route": ("route_table_id", "destination_cidr_block", "destination_ipv6_cidr_block", "gateway_id"),
    "aws_route_table": ("route",),
    "aws_vpc": (),  # Match main table associations by VPC ID in plans.
    "aws_route_table_association": ("subnet_id", "route_table_id"),
    "aws_main_route_table_association": ("vpc_id", "route_table_id"),
    "aws_default_route_table": ("default_route_table_id", "route"),
    "aws_eip": ("instance", "network_interface"),
    "aws_eip_association": ("instance_id", "network_interface_id"),
}

INERT_TYPES = frozenset({
    "aws_vpc",
    "aws_subnet",
    "aws_route_table",
    "aws_route_table_association",
    "aws_route",
    "aws_internet_gateway",
    "aws_nat_gateway",
    "aws_eip",
    "aws_vpc_dhcp_options",
    "aws_vpc_dhcp_options_association",
    "aws_flow_log",
    "aws_cloudwatch_log_group",
    "aws_cloudwatch_metric_alarm",
    "aws_kms_alias",
    "aws_key_pair",
    "aws_ebs_volume",
    "aws_ebs_snapshot",
    "aws_volume_attachment",
    "aws_placement_group",
    "aws_db_subnet_group",
    "aws_db_parameter_group",
    "aws_db_option_group",
    "aws_ecr_repository",
    "aws_ssm_parameter",
    "aws_s3_bucket_server_side_encryption_configuration",
    "aws_acm_certificate",
    "aws_acm_certificate_validation",
    "aws_route53_zone",
    "aws_route53_record",
    "random_string",
    "random_id",
    "random_password",
    "random_pet",
    "null_resource",
    "time_sleep",
    "local_file",
    "tls_private_key",
})
"""Inert types have no edge in the reachability model, so ignoring them cannot change a result."""
PLAN_INERT_TYPES = frozenset({
    "aws_s3_bucket_versioning",
    "aws_s3_bucket_lifecycle_configuration",
    "aws_s3_bucket_logging",
    "aws_s3_bucket_metric",
    "aws_s3_bucket_intelligent_tiering_configuration",
    "aws_cloudwatch_composite_alarm",
    "aws_cloudwatch_dashboard",
    "aws_cloudwatch_event_rule",
    "aws_cloudwatch_log_metric_filter",
    "aws_cloudwatch_log_stream",
    "aws_dynamodb_table",
    "aws_kinesis_stream",
    "aws_ecs_cluster",
    "aws_elasticache_subnet_group",
    "aws_elasticache_parameter_group",
    "aws_rds_cluster_parameter_group",
    "aws_redshift_subnet_group",
    "aws_secretsmanager_secret_version",
    "aws_autoscaling_policy",
    "aws_autoscaling_schedule",
    "aws_appautoscaling_policy",
    "aws_appautoscaling_scheduled_action",
    "aws_egress_only_internet_gateway",
    "aws_main_route_table_association",
    "aws_budgets_budget",
    "aws_resourcegroups_group",
    "random_integer",
    "random_uuid",
    "random_bytes",
    "random_shuffle",
    "time_static",
    "time_offset",
    "time_rotating",
})
"""Also quiet in a plan, which says what happens to each one (parser.tracked). Terraform files do not say that."""
DATABASE_TYPES = ("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster")
DATABASE_ENGINE_PORTS = (
    ("postgres", 5432), ("mysql", 3306), ("mariadb", 3306), ("oracle", 1521), ("sqlserver", 1433),
)
# Settings of standalone security group rules that decide what they open. Their group
# and source group are left out: plans always show those as unknown for new rules.
RULE_ATTRIBUTES = {
    "aws_security_group_rule": ("type", "protocol", "from_port", "to_port", "cidr_blocks", "ipv6_cidr_blocks"),
    "aws_vpc_security_group_ingress_rule": ("ip_protocol", "from_port", "to_port", "cidr_ipv4", "cidr_ipv6"),
}
_DATABASE_ATTRIBUTES = ("publicly_accessible", "vpc_security_group_ids", "port", "engine")
VARIABLE_DEFAULT = "VARIABLE_DEFAULT_ASSUMED"
_LINK_ATTRIBUTES = {
    "aws_instance": ("vpc_security_group_ids", "security_groups", "iam_instance_profile"),
    "aws_iam_instance_profile": ("role",),
    "aws_iam_role_policy": ("role",),
    "aws_iam_role_policy_attachment": ("role", "policy_arn"),
    "aws_s3_bucket_acl": ("bucket",),
    "aws_s3_bucket_policy": ("bucket",),
    "aws_s3_bucket_public_access_block": ("bucket",),
}
_MODELED_TYPES = frozenset(SECURITY_ATTRIBUTES) | frozenset(_LINK_ATTRIBUTES) | frozenset(RULE_TYPES)


def safe_source(source: str | None) -> str:
    if not source:
        return ""
    path = PurePosixPath(source.replace("\\", "/"))
    steps = [part for part in path.parts if part != ".."]
    above = path.suffix == ".tf" and path.parts[len(path.parts) - len(steps):] == tuple(steps)   # ../modules/web/main.tf
    if path.is_absolute() or len(steps) < len(path.parts) and not above or re.match(r"^[A-Za-z]:", str(path)):
        return path.name
    return path.as_posix()


def diagnostic(resource: TerraformResource, code: str, message: str, attribute: str = "") -> Diagnostic:
    return Diagnostic(code, message, resource=resource.address, attribute=attribute,
                      source_file=safe_source(resource.source_file))


def _strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _string_list(value: object) -> bool:
    return isinstance(value, str) and bool(value) or (
        isinstance(value, list) and bool(value)
        and all(isinstance(item, str) and bool(item) for item in value)
    )


def policy_diagnostics(resource: TerraformResource, raw: object, attribute: str = "policy") -> list[Diagnostic]:
    policy, unresolved = evaluate_policy_document(raw)
    findings = []
    if unresolved:
        return [diagnostic(resource, "IAM_POLICY_EXPRESSION_UNRESOLVED",
            f"IAM policy could not be fully evaluated: {unresolved}. "
            "IAM resource relationships may be incomplete.", attribute)]
    if not policy or not isinstance(policy.get("Statement"), (dict, list)):
        return [diagnostic(resource, "INVALID_POLICY", "Policy is not a JSON object with statements.", attribute)]
    statements = as_list(policy["Statement"])
    if not statements:
        return [diagnostic(resource, "INVALID_POLICY", "Policy contains no statements.", attribute)]
    # A policy that only refuses access cannot open anything, whatever its exact effect is.
    # Taking a deny away is found when the two sides are compared.
    only_denies = all(isinstance(s, dict) and s.get("Effect") == "Deny" for s in statements)
    for statement in statements:
        if not isinstance(statement, dict):
            findings.append(diagnostic(resource, "INVALID_POLICY", "Policy statement must be an object.", attribute))
            continue
        if (statement.get("Effect") not in ("Allow", "Deny")
                or not _string_list(statement.get("Action"))
                or not _string_list(statement.get("Resource"))):
            findings.append(diagnostic(resource, "INVALID_POLICY", "Policy requires Effect, Action and Resource.", attribute))
        for construct in ("Condition", "NotAction", "NotResource", "NotPrincipal"):
            if construct in statement:
                findings.append(diagnostic(resource, "UNSUPPORTED_IAM_SEMANTICS",
                    f"{construct} is not evaluated; grants are possible permissions only.", attribute))
        if statement.get("Effect") == "Deny":
            findings.append(diagnostic(resource, "IAM_DENY_NOT_EVALUATED",
                "Explicit deny precedence is not evaluated; allow edges are conservative.", attribute))
        if resource.type == "aws_s3_bucket_policy":
            principal = statement.get("Principal")
            valid = isinstance(principal, str) and bool(principal) or (
                isinstance(principal, dict) and bool(principal)
                and all(key in ("AWS", "Service", "Federated", "CanonicalUser") and _string_list(value)
                        for key, value in principal.items())
            )
            if not valid:
                findings.append(diagnostic(resource, "INVALID_PRINCIPAL", "Bucket policy has an invalid or absent Principal.", attribute))
        for name in ("Action", "Resource", "Principal"):
            for text in _strings(statement.get(name)):
                without_refs = re.sub(r"\$\{aws_[a-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*\.arn\}", "", text)
                if _EXPRESSION.search(without_refs):
                    findings.append(diagnostic(resource, "UNRESOLVED_EXPRESSION",
                        "Policy expression is not resolved.", attribute))
        if resource.type == "aws_s3_bucket_policy":
            for text in _strings(statement.get("Principal")):
                if text != "*" and ("*" in text or "?" in text):
                    findings.append(diagnostic(resource, "INVALID_PRINCIPAL",
                        "Partial wildcard principals are not modeled as anonymous access.", attribute))
    if only_denies:
        findings = [replace(f, blocks_analysis=False) if f.code in ("UNSUPPORTED_IAM_SEMANTICS", "IAM_DENY_NOT_EVALUATED")
                    else f for f in findings]
    return findings


def _open_to_everyone(group: TerraformResource) -> bool:
    return bool(broad_public_ranges(
        cidr for rule in as_list(group.get("ingress")) if isinstance(rule, dict)
        for name in ("cidr_blocks", "ipv6_cidr_blocks") for cidr in _strings(rule.get(name))
    ))


def _database_access_is_known(database: TerraformResource, groups: dict[str, TerraformResource]) -> bool:
    """Whether the direct exposure check can fully answer "is this database public?".

    A private database is settled unless its security group is open to everyone,
    which leaves one setting between it and the internet. A public one is only
    settled when its port and every attached security group are known too.
    """
    # Redshift's default changed between provider versions, so it must be written.
    default = None if database.type == "aws_redshift_cluster" else False
    public = str(database.get("publicly_accessible", default)).strip().lower()
    attached = as_list(database.get("vpc_security_group_ids"))
    if public != "true":
        return public == "false" and not any(
            ref in groups and _open_to_everyone(groups[ref]) for ref in references(attached))
    port = database.get("port")
    engine = str(database.get("engine") or "").lower()
    port_known = (isinstance(port, int) and not isinstance(port, bool)) or port is None and (
        database.type == "aws_redshift_cluster" or not _EXPRESSION.search(engine) and any(name in engine for name, _ in DATABASE_ENGINE_PORTS))
    return port_known and bool(attached) and all(
        refs and set(refs) <= groups.keys() for refs in map(references, attached))


def _checked_database_types(config: ParsedConfig) -> set[str]:
    groups = {r.address: r for r in config.of_type("aws_security_group")}
    return {
        kind for kind in DATABASE_TYPES
        if (found := [r for r in config.exposure_resources if r.type == kind])
        and all(_database_access_is_known(r, groups) for r in found)
    }


def _ingress_diagnostics(resource: TerraformResource, ingress: object) -> list[Diagnostic]:
    if not isinstance(ingress, dict):
        return [diagnostic(resource, "INVALID_INGRESS", "Ingress must be a rule object.", "ingress")]
    findings = []
    protocol = ingress.get("protocol")
    if protocol not in ("tcp", "udp", "icmp", "icmpv6", "-1", "all", "6", "17", "1", "58", -1, 6, 17, 1, 58):
        findings.append(diagnostic(resource, "INVALID_INGRESS", "Ingress protocol is missing or unsupported.", "ingress"))
    if str(protocol) not in ("-1", "all") and any(
        not isinstance(ingress.get(port), int) or isinstance(ingress.get(port), bool)
        for port in ("from_port", "to_port")
    ):
        findings.append(diagnostic(resource, "INVALID_INGRESS", "Ingress ports must be known integers.", "ingress"))
    for name in ("cidr_blocks", "ipv6_cidr_blocks"):
        for cidr in as_list(ingress.get(name)):
            try:
                if not isinstance(cidr, str):
                    raise ValueError
                ip_network(cidr)
            except ValueError:
                findings.append(diagnostic(
                    resource, "INVALID_INGRESS",
                    f"{name} uses a variable or expression without a known value. Check the real value or use plan JSON."
                    if not re.fullmatch(r"[0-9A-Fa-f:.]+(/\d+)?", str(cidr)) else f"{name} holds something that is not a valid address range.",
                    name,
                ))
    if ingress.get("prefix_list_ids"):
        findings.append(diagnostic(resource, "UNSUPPORTED_CONTROL",
            "Prefix lists are not resolved, so who this rule lets in is not known.", "prefix_list_ids"))
    if ingress.get("security_groups") or ingress.get("self"):
        findings.append(diagnostic(resource, "UNMODELED_SG_HOP", "Security-group-to-security-group traffic is not modeled.", "ingress"))
    return findings


def _rule_diagnostics(rule: TerraformResource, groups: list[TerraformResource]) -> list[Diagnostic]:
    """What is unknown about a standalone rule that is merged into its group."""
    if rule.get("count") in (0, "0"):
        return []
    findings = [diagnostic(rule, "UNEXPANDED_RESOURCE", f"{name} is not expanded.", name)
                for name in ("count", "for_each", "dynamic") if name in rule.attributes]
    if rule.type == "aws_security_group_rule" and rule.get("type") == "egress":
        return findings
    ingress = standalone_ingress(rule)
    if ingress is None:
        return [*findings, diagnostic(rule, "INVALID_INGRESS", "Rule type must be ingress or egress.", "type")]
    source_group = rule.get("source_security_group_id") or rule.get("referenced_security_group_id")
    prefix_lists = rule.get("prefix_list_ids") or rule.get("prefix_list_id")
    findings.extend(_ingress_diagnostics(rule, {
        **ingress, "prefix_list_ids": None, "security_groups": source_group, "self": str(rule.get("self")).lower() not in ("none", "false")}))
    if prefix_lists:
        findings.append(diagnostic(rule, "UNSUPPORTED_CONTROL", "Prefix lists are not resolved.", "prefix_list_ids"))
    elif not (source_group or rule.get("self") or ingress["cidr_blocks"] or ingress["ipv6_cidr_blocks"]):
        findings.append(diagnostic(rule, "INVALID_INGRESS", "Rule source is missing or unknown.", "cidr_blocks"))
    if len(linked_groups(rule.get("security_group_id"), groups)) != 1:
        findings.append(diagnostic(rule, "UNRESOLVED_RELATIONSHIP",
            "The security group this rule belongs to is not in the model.", "security_group_id"))
    return findings


def _access_diagnostics(resource: TerraformResource) -> list[Diagnostic]:
    findings = [diagnostic(resource, "UNEXPANDED_RESOURCE", f"{name} is not expanded.", name)
                for name in ("count", "for_each", "dynamic") if name in resource.attributes]
    if resource.module_address:
        findings.append(diagnostic(resource, "UNEXPANDED_RESOURCE", "Module or indexed resource is outside coverage."))
    for name in ("redrive_policy", "redrive_allow_policy", "block_public_policy"):
        # A plan lists settings that are not set as null or "". `false` is the default of
        # block_public_policy, and the policy itself is evaluated either way.
        value = resource.get(name)
        if value in (None, "") or (name == "block_public_policy" and isinstance(value, bool)):
            continue
        findings.append(diagnostic(resource, "UNSUPPORTED_CONTROL", f"Check {name} for access changes.", name))
    return findings


def _default_diagnostics(config: ParsedConfig) -> list[Diagnostic]:
    """Settings that rely on a variable default, which uploaded files cannot confirm."""
    findings = []
    for resource in [*config.resources, *config.exposure_resources]:
        relevant = SECURITY_ATTRIBUTES.get(resource.type) or RULE_ATTRIBUTES.get(resource.type) or (
            ACCESS_ATTRIBUTES[resource.type] if resource.type in ACCESS_ATTRIBUTES else
            ("policy",) if resource.type in POLICY_CHECKED_TYPES else
            _DATABASE_ATTRIBUTES if resource.type in DATABASE_TYPES else
            ("statement",) if resource.type == "data.aws_iam_policy_document" else ())
        for name in relevant:
            for variable in config.assumed_defaults.get((resource.address, name), ()):
                files = sorted({*config.variable_files.get(variable, []), *config.variable_files.get("*", [])})
                findings.append(diagnostic(resource, VARIABLE_DEFAULT,
                    f"Assumed the value of var.{variable} from its default or automatic variable files. "
                    "Check -var, -var-file and TF_VAR_ settings."
                    + (f" Files that can set it: {shown(files)}." if files else ""), name))
    return findings


def _policy_names(policy: object) -> list[str]:
    """The resources that a policy uses. Plain text that only looks like an address is not one.

    A policy that was not read in full keeps every address in its text.
    """
    document, reason = evaluate_policy_document(policy)
    if document is None or reason:
        return references(policy)
    found = policy_references(document)
    pending: list[object] = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            found += [ref for key in node for ref in references(re.findall(r"\$\{([^}]*)\}", str(key))) if ref not in found]
            pending += node.values()
        elif isinstance(node, list):
            pending += node
    return found


def config_diagnostics(config: ParsedConfig) -> list[Diagnostic]:
    findings = list(config.diagnostics)
    inert = INERT_TYPES if config.blocks is not None else INERT_TYPES | PLAN_INERT_TYPES   # files or a plan
    addresses = Counter(r.address for r in config.resources)
    checked_databases = _checked_database_types(config)
    checked = inert | POLICY_CHECKED_TYPES | checked_databases | (NETWORK_ATTRIBUTES.keys() - PUBLIC_ADDRESS_SETTINGS.keys())
    for unsupported in config.unsupported:
        if unsupported in NETWORK_ATTRIBUTES and unsupported not in PUBLIC_ADDRESS_SETTINGS:
            message = f"Checked for changes to internet access (no reachability effect in the graph): {unsupported}"
        elif unsupported in inert:
            message = f"Outside modeled coverage (no reachability effect): {unsupported}"
        elif unsupported in POLICY_CHECKED_TYPES:
            message = f"Checked for who its policy lets in only: {unsupported}"
        elif unsupported in checked_databases:
            message = f"Checked for direct public access only (other settings and server paths are not checked): {unsupported}"
        else:
            message = f"Outside modeled coverage: {unsupported}"
        findings.append(Diagnostic(
            "UNSUPPORTED_RESOURCE",
            message,
            blocks_analysis=unsupported not in checked,
        ))
    groups = config.of_type("aws_security_group")
    for rule in config.exposure_resources:
        if rule.type in ACCESS_ATTRIBUTES:
            findings.extend(_access_diagnostics(rule))
        if rule.type in RULE_TYPES:
            findings.extend(_rule_diagnostics(rule, groups))
    findings.extend(_default_diagnostics(config))
    for resource in config.resources:
        if addresses[resource.address] > 1:
            findings.append(diagnostic(resource, "DUPLICATE_ADDRESS", "Duplicate resource address; relationships are ambiguous."))
        if resource.type in ("aws_iam_policy", "aws_iam_role_policy", "aws_s3_bucket_policy") and "policy" not in resource.attributes:
            findings.append(diagnostic(resource, "INVALID_POLICY", "Required policy document is absent.", "policy"))
        for name in ("count", "for_each", "dynamic"):
            if name in resource.attributes:
                findings.append(diagnostic(resource, "UNEXPANDED_RESOURCE", f"{name} is not expanded.", name))
        for name in SECURITY_ATTRIBUTES.get(resource.type, ()):
            if name not in resource.attributes:
                continue
            value = resource.attributes[name]
            if name == "tags":
                value = decisive(value)
            if name == "assume_role_policy":
                continue  # read by security.resource_policy
            if name == "policy":
                findings.extend(policy_diagnostics(resource, value))
            else:
                unmodeled = next((
                    match for text in _strings(value)
                    for match in _TRAVERSAL.finditer(text)
                    if match.group(1) not in _MODELED_TYPES
                ), None)
                if unmodeled is not None:
                    findings.append(diagnostic(
                        resource,
                        "UNRESOLVED_EXPRESSION",
                        f"Value depends on an unmodeled resource attribute ({unmodeled.group(1)}.{unmodeled.group(2)}).",
                        name,
                    ))
                elif any(_EXPRESSION.search(text) and not _REFERENCE.fullmatch(text) for text in _strings(value)):
                    findings.append(diagnostic(
                        resource, "UNRESOLVED_EXPRESSION",
                        "This value uses a variable or function that needs a Terraform plan JSON to check.", name,
                    ))
                elif value is None:
                    findings.append(diagnostic(
                        resource, "UNKNOWN_VALUE",
                        "Security-relevant value is null or unknown.", name,
                    ))
            for ref in _policy_names(value) if name == "policy" else references(value):
                if ref not in addresses:
                    findings.append(diagnostic(resource, "UNRESOLVED_REFERENCE", "Points to a resource that is missing from these files.", name))
        for name in ("permissions_boundary", "inline_policy", "managed_policy_arns", "grant", "access_control_policy"):
            if resource.get(name):
                findings.append(diagnostic(resource, "UNSUPPORTED_CONTROL", f"{name} is not evaluated.", name))
        if resource.type == "aws_s3_bucket" and resource.get("policy"):
            findings.append(diagnostic(resource, "UNSUPPORTED_CONTROL",
                "Inline bucket policy is not modeled; use aws_s3_bucket_policy.", "policy"))
        for name in _LINK_ATTRIBUTES.get(resource.type, ()):
            value = resource.get(name)
            optional = resource.type == "aws_instance"
            if (value or not optional) and (
                not references(value) or any(not references(v) for v in as_list(value))
            ):
                findings.append(diagnostic(resource, "UNRESOLVED_RELATIONSHIP",
                    "Relationship needs a modeled resource reference or resolved plan identity.", name))
        if resource.type == "aws_s3_bucket_public_access_block":
            linked = references(resource.get("bucket"))
            if any(other.address != resource.address and other.type == resource.type
                   and set(linked) & set(references(other.get("bucket"))) for other in config.resources):
                findings.append(diagnostic(resource, "AMBIGUOUS_CONTROL",
                    "Multiple public access blocks target the same bucket; suppression is disabled."))
        arn = resource.get("policy_arn")
        # Only the ARN of one resource is followed; a choice such as `x ? admin : read` is not.
        if resource.type == "aws_iam_role_policy_attachment" and (not references(arn) or isinstance(arn, str)
                                                                   and not _ONE_ARN.fullmatch(arn)):
            findings.append(diagnostic(resource, "EXTERNAL_POLICY", "Attached policy content is unavailable.", "policy_arn"))
        if resource.type in ("aws_s3_bucket", "aws_s3_bucket_acl") and resource.get("acl") == "authenticated-read":
            findings.append(diagnostic(resource, "AUTHENTICATED_S3_ACL",
                "ACL grants AWS authenticated users access; this is not anonymous internet access.", "acl"))
        if resource.type in ("aws_s3_bucket", "aws_s3_bucket_acl") and "acl" in resource.attributes:
            acl = resource.get("acl")
            if not isinstance(acl, str) or acl not in (
                "private", "public-read", "public-read-write", "authenticated-read",
                "aws-exec-read", "bucket-owner-read", "bucket-owner-full-control", "log-delivery-write",
            ):
                findings.append(diagnostic(resource, "INVALID_ACL", "ACL is invalid or unresolved.", "acl"))
        if resource.type == "aws_s3_bucket_public_access_block":
            for name in SECURITY_ATTRIBUTES[resource.type][1:]:
                if name in resource.attributes and not isinstance(resource.get(name), bool):
                    findings.append(diagnostic(resource, "INVALID_CONTROL", "Public access block flag must be a known boolean.", name))
        if resource.type == "aws_security_group":
            for ingress in as_list(resource.get("ingress")):
                findings.extend(_ingress_diagnostics(resource, ingress))
    return sorted(set(findings), key=lambda d: (d.code, d.resource, d.attribute, d.source_file, d.message))
