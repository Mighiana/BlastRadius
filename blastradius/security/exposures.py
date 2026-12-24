"""Named exposures that are dangerous without a complete attack path.

The graph answers "what can the internet reach through these relationships?".
Some changes are worth naming on their own: a database given a public address, a
function URL without sign-in, an administrator policy, or SSH opened by a
standalone security-group rule. These checks look at one resource at a time, so
they also work for resources whose surroundings are outside the model.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Iterable, List, Optional

from blastradius.parser.coverage import DATABASE_ENGINE_PORTS, DATABASE_TYPES
from blastradius.parser.ingress_rules import linked_groups, standalone_ingress
from blastradius.parser.models import ParsedConfig, Risk, TerraformResource
from blastradius.parser.values import as_list, parse_policy_document, policy_statements
from blastradius.security import rules

PUBLIC_DATABASE = "public_database"
PUBLIC_FUNCTION = "public_function"
ADMIN_PERMISSIONS = "admin_permissions"
PUBLIC_ADMIN_PORT = "public_admin_port"
MARKER_REMOVED = "sensitive_marker_removed"
ALL_REMOVED = "all_resources_removed"
PROTECTED_REMOVED = "protected_resource_removed"

_DATABASE_PORTS = (1433, 1521, 3306, 5432, 5439)
_POLICY_TYPES = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")
_ATTACHMENT_TYPES = (
    "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment",
)
_ADMIN_POLICY_SUFFIX = ":aws:policy/AdministratorAccess"


@dataclass(frozen=True)
class ExposureFinding:
    """One dangerous setting, and the resource block that contains it."""

    kind: str
    title: str
    detail: str
    current: str
    fix: str
    severity: Risk
    resource: str
    # What was exposed. Differs from `resource` when a separate rule exposes a
    # group, so moving a rule between blocks is not mistaken for a new exposure.
    subject: str
    scope: str = ""
    # The attack graph already scores this exposure through an edge.
    in_graph: bool = False


def exposure_findings(config: ParsedConfig) -> List[ExposureFinding]:
    """Every named exposure in one configuration, in a stable order."""
    groups = [r for r in _all(config) if r.type == "aws_security_group"]
    graph_groups = {r.address for r in config.of_type("aws_security_group")}
    effective = {r.address: r for r in with_standalone_ingress(groups, _all(config))}
    findings: List[ExposureFinding] = []
    for group in effective.values():
        findings.extend(_admin_port_findings(group, group.address in graph_groups))
    for resource in _all(config):
        if _disabled(resource):
            continue
        rule = standalone_ingress(resource)
        if rule is not None and _linked_group(resource, groups) is None:
            findings.extend(_admin_port_findings(
                TerraformResource("aws_security_group", "", {"ingress": [rule]}, module_address=resource.address), False))
        elif resource.type in DATABASE_TYPES:
            findings.extend(_database_findings(resource, list(effective.values())))
        elif resource.type == "aws_lambda_function_url":
            findings.extend(_function_url_findings(resource))
        else:
            findings.extend(_admin_permission_findings(resource))
    unique = {(f.kind, f.subject, f.scope): f for f in findings}
    return sorted(unique.values(), key=lambda f: (-f.severity.rank, f.kind, f.subject, f.scope))


def new_findings(before: Iterable[ExposureFinding], after: Iterable[ExposureFinding]) -> List[ExposureFinding]:
    """Exposures that are absent from `before`, or were less severe there."""
    known = {(f.kind, f.subject, f.scope): f.severity.rank for f in before}
    return [f for f in after if known.get((f.kind, f.subject, f.scope), -1) < f.severity.rank]


def marker_removed_finding(bucket: str) -> ExposureFinding:
    """The change itself stopped marking a bucket sensitive, which hides paths to it."""
    return ExposureFinding(
        kind=MARKER_REMOVED,
        title=f"{bucket} is no longer marked as sensitive",
        detail="Its sensitive tag was removed or changed, so paths to it no longer count as critical.",
        current="No recognized sensitive tag",
        fix="Restore the tag, or confirm that the bucket no longer holds sensitive data.",
        severity=Risk.HIGH, resource=bucket, subject=bucket,
    )


def all_removed_finding(count: int) -> ExposureFinding:
    """Every managed resource is gone; an empty result is not evidence of safety."""
    return ExposureFinding(
        kind=ALL_REMOVED,
        title="All Terraform resources were removed",
        detail=(f"The baseline has {count} managed resource{'' if count == 1 else 's'} or module calls and "
                "the change has none, so there is nothing left to analyze."),
        current="No managed resources",
        fix="Confirm that deleting or abandoning every resource is intended, and that the right directory was analyzed.",
        severity=Risk.HIGH, resource="", subject="*",
    )


def protected_removed_finding(address: str, what: str) -> ExposureFinding:
    """A data-holding resource leaves this configuration without a `moved` block."""
    return ExposureFinding(
        kind=PROTECTED_REMOVED,
        title=f"{address} was removed",
        detail=(f"This {what} is no longer in the configuration. Terraform will destroy it, or stop managing it "
                "if a `removed` block keeps it."),
        current="Not present after the change",
        fix="Confirm the removal is intended, or add a `moved` block if the resource was renamed.",
        severity=Risk.HIGH, resource=address, subject=address,
    )


def _all(config: ParsedConfig) -> List[TerraformResource]:
    return [*config.resources, *config.exposure_resources]


def _disabled(resource: TerraformResource) -> bool:
    return resource.get("count") in (0, "0")


def _is_true(value: object) -> bool:
    return value is True or isinstance(value, str) and value.strip().lower() == "true"


# --- security groups -------------------------------------------------------

def with_standalone_ingress(
    groups: List[TerraformResource], resources: List[TerraformResource]
) -> List[TerraformResource]:
    """Copies of `groups` whose ingress also includes their standalone rules."""
    extra: dict[str, list] = {}
    for resource in resources:
        rule = standalone_ingress(resource)
        if rule is None or _disabled(resource):
            continue
        group = _linked_group(resource, groups)
        if group is not None:
            extra.setdefault(group.address, []).append(rule)
    return [
        replace(group, attributes={**group.attributes, "ingress": as_list(group.get("ingress")) + extra[group.address]})
        if group.address in extra else group
        for group in groups
    ]


def _linked_group(rule: TerraformResource, groups: List[TerraformResource]) -> Optional[TerraformResource]:
    linked = linked_groups(rule.get("security_group_id"), groups)
    return linked[0] if len(linked) == 1 else None


def _audience(ingress: rules.IngressFinding) -> str:
    return "the whole internet" if ingress.covers_everyone else "a very large part of the internet"


def _admin_port_findings(group: TerraformResource, in_graph: bool) -> List[ExposureFinding]:
    findings = []
    for ingress in rules.public_ingress_findings(group):
        if not ingress.is_admin_port:
            continue
        all_traffic = ingress.protocol in ("-1", "all")
        opened = "Every port, including SSH and RDP," if all_traffic else (
            f"{rules.ADMIN_PORTS[rules.covered_admin_port(ingress.from_port, ingress.to_port)]} access")
        source = ingress.source or group.address
        findings.append(ExposureFinding(
            kind=PUBLIC_ADMIN_PORT,
            title=f"{opened} is open to {_audience(ingress)} on {source}",
            detail=(f"Anyone on the internet can try to log in ({ingress.cidr})." if ingress.covers_everyone
                    else f"Millions of unknown computers can try to log in ({ingress.cidr})."),
            current=ingress.source_block,
            fix="Allow only your office or VPN address range, or use SSM Session Manager.",
            severity=Risk.HIGH,
            resource=source,
            subject=group.address,
            scope=f"{ingress.cidr} {ingress.protocol} {ingress.from_port}-{ingress.to_port}",
            in_graph=in_graph,
        ))
    return findings


# --- databases -------------------------------------------------------------

def _database_findings(database: TerraformResource, groups: List[TerraformResource]) -> List[ExposureFinding]:
    if not _is_true(database.get("publicly_accessible")):
        return []
    ports = _database_ports(database)
    opened_by = next((
        ingress for group in linked_groups(database.get("vpc_security_group_ids"), groups)
        for ingress in rules.public_ingress_findings(group)
        if ingress.protocol in ("-1", "all") or ingress.protocol in ("tcp", "6")
        and any(ingress.from_port <= port <= ingress.to_port for port in ports)
    ), None)
    if opened_by is not None:
        title = f"Database {database.address} is open to {_audience(opened_by)}"
        detail = f"It has a public address and its security group allows {opened_by.cidr} on {opened_by.port_label}."
    else:
        title = f"Database {database.address} is set to be publicly accessible"
        detail = "It has a public address. No open security group was found for it, so check who can connect."
    return [ExposureFinding(
        kind=PUBLIC_DATABASE, title=title, detail=detail,
        current="publicly_accessible = true",
        fix="Set publicly_accessible = false and connect through a private network or VPN.",
        severity=Risk.CRITICAL if opened_by is not None else Risk.HIGH,
        resource=database.address, subject=database.address,
    )]


def _database_ports(database: TerraformResource) -> tuple[int, ...]:
    port = database.get("port")
    if isinstance(port, int) and not isinstance(port, bool):
        return (port,)
    if database.type == "aws_redshift_cluster":
        return (5439,)
    engine = str(database.get("engine") or "").lower()
    return next(((number,) for name, number in DATABASE_ENGINE_PORTS if name in engine), _DATABASE_PORTS)


# --- functions -------------------------------------------------------------

def _function_url_findings(url: TerraformResource) -> List[ExposureFinding]:
    if str(url.get("authorization_type") or "").upper() != "NONE":
        return []
    return [ExposureFinding(
        kind=PUBLIC_FUNCTION,
        title=f"Lambda URL {url.address} does not require sign-in",
        detail="AWS does not check who is calling, so the function must do its own sign-in checks.",
        current='authorization_type = "NONE"',
        fix='Use authorization_type = "AWS_IAM" unless this is meant to be a public endpoint.',
        severity=Risk.HIGH, resource=url.address, subject=url.address,
    )]


# --- administrator permissions ---------------------------------------------

def _admin_permission_findings(resource: TerraformResource) -> List[ExposureFinding]:
    current = ""
    if resource.type in _POLICY_TYPES:
        if any(_grants_everything(s.get("Effect"), s.get("Action"), s.get("Resource"))
               for s in policy_statements(parse_policy_document(resource.get("policy")))):
            current = '"Action": "*", "Resource": "*"'
    elif resource.type == "data.aws_iam_policy_document":
        if any(isinstance(s, dict) and not s.get("principals")
               and _grants_everything(s.get("effect", "Allow"), s.get("actions"), s.get("resources"))
               for s in as_list(resource.get("statement"))):
            current = 'actions = ["*"], resources = ["*"]'
    elif resource.type in _ATTACHMENT_TYPES:
        if str(resource.get("policy_arn") or "").endswith(_ADMIN_POLICY_SUFFIX):
            current = "policy_arn = AdministratorAccess"
    elif resource.type == "aws_iam_role":
        if any(str(arn).endswith(_ADMIN_POLICY_SUFFIX) for arn in as_list(resource.get("managed_policy_arns"))):
            current = "managed_policy_arns includes AdministratorAccess"
    if not current:
        return []
    return [ExposureFinding(
        kind=ADMIN_PERMISSIONS,
        title=f"{resource.address} gives full administrator access",
        detail="Whoever gets these permissions can read, change or delete everything in the AWS account.",
        current=current,
        fix="List only the actions and resources that are really needed.",
        severity=Risk.HIGH, resource=resource.address, subject=resource.address,
    )]


def _grants_everything(effect: object, actions: object, resources: object) -> bool:
    return (effect == "Allow" and any(a in ("*", "*:*") for a in as_list(actions))
            and "*" in as_list(resources))
