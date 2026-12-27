"""What an IAM identity may do outside the parts the attack graph follows.

The graph follows S3 access. Every other permission is either on a short list
of harmless actions, or it is named here so that a person looks at it: an
action nobody modeled must never look like an action that was checked.
"""

from __future__ import annotations

from typing import Callable, Iterable

from blastradius.parser.models import Diagnostic, ParsedConfig, TerraformResource
from blastradius.parser.values import as_list, parse_policy_document, policy_statements, references
from blastradius.security import rules
from blastradius.security.resource_policy import Grant

ACTIONS_NOT_MODELED = "ACTIONS_NOT_MODELED"

# Actions that neither read data, change resources nor hand out access. Names are exact unless
# every action under the prefix is harmless. `ec2:Describe*` is not here: it covers instance
# user data, which often holds passwords.
HARMLESS_ACTIONS = tuple(action.lower() for action in (
    "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "logs:PutRetentionPolicy",
    "logs:DescribeLogGroups", "logs:DescribeLogStreams",
    "cloudwatch:PutMetricData", "cloudwatch:GetMetricData", "cloudwatch:GetMetricStatistics",
    "cloudwatch:ListMetrics", "cloudwatch:DescribeAlarms",
    "xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets",
    "xray:GetSamplingStatisticSummaries",
    "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeTags", "ec2:DescribeRegions",
    "ec2:DescribeAvailabilityZones", "ec2:DescribeVolumes", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
    "ec2:DescribeVpcs", "ec2:DescribeNetworkInterfaces", "ec2:DescribeImages", "ec2:DescribeRouteTables",
    "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeAutoScalingInstances",
    "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTargetGroups",
    "elasticloadbalancing:DescribeTargetHealth",
    "ecr:GetAuthorizationToken", "sts:GetCallerIdentity", "s3:ListAllMyBuckets", "s3:GetBucketLocation",
    "ssm:UpdateInstanceInformation", "ssmmessages:*", "ec2messages:*",
))
# Permissions that can be turned into other permissions, whoever holds them.
_POWER = ("iam:*", "sts:assumerole*", "organizations:*", "sso:*", "lambda:updatefunctioncode",
          "lambda:addpermission", "ssm:sendcommand", "ssm:startsession")
# The graph follows reads of the buckets in the input. Changing or deleting objects is named here.
_S3_READS = ("s3:get", "s3:list", "s3:head")
_IAM_READS = ("iam:get", "iam:list", "iam:generate", "iam:simulate")

_IDENTITY_POLICIES = ("aws_iam_role_policy", "aws_iam_policy", "aws_iam_user_policy", "aws_iam_group_policy")
_HOLDERS = {
    "aws_iam_role_policy": "role", "aws_iam_user_policy": "user", "aws_iam_group_policy": "group",
    "aws_iam_role_policy_attachment": "role", "aws_iam_user_policy_attachment": "user",
    "aws_iam_group_policy_attachment": "group",
}


def disabled(resource: TerraformResource) -> bool:
    return resource.get("count") in (0, "0")


def _all(config: ParsedConfig) -> list[TerraformResource]:
    return [r for r in [*config.resources, *config.exposure_resources] if not disabled(r)]


def holders(config: ParsedConfig) -> dict[str, list[TerraformResource]]:
    """{who gets the permissions: the policies}. A policy with no known holder stands for itself."""
    resources = _all(config)
    policies = {r.address: r for r in resources if r.type in _IDENTITY_POLICIES}
    found: dict[str, list[TerraformResource]] = {}
    held = set()
    for resource in resources:
        link = _HOLDERS.get(resource.type)
        if link is None:
            continue
        granted = [resource] if resource.address in policies else [
            policies[ref] for ref in references(resource.get("policy_arn")) if ref in policies]
        for who in references(resource.get(link)):
            for policy in granted:
                held.add(policy.address)
                known = found.setdefault(who, [])
                if policy not in known:
                    known.append(policy)
    for address, policy in policies.items():
        if address not in held:
            found.setdefault(address, []).append(policy)
    return found


def _covered(action: str, patterns: Iterable[str]) -> bool:
    """Whether `patterns` include everything `action`, itself perhaps a pattern, allows."""
    for pattern in patterns:
        if action == pattern or "*" not in action and "?" not in action and rules.aws_pattern_matches(action, pattern):
            return True
        if pattern.endswith("*") and action.startswith(pattern[:-1]):
            return True
    return False


def powerful(action: str) -> bool:
    if action.startswith(_IAM_READS):
        return False
    return action == "*" or _covered(action, _POWER) or any(
        rules.aws_pattern_matches(name, action) for name in
        ("iam:passrole", "sts:assumerole", "lambda:updatefunctioncode", "ssm:sendcommand"))


def _statement_grant(statement: dict, buckets: list[TerraformResource]) -> Grant | None:
    """The part of one Allow that the graph does not follow and that is not harmless."""
    if statement.get("Effect") != "Allow":
        return None
    # Not `str(r)`: the value remembers which references it really came from.
    resources = [r if isinstance(r, str) else str(r) for r in as_list(statement.get("Resource"))] or ["*"]
    actions = [a.lower() for a in as_list(statement.get("Action")) if isinstance(a, str)]
    if "NotAction" in statement:
        actions.append("*")   # everything except a list: the exception is not evaluated
    if any(a in ("*", "*:*") for a in actions) and "*" in resources and "NotAction" not in statement:
        return None   # reported as full administrator access
    if all(r != "*" and any(rules.bucket_resource_matches([r], b) for b in buckets) for r in resources):
        actions = ["s3:*" if a in ("*", "*:*") else a for a in actions]   # nothing else can be done to a bucket
    followed = any(rules.bucket_resource_matches(resources, b) for b in buckets)
    left = [a for a in actions if not _covered(a, HARMLESS_ACTIONS)
            and not (followed and a.startswith(_S3_READS))]
    if not left:
        return None
    return Grant(("holder",), tuple(dict.fromkeys(left)), tuple(resources), _limits(statement))


def _limits(statement: dict) -> tuple[tuple[str, str, tuple[str, ...]], ...]:
    conditions = statement.get("Condition")
    return tuple(sorted(
        (str(op).lower(), str(key).lower(), tuple(str(v) for v in as_list(values)))
        for op, keys in conditions.items() if isinstance(keys, dict) for key, values in keys.items()
    )) if isinstance(conditions, dict) else ()


def _objects(pattern: str, bucket: TerraformResource) -> str | None:
    """The objects of this bucket that a resource pattern names, however the bucket is written: `/exports/*`."""
    if pattern == "*":
        return "/*"
    if rules.bucket_resource_matches([pattern], bucket, objects_only=True):
        return "/" + pattern.partition("/")[2]
    # `arn:aws:s3:::name*` has no slash and still names every object.
    return "/*" if pattern.endswith("*") and rules.bucket_resource_matches([pattern], bucket) else None


def object_reads(config: ParsedConfig, only_sensitive: bool) -> dict[tuple[str, str], list[Grant]]:
    """{(who, bucket): what may be read from it}. `only_sensitive` also leaves out access to all storage, which is a finding of its own."""
    buckets = [r for r in _all(config) if r.type == "aws_s3_bucket" and (not only_sensitive or rules.is_sensitive_bucket(r))]
    found: dict[tuple[str, str], list[Grant]] = {}
    for who, policies in holders(config).items():
        for policy in policies:
            for statement in policy_statements(parse_policy_document(policy.get("policy"))):
                actions = [a for a in as_list(statement.get("Action")) if isinstance(a, str)]
                reads = tuple(name for name in ("s3:getobject", "s3:getobjectversion")
                              if any(rules.aws_pattern_matches(name, action.lower()) for action in actions))
                if statement.get("Effect") != "Allow" or not reads:
                    continue
                patterns = [r if isinstance(r, str) else str(r) for r in as_list(statement.get("Resource"))]
                if only_sensitive and any(p.strip() in ("*", "arn:aws:s3:::*", "arn:aws:s3:::*/*") for p in patterns):
                    continue
                for bucket in buckets:
                    objects = dict.fromkeys(o for p in patterns if (o := _objects(p, bucket)) is not None)
                    if objects:
                        found.setdefault((who, bucket.address), []).append(
                            Grant(("holder",), reads, tuple(objects), _limits(statement)))
    return found


def grants(policies: Iterable[TerraformResource], config: ParsedConfig) -> dict[str, list[Grant]]:
    """{policy address: grants} for the permissions nobody checked."""
    buckets = [r for r in config.resources if r.type == "aws_s3_bucket"]
    found: dict[str, list[Grant]] = {}
    for policy in policies:
        for statement in policy_statements(parse_policy_document(policy.get("policy"))):
            grant = _statement_grant(statement, buckets)
            if grant is not None:
                found.setdefault(policy.address, []).append(grant)
    return found


def spelling(policies: Iterable[TerraformResource]) -> dict[str, str]:
    """{action in lower case: the action as the policy writes it}."""
    return {a.lower(): a for policy in policies for s in policy_statements(parse_policy_document(policy.get("policy")))
            for a in as_list(s.get("Action")) if isinstance(a, str)}


def role_reach(config: ParsedConfig, is_open: Callable[[TerraformResource], bool]) -> dict[str, bool]:
    """{role: whether a server open to the internet uses it}; a role whose users are not all known is left out."""
    resources = _all(config)
    groups = {r.address: r for r in resources if r.type == "aws_security_group"}
    profiles = [r for r in resources if r.type == "aws_iam_instance_profile"]
    reach: dict[str, bool] = {}
    for server in resources:
        if server.type != "aws_instance":
            continue
        attached = references(server.get("vpc_security_group_ids")) + references(server.get("security_groups"))
        opened = any(ref in groups and is_open(groups[ref]) for ref in attached)
        for role in rules.instance_role_addresses(server, profiles):
            reach[role] = reach.get(role, False) or opened
    for resource in resources:
        if resource.type == "aws_iam_role" and reach.get(resource.address) is False and not _only_servers(resource):
            del reach[resource.address]
    return reach


def _only_servers(role: TerraformResource) -> bool:
    """Whether the trust policy lets EC2 servers use the role and nobody else."""
    allows = [s for s in policy_statements(parse_policy_document(role.get("assume_role_policy")))
              if s.get("Effect") == "Allow"]
    return bool(allows) and all(
        isinstance(p := s.get("Principal"), dict) and set(p) == {"Service"}
        and as_list(p["Service"]) == ["ec2.amazonaws.com"] for s in allows)


def matters_everywhere(grant: Grant, config: ParsedConfig) -> tuple[str, ...]:
    """The actions that need a look even when only private servers have them: more power, or changes to marked data."""
    marked = any(rules.is_sensitive_bucket(r) and rules.bucket_resource_matches(list(grant.resources), r)
                 for r in config.resources if r.type == "aws_s3_bucket")
    return tuple(a for a in grant.actions if powerful(a) or marked and a.startswith("s3:"))


def private_role_notes(config: ParsedConfig, reach: dict[str, bool]) -> list[Diagnostic]:
    """Say which permissions were not judged for a role that only private servers use."""
    notes = []
    for who, policies in holders(config).items():
        if reach.get(who) is not False:
            continue
        actions = sorted({a for found in grants(policies, config).values() for g in found
                          for a in set(g.actions) - set(matters_everywhere(g, config))})
        if actions:
            shown = ", ".join(actions[:5]) + (f" and {len(actions) - 5} more" if len(actions) > 5 else "")
            notes.append(Diagnostic(
                ACTIONS_NOT_MODELED, f"Permissions ({shown}) were not checked because no internet-facing server uses this role.",
                severity="info", blocks_analysis=False, resource=who, attribute="policy"))
    return notes
