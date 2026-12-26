"""Remediation suggestions and safer-Terraform generation.

Nothing here talks to AWS. We only rewrite local Terraform text and hand back a
patch, so the "generate fix -> re-analyze -> path eliminated" loop is completely
offline and repeatable.
"""

from __future__ import annotations

import difflib
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple

from blastradius.parser.file_names import configuration_files
from blastradius.parser.limits import read_bounded
from blastradius.parser.models import INTERNET_ID, NodeType, ParsedConfig, Relationship, Risk
from blastradius.parser.plan_addresses import restore
from blastradius.parser.local_modules import module_files
from blastradius.parser.variable_files import variable_file_paths
from blastradius.security import exposures, hcl_edit, rules

# The CIDR we recommend instead of 0.0.0.0/0 for administrative access.
RECOMMENDED_ADMIN_CIDR = "10.0.0.0/24"


@dataclass
class Recommendation:
    """A single human-readable remediation suggestion."""

    title: str
    detail: str
    current: str
    recommended: str
    severity: Risk = Risk.HIGH
    resource: str = ""


@dataclass
class RemediationPlan:
    """Recommendations plus the rewritten Terraform, if we could generate it."""

    recommendations: List[Recommendation] = field(default_factory=list)
    patched_files: dict[str, str] = field(default_factory=dict)
    diff: str = ""

    @property
    def can_autofix(self) -> bool:
        return bool(self.patched_files)


def guidance(finding: exposures.ExposureFinding) -> str:
    """Policy changes require the owner to confirm the intended access."""
    if finding.kind == exposures.ADMIN_PERMISSIONS:
        return "Check who receives administrator access and limit each grant to required actions and resources."
    if finding.kind.endswith("_role_trust"):
        return finding.fix + " Check who can assume the role and which conditions apply."
    if finding.kind.endswith(("_kms_policy", "_sns_policy")):
        return finding.fix + " Check each principal, allowed action and source condition."
    return finding.fix


def recommend(config: ParsedConfig, graph=None) -> List[Recommendation]:
    """Produce remediation recommendations for a parsed configuration."""
    recommendations: List[Recommendation] = []

    for sg in config.of_type("aws_security_group"):
        for finding in rules.public_ingress_findings(sg):
            scope = "administrative access" if finding.is_admin_port else "inbound access"
            recommendations.append(
                Recommendation(
                    title=f"Restrict {finding.port_label} on {sg.address}",
                    detail=(
                        f"The security group grants {scope} from {finding.cidr}, which means "
                        f"{'any host' if finding.covers_everyone else 'millions of hosts'} on the internet can attempt to connect. Limit the CIDR to "
                        "your corporate or VPC range, or place the instance behind a bastion "
                        "host / SSM Session Manager."
                    ),
                    current=f"cidr_blocks = {finding.cidr_list}",
                    recommended=f'cidr_blocks = ["{RECOMMENDED_ADMIN_CIDR}"]  # example: use your own trusted ranges',
                    severity=finding.risk,
                    resource=sg.address,
                )
            )

    index = rules.ResourceIndex.build(config.resources)
    for bucket in config.of_type("aws_s3_bucket"):
        for public_bucket in rules.public_bucket_findings(bucket, config.resources, index):
            sensitive = " It is also tagged as holding sensitive data." if rules.is_sensitive_bucket(bucket) else ""
            recommendations.append(
                Recommendation(
                    title=f"Remove public access from {bucket.address}",
                    detail=(
                        f"{public_bucket.reason}. Review the modeled public grant and its "
                        f"conditions.{sensitive} Use a private ACL and serve "
                        "public content through CloudFront with an origin access identity."
                    ),
                    current=public_bucket.evidence,
                    recommended='acl = "private"',
                    severity=Risk.CRITICAL if rules.is_sensitive_bucket(bucket) else public_bucket.risk,
                    resource=public_bucket.terraform_resource,
                )
            )

    for control in config.of_type(hcl_edit.ACCESS_BLOCK):
        for flag in hcl_edit.ACCESS_FLAGS:
            if control.get(flag) is False:
                recommendations.append(Recommendation(
                    title=f"Review {flag} on {control.address}",
                    detail="Check the bucket ACL and policy for public grants before disabling this safeguard.",
                    current=f"{flag} = false", recommended=f"Review the previous value of {flag}.",
                    resource=control.address,
                ))

    for policy in config.of_type("aws_iam_role_policy", "aws_iam_policy"):
        for s3_access in rules.s3_access_findings(policy.get("policy")):
            if not (s3_access.targets_all_buckets or s3_access.has_wildcard_action):
                continue
            recommendations.append(
                Recommendation(
                    title=f"Narrow S3 permissions on {policy.address}",
                    detail=(
                        "The policy contains a broad S3 grant; effective access also depends "
                        "on unmodeled denies, conditions and boundaries. Scope the statement to the "
                        "specific bucket ARNs and the minimum actions required."
                    ),
                    current=f'"Action": {s3_access.actions}, "Resource": "*"',
                    recommended='"Action": ["s3:GetObject"], "Resource": ["<specific-bucket-arn>/*"]',
                    severity=s3_access.risk,
                    resource=policy.address,
                )
            )

    for exposure in exposures.exposure_findings(config):
        if exposure.resource == exposure.subject and exposure.in_graph:
            continue  # the inline rule is already covered above
        recommendations.append(
            Recommendation(
                title=exposure.title, detail=exposure.detail, current=exposure.current,
                recommended=guidance(exposure), severity=exposure.severity, resource=exposure.resource,
            )
        )

    if graph is not None:
        internet_reachable = _descendants(graph)
        for source, target, data in graph.edges(data=True):
            edge = data["edge"]
            if edge.relationship != Relationship.CONTAINS:
                continue
            if graph.nodes[target]["node"].type != NodeType.SENSITIVE_DATA:
                continue
            if source in internet_reachable:
                # A public ACL or policy exposes the bucket itself; no role is involved.
                public = graph.has_edge(INTERNET_ID, source)
                route = "directly from the internet" if public else "from an internet-exposed role"
                recommendations.append(
                    Recommendation(
                        title=f"Optional hardening: add defence in depth around {graph.nodes[source]['node'].name}",
                        detail=(
                            f"This bucket holds data marked sensitive and is reachable {route}. "
                            "Fix that access first. Then consider a VPC endpoint policy, bucket "
                            "policy conditions (aws:SourceVpce) and server-side encryption with "
                            "a dedicated KMS key."
                        ),
                        current=f"bucket reachable {route}",
                        recommended="restrict bucket policy to a VPC endpoint",
                        severity=Risk.HIGH,
                        resource=source,
                    )
                )

    recommendations.sort(key=lambda r: -r.severity.rank)
    return restore(recommendations, config.aliases)


def _descendants(graph) -> set:
    import networkx as nx

    return nx.descendants(graph, INTERNET_ID) if graph.has_node(INTERNET_ID) else set()


def patch_public_admin_cidrs(
    source: str, replacement_cidr: str = RECOMMENDED_ADMIN_CIDR
) -> Tuple[str, int]:
    """Restrict internet-open administrative ingress.

    Only `ingress` blocks reaching port 22/3389 (or all protocols) are rewritten:
    public `egress` is normal, and a deliberately public listener on 443 must not
    be "fixed" into an outage. See `blastradius.security.hcl_edit`.
    """
    return hcl_edit.restrict_admin_ingress(source, replacement_cidr)


def generate_safer_config(
    source_dir: str | Path, prefix: Path = Path("."), baseline_dir: str | Path | None = None,
    *, config: ParsedConfig | None = None, baseline_config: ParsedConfig | None = None,
) -> RemediationPlan:
    """Build a remediation plan (recommendations + patched Terraform) for a dir.

    A caller that already parsed the same directories passes the results as
    ``config`` and ``baseline_config``; parsing is most of the time of a check.
    """
    from blastradius.parser.terraform_parser import parse_directory

    directory = Path(source_dir)
    config = config or parse_directory(directory)
    plan = RemediationPlan(recommendations=recommend(config))
    baseline: dict[str, dict[str, hcl_edit.Value]] = {}
    previous = []
    ingress: dict[str, list[str]] = {}
    if baseline_dir and Path(baseline_dir).is_dir() and any(Path(baseline_dir).glob("*.tf")):
        before = baseline_config or parse_directory(baseline_dir)
        baseline, ingress = hcl_edit.baseline(Path(baseline_dir), before)
        previous = exposures.exposure_findings(before)
    targets: dict[str, set[str]] = {}
    for finding in exposures.new_findings(previous, exposures.exposure_findings(config)):
        if finding.kind == exposures.PUBLIC_ADMIN_PORT:
            # The finding scope starts with the open ranges for one IP family.
            names = ("ipv6_cidr_blocks", "cidr_ipv6") if ":" in finding.scope else ("cidr_blocks", "cidr_ipv4")
            targets.setdefault(finding.resource, set()).update(names)
        elif finding.kind == exposures.PUBLIC_DATABASE:
            targets[finding.resource] = {"publicly_accessible"}
        elif finding.kind == exposures.PUBLIC_FUNCTION:
            targets[finding.resource] = {"authorization_type"}

    diff_chunks: List[str] = []
    for tf_file in configuration_files(directory):
        original = read_bounded(tf_file)
        mark = "\ufeff" if original.startswith("\ufeff") else ""   # the byte order mark stays where it was
        patched = mark + hcl_edit.restore_settings(original.removeprefix(mark), config, baseline, targets, ingress)
        if patched == original:
            continue
        plan.patched_files[tf_file.name] = patched
        path = (prefix / tf_file.name).as_posix()
        diff_chunks.extend(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )

    plan.diff = "".join(diff_chunks)
    return plan


def write_plan(plan: RemediationPlan, target_dir: str | Path, source_dir: str | Path) -> Path:
    """Materialise a remediation plan into `target_dir` and return that path.

    Files without changes are copied verbatim so the output directory is a
    complete, analysable Terraform configuration.
    """
    target = Path(target_dir)
    target.mkdir(parents=True, exist_ok=True)
    for tf_file in configuration_files(Path(source_dir)):
        content = plan.patched_files.get(tf_file.name, read_bounded(tf_file))
        (target / tf_file.name).write_bytes(content.encode("utf-8"))
    source = Path(source_dir)
    for path in [*module_files(source).values(), *variable_file_paths(source)]:
        destination = target / path.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
    return target
