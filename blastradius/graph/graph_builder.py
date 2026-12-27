"""Turn parsed Terraform into a NetworkX attack graph.

The graph is intentionally small:

    INTERNET -> SECURITY_GROUP -> EC2 -> IAM_ROLE -> S3_BUCKET -> SENSITIVE_DATA

Each edge is only added when a rule in `blastradius.security.rules` says the
relationship really exists, and every edge carries the reason it was created so
the UI can explain itself.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass

import networkx as nx

from blastradius.parser.models import (
    INTERNET_ID,
    GraphEdge,
    NodeType,
    ParsedConfig,
    Relationship,
    ResourceNode,
    Risk,
    TerraformResource,
    Diagnostic,
)
from blastradius.parser.coverage import config_diagnostics, safe_source
from blastradius.parser.harmless import POLICIES_WITHOUT_TAGS
from blastradius.parser.plan_addresses import restore
from blastradius.parser.limits import MAX_RESOURCES, InputLimitError, check_structure
from blastradius.parser.values import as_list
from blastradius.parser.terraform_parser import references
from blastradius.security import exposures, network, permissions, resource_policy, rules
from blastradius.security.service_access import service_grants

# Words that should stay upper-case when we prettify Terraform names for display.
_ACRONYMS = {"sg": "SG", "iam": "IAM", "s3": "S3", "ec2": "EC2", "db": "DB", "ssh": "SSH", "vpc": "VPC"}
MAX_GRAPH_EDGES = 20_000


def _display_name(resource: TerraformResource) -> str:
    raw = resource.get("name") or resource.tags().get("Name") or resource.get("bucket") or resource.name
    words = str(raw).replace("-", " ").replace("_", " ").split()
    return " ".join(_ACRONYMS.get(w.lower(), w.capitalize()) for w in words)


def node_of(graph: nx.DiGraph, node_id: str) -> ResourceNode:
    """Return the `ResourceNode` stored on a graph node."""
    return graph.nodes[node_id]["node"]


def edge_of(graph: nx.DiGraph, source: str, target: str) -> GraphEdge:
    """Return the `GraphEdge` stored on a graph edge."""
    return graph.edges[source, target]["edge"]


def nodes_of_type(graph: nx.DiGraph, *types: NodeType) -> List[str]:
    return [n for n, data in graph.nodes(data=True) if data["node"].type in types]


def _add_node(graph: nx.DiGraph, node: ResourceNode) -> None:
    node.attributes = deepcopy(node.attributes)
    graph.add_node(node.id, node=node)


def _add_edge(graph: nx.DiGraph, edge: GraphEdge) -> None:
    """Add an edge, keeping the highest-risk reason when one already exists."""
    if graph.has_edge(edge.source, edge.target):
        existing = edge_of(graph, edge.source, edge.target)
        if existing.risk.rank >= edge.risk.rank:
            return
    elif graph.number_of_edges() >= MAX_GRAPH_EDGES:
        graph.graph["edge_limit_reached"] = True
        return
    graph.add_edge(edge.source, edge.target, edge=edge)


def sensitive_node_id(bucket_address: str) -> str:
    return f"sensitive_data.{bucket_address.removeprefix('aws_s3_bucket.')}"


@dataclass(frozen=True)
class _RelationshipMetadata:
    """Post-processing applied to every edge of one relationship type.

    `category` of None keeps the category set where the edge was built.
    """

    category: Optional[str]
    remediation: str


_RELATIONSHIP_METADATA: Dict[Relationship, _RelationshipMetadata] = {
    Relationship.INGRESS_ALLOWS: _RelationshipMetadata(
        "exposure", "Restrict ingress to intended CIDRs and ports."
    ),
    Relationship.PROTECTS: _RelationshipMetadata(
        "reachability", "Review the instance security-group attachment and network routes."
    ),
    Relationship.ASSUMES_ROLE: _RelationshipMetadata(
        "privilege", "Use least-privilege instance roles and protect metadata credentials."
    ),
    Relationship.CAN_ACCESS: _RelationshipMetadata(
        None, "Narrow IAM actions and bucket ARNs; verify effective policies."
    ),
    Relationship.PUBLIC_ACCESS: _RelationshipMetadata(
        "exposure", "Remove public ACL/policy grants or apply effective public access controls."
    ),
    Relationship.PUBLIC_TRUST: _RelationshipMetadata(
        "exposure", "Name the accounts, roles or services that may assume this role instead of \"*\"."
    ),
    Relationship.CONTAINS: _RelationshipMetadata(
        "impact", "Verify sensitivity classification and restrict access to this bucket."
    ),
}
_DEFAULT_METADATA = _RelationshipMetadata(None, "")


def _relationship_metadata(relationship: Relationship) -> _RelationshipMetadata:
    return _RELATIONSHIP_METADATA.get(relationship, _DEFAULT_METADATA)


def build_graph(config: ParsedConfig) -> nx.DiGraph:
    """Build the attack graph for one parsed Terraform configuration."""
    graph = nx.DiGraph()
    aliases = config.aliases
    config = _prepare_config(graph, config)

    security_groups = config.of_type("aws_security_group")
    instances = config.of_type("aws_instance")
    roles = config.of_type("aws_iam_role")
    profiles = config.of_type("aws_iam_instance_profile")
    buckets = config.of_type("aws_s3_bucket")
    index = rules.ResourceIndex.build(config.resources)

    _add_resource_nodes(graph, security_groups, instances, roles, buckets)
    _add_ingress_edges(graph, security_groups)
    _add_instance_edges(graph, instances, profiles)
    _add_role_bucket_edges(graph, roles, buckets, config.resources, index)
    _add_public_bucket_edges(graph, buckets, config.resources, index)
    _add_sensitive_data_edges(graph, buckets)
    _add_public_trust_edges(graph, roles)
    _annotate_edges(graph)
    if graph.graph.get("edge_limit_reached"):
        graph.graph["diagnostics"].append(Diagnostic("GRAPH_TRUNCATED", f"Graph exceeded {MAX_GRAPH_EDGES} edges."))
    return _with_real_addresses(graph, aliases) if aliases else graph


def _with_real_addresses(graph: nx.DiGraph, aliases: Dict[str, str]) -> nx.DiGraph:
    """The same graph after the short names of module and indexed plan resources are replaced."""
    # The blocks are compared with one another by their short names, which are the same on both sides.
    blocks = graph.graph.pop("blocks", None)
    real = nx.DiGraph(**restore(graph.graph, aliases), blocks=blocks)
    if blocks is not None:   # not a plan
        real.graph["aliases"] = aliases
    for node_id, data in graph.nodes(data=True):
        real.add_node(restore(node_id, aliases), **restore(data, aliases))
    for source, target, data in graph.edges(data=True):
        real.add_edge(restore(source, aliases), restore(target, aliases), **restore(data, aliases))
    real.graph["diagnostics"] = list(dict.fromkeys(real.graph["diagnostics"]))
    return real


def _prepare_config(graph: nx.DiGraph, config: ParsedConfig) -> ParsedConfig:
    """Validate input limits, record graph-level metadata and drop duplicate addresses."""
    if len(config.resources) > MAX_RESOURCES:
        raise InputLimitError(f"Graph input exceeds {MAX_RESOURCES} resources")
    check_structure([r.attributes for r in config.resources])
    graph.graph["source_dir"] = safe_source(config.source_dir)
    graph.graph["source_files"] = {r.address: safe_source(r.source_file) for r in [*config.resources, *config.exposure_resources] if r.source_file}
    graph.graph["unsupported"] = list(config.unsupported)
    graph.graph["diagnostics"] = config_diagnostics(config)
    graph.graph["assumed_defaults"] = dict(config.assumed_defaults)
    graph.graph["managed"] = dict(config.managed)
    graph.graph["moved"] = dict(config.moved)
    graph.graph["blocks"] = config.blocks
    graph.graph["tracked"] = dict(config.tracked)
    graph.graph["harmless_change"] = config.harmless_change
    graph.graph["replacements"] = config.replacements
    graph.graph["aws_provider_major"] = config.aws_provider_major
    graph.graph["forgotten"] = dict(config.forgotten)
    graph.graph["tags_change"] = config.tags_change
    graph.graph["policies_without_tags"] = [
        r.address for r in config.resources if r.type == "aws_iam_role_policy_attachment" and r.get("policy_arn") in POLICIES_WITHOUT_TAGS]
    graph.graph["sensitive_buckets"] = sorted(
        r.module_address or r.address for r in [*config.resources, *config.exposure_resources]
        if r.type == "aws_s3_bucket" and rules.is_sensitive_bucket(r)
    )
    known = {(d.code, d.resource, d.attribute, d.message) for d in graph.graph["diagnostics"]}
    graph.graph["diagnostics"].extend(dict.fromkeys(
        d for d in [*resource_policy.trust_diagnostics(config), *resource_policy.access_diagnostics(config)]
        if (d.code, d.resource, d.attribute, d.message) not in known))
    every = [*config.resources, *config.exposure_resources]
    graph.graph["ingress_groups"] = {
        g.module_address or g.address: as_list(g.get("ingress"))
        for g in exposures.with_standalone_ingress([r for r in every if r.type == "aws_security_group"], every)
        if g.get("count") not in (0, "0")}   # Terraform creates no group for `count = 0`
    graph.graph["trust_sources"] = resource_policy.trust_sources(config)
    graph.graph["network"] = network.settings(every, config)
    graph.graph["covered_ports"] = []
    graph.graph["exposures"] = exposures.exposure_findings(config, graph.graph["covered_ports"])
    graph.graph["diagnostics"].extend(exposures.permission_notes(config))
    graph.graph["object_reads"] = permissions.object_reads(config, only_sensitive=False)
    graph.graph["service_grants"] = service_grants(config)
    graph.graph["sensitive_reads"] = permissions.object_reads(config, only_sensitive=True)
    graph.graph["bucket_guards"] = exposures.bucket_guards(config)
    graph.graph["bucket_encryption"] = exposures.bucket_encryption(config)
    graph.graph["denies"] = _managed_denies(config, exposures.deny_statements(config))
    graph.graph["public_trust"] = {
        f.subject: f.title for f in graph.graph["exposures"] if f.kind == exposures.PUBLIC_ROLE_TRUST}
    counts = Counter(r.address for r in config.resources)
    unique = [r for r in config.resources if counts[r.address] == 1]
    groups = exposures.with_standalone_ingress(
        [r for r in unique if r.type == "aws_security_group"], config.exposure_resources)
    effective = {group.address: group for group in groups}
    return ParsedConfig(resources=[effective.get(r.address, r) for r in unique])


def _add_resource_nodes(
    graph: nx.DiGraph,
    security_groups: List[TerraformResource],
    instances: List[TerraformResource],
    roles: List[TerraformResource],
    buckets: List[TerraformResource],
) -> None:
    _add_node(
        graph,
        ResourceNode(id=INTERNET_ID, type=NodeType.INTERNET, name="Internet", risk=Risk.NONE),
    )
    for resources, node_type in (
        (security_groups, NodeType.SECURITY_GROUP),
        (instances, NodeType.EC2),
        (roles, NodeType.IAM_ROLE),
    ):
        for resource in resources:
            _add_node(
                graph,
                ResourceNode(
                    id=resource.address,
                    type=node_type,
                    name=_display_name(resource),
                    attributes=resource.attributes,
                ),
            )
    for bucket in buckets:
        sensitive = rules.is_sensitive_bucket(bucket)
        _add_node(
            graph,
            ResourceNode(
                id=bucket.address,
                type=NodeType.S3_BUCKET,
                name=_display_name(bucket),
                attributes=bucket.attributes,
                sensitive=sensitive,
            ),
        )
        if sensitive:
            _add_node(
                graph,
                ResourceNode(
                    id=sensitive_node_id(bucket.address),
                    type=NodeType.SENSITIVE_DATA,
                    name="Sensitive Data",
                    attributes={"bucket": bucket.address},
                    sensitive=True,
                    risk=Risk.HIGH,
                ),
            )


def _add_ingress_edges(graph: nx.DiGraph, security_groups: List[TerraformResource]) -> None:
    """INTERNET -> SECURITY_GROUP."""
    for sg in security_groups:
        for finding in rules.public_ingress_findings(sg):
            _add_edge(
                graph,
                GraphEdge(
                    source=INTERNET_ID,
                    target=sg.address,
                    relationship=Relationship.INGRESS_ALLOWS,
                    reason=finding.reason,
                    risk=finding.risk,
                    terraform_resource=finding.source or sg.address,
                    evidence=finding.evidence,
                    metadata={
                        "cidr": finding.cidr,
                        "from_port": finding.from_port,
                        "to_port": finding.to_port,
                        "protocol": finding.protocol,
                        "admin_port": finding.is_admin_port,
                    },
                ),
            )


def _add_instance_edges(
    graph: nx.DiGraph, instances: List[TerraformResource], profiles: List[TerraformResource]
) -> None:
    """SECURITY_GROUP -> EC2 and EC2 -> IAM_ROLE, built per instance."""
    for instance in instances:
        _add_security_group_edges(graph, instance)
        _add_instance_role_edges(graph, instance, profiles)


def _add_security_group_edges(graph: nx.DiGraph, instance: TerraformResource) -> None:
    """SECURITY_GROUP -> EC2."""
    attached = references(instance.get("vpc_security_group_ids")) + references(
        instance.get("security_groups")
    )
    for sg_address in attached:
        if not graph.has_node(sg_address):
            continue
        _add_edge(
            graph,
            GraphEdge(
                source=sg_address,
                target=instance.address,
                relationship=Relationship.PROTECTS,
                reason=f"Security group is attached to {_display_name(instance)}",
                risk=Risk.LOW,
                terraform_resource=instance.address,
                evidence=f"vpc_security_group_ids = [{sg_address}.id]",
            ),
        )


def _add_instance_role_edges(
    graph: nx.DiGraph, instance: TerraformResource, profiles: List[TerraformResource]
) -> None:
    """EC2 -> IAM_ROLE."""
    profile_name = instance.get("iam_instance_profile")
    for role_address in rules.instance_role_addresses(instance, profiles):
        if not graph.has_node(role_address):
            continue
        _add_edge(
            graph,
            GraphEdge(
                source=instance.address,
                target=role_address,
                relationship=Relationship.ASSUMES_ROLE,
                reason=(
                    "IAM role attached through instance profile "
                    f"({profile_name or 'instance profile'}); compromised compute may "
                    "obtain metadata credentials"
                ),
                risk=Risk.MEDIUM,
                terraform_resource=instance.address,
                evidence=f"iam_instance_profile = {profile_name}",
                confidence="conditional",
            ),
        )


def _add_role_bucket_edges(
    graph: nx.DiGraph,
    roles: List[TerraformResource],
    buckets: List[TerraformResource],
    resources: List[TerraformResource],
    index: rules.ResourceIndex,
) -> None:
    """IAM_ROLE -> S3_BUCKET."""
    bucket_addresses = [b.address for b in buckets]
    for role in roles:
        for policy_address, document in rules.role_policy_sources(role.address, resources, index):
            for access in rules.s3_access_findings(document):
                targets = (
                    bucket_addresses if access.targets_all_buckets else [
                        b.address for b in buckets if b.address in access.bucket_addresses
                        or rules.bucket_resource_matches(access.resources, b)
                    ]
                )
                for bucket_address in targets:
                    if not graph.has_node(bucket_address):
                        continue
                    _add_edge(
                        graph,
                        GraphEdge(
                            source=role.address,
                            target=bucket_address,
                            relationship=Relationship.CAN_ACCESS,
                            reason=access.reason,
                            risk=access.risk,
                            terraform_resource=policy_address,
                            evidence=access.evidence,
                            category="data_access" if access.data_read else "privilege",
                            confidence="conditional" if access.conditional else "conservative",
                            metadata={"actions": access.actions, "data_read": access.data_read,
                                      "resources": access.resources},
                        ),
                    )


def _add_public_bucket_edges(
    graph: nx.DiGraph,
    buckets: List[TerraformResource],
    resources: List[TerraformResource],
    index: rules.ResourceIndex,
) -> None:
    """INTERNET -> S3_BUCKET (directly public bucket)."""
    for bucket in buckets:
        # One edge stands for all of them: access without a condition says more, for every IP version that any of them lets in.
        found = sorted(rules.public_bucket_findings(bucket, resources, index), key=lambda one: one.conditional)
        families = {family for one in found if not one.conditional for family in one.families}
        for public_access in found:
            _add_edge(
                graph,
                GraphEdge(
                    source=INTERNET_ID,
                    target=bucket.address,
                    relationship=Relationship.PUBLIC_ACCESS,
                    reason=public_access.reason,
                    risk=public_access.risk,
                    terraform_resource=public_access.terraform_resource,
                    evidence=public_access.evidence,
                    confidence="conditional" if public_access.conditional else "modeled",
                    metadata={"only": sorted(families)} if len(families) == 1 and not public_access.conditional else {},
                ),
            )


def _add_public_trust_edges(graph: nx.DiGraph, roles: List[TerraformResource]) -> None:
    """INTERNET -> IAM_ROLE (a role that anyone may assume)."""
    for role in roles:
        reason = graph.graph["public_trust"].get(role.address)
        if reason:
            _add_edge(graph, GraphEdge(
                source=INTERNET_ID, target=role.address, relationship=Relationship.PUBLIC_TRUST,
                reason=reason, risk=Risk.CRITICAL, terraform_resource=role.address,
                evidence="assume_role_policy",
            ))


def _add_sensitive_data_edges(graph: nx.DiGraph, buckets: List[TerraformResource]) -> None:
    """S3_BUCKET -> SENSITIVE_DATA."""
    for bucket in buckets:
        if not rules.is_sensitive_bucket(bucket):
            continue
        _add_edge(
            graph,
            GraphEdge(
                source=bucket.address,
                target=sensitive_node_id(bucket.address),
                relationship=Relationship.CONTAINS,
                reason="Bucket is tagged as holding sensitive data",
                risk=Risk.HIGH,
                terraform_resource=bucket.address,
                evidence=f"tags = {{ {rules.sensitive_tag(bucket)} }}",
            ),
        )


def _annotate_edges(graph: nx.DiGraph) -> None:
    """Apply per-relationship category/remediation and source file to every edge."""
    for edge in graph_edges(graph):
        metadata = _relationship_metadata(edge.relationship)
        if metadata.category is not None:
            edge.category = metadata.category
        edge.source_file = graph.graph["source_files"].get(edge.terraform_resource, "")
        edge.remediation = metadata.remediation


def _managed_denies(config: ParsedConfig, base: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """Attach managed `aws_iam_policy` Deny rules and `permissions_boundary` to their IAM holders."""
    found: Dict[str, set[str]] = {target: set(items) for target, items in base.items()}
    aliases = config.aliases or {}
    every = [r for r in [*config.resources, *config.exposure_resources] if r.get("count") not in (0, "0")]
    policies: Dict[str, List[str]] = {}
    by_name: Dict[str, str] = {}
    for resource in every:
        holder = aliases.get(resource.address, resource.module_address or resource.address)
        if resource.type == "aws_iam_role":
            for attr in ("name", "id"):
                val = resource.get(attr)
                if isinstance(val, str) and val:
                    by_name[val] = holder
        if resource.type != "aws_iam_policy":
            continue
        denies = base.get(resource.address) or base.get(resource.module_address or "")
        if not denies:
            continue
        for key in (resource.address, resource.module_address, resource.get("arn")):
            if isinstance(key, str) and key:
                policies[key] = denies

    def _policy_denies(value: object) -> List[str]:
        result: List[str] = []
        for item in as_list(value):
            refs = [aliases.get(ref, ref) for ref in references(item)]
            for key in [*refs, *references(item), *([item] if isinstance(item, str) else [])]:
                if key in policies:
                    result.extend(policies[key])
        return result

    def _targets(value: object) -> List[str]:
        result: List[str] = []
        for item in as_list(value):
            refs = [aliases.get(ref, ref) for ref in references(item)]
            if refs:
                result.extend(refs)
            elif isinstance(item, str) and item in by_name:
                result.append(by_name[item])
        return result

    attached: set[str] = set()

    def _attach(holders: List[str], value: object) -> None:
        denies = _policy_denies(value)
        if not denies or not holders:
            return
        for holder in holders:
            found.setdefault(holder, set()).update(denies)
        for item in as_list(value):
            for key in [*references(item), *([item] if isinstance(item, str) else [])]:
                if key in policies:
                    attached.add(key)

    attachment_holders = {
        "aws_iam_role_policy_attachment": ("role",),
        "aws_iam_user_policy_attachment": ("user",),
        "aws_iam_group_policy_attachment": ("group",),
        "aws_iam_policy_attachment": ("roles", "users", "groups"),
    }
    for resource in every:
        fields = attachment_holders.get(resource.type)
        if fields:
            holders = [h for field in fields for h in _targets(resource.get(field))]
            _attach(holders, resource.get("policy_arn"))
        elif resource.type == "aws_iam_role":
            holder = aliases.get(resource.address, resource.module_address or resource.address)
            if resource.get("managed_policy_arns"):
                _attach([holder], resource.get("managed_policy_arns"))
            if resource.get("permissions_boundary"):
                found.setdefault(holder, set()).add("permissions_boundary")
                _attach([holder], resource.get("permissions_boundary"))
    for addr, block in (config.blocks or {}).items():
        if block.kind == "resource" and block.type == "aws_iam_user" and isinstance(block.body, dict):
            if block.body.get("permissions_boundary"):
                holder = aliases.get(addr, addr)
                found.setdefault(holder, set()).add("permissions_boundary")
                _attach([holder], block.body.get("permissions_boundary"))
    for key in attached:
        found.pop(key, None)
    return {target: sorted(items) for target, items in found.items() if items}


def graph_edges(graph: nx.DiGraph) -> List[GraphEdge]:
    return [data["edge"] for _, _, data in graph.edges(data=True)]
