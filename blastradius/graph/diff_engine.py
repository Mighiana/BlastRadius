"""Before/after comparison of two infrastructure graphs.

This is the heart of BlastRadius: not "is this config bad?" but "what did this
change make reachable that was not reachable before?".
"""

from __future__ import annotations

from collections import Counter
import json
import posixpath
import re
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Callable, Any, Dict, Iterable, List, Mapping, Optional, Tuple

from blastradius.security.resource_policy import TRUST_POLICY_UNRESOLVED
from blastradius.graph.attack_paths import AnalysisResult
from blastradius.graph.graph_builder import INTERNET_ID, node_of, sensitive_node_id
from blastradius.graph.inherited import JUDGED_WHEN_NEW, inherited_without_services, mark_inherited
from blastradius.graph.places import UNREAD, VALUES, Place, edited_places, file_places, find_places, without_unread
from blastradius.parser import instances
from blastradius.parser.blocks import Block, command_blocks, value_digest, values_behind
from blastradius.parser.coverage import DATABASE_TYPES, VARIABLE_DEFAULT
from blastradius.parser.local_modules import inside, local_folder, modules_not_read
from blastradius.parser.models import AttackPath, Diagnostic, GraphEdge, NodeType, Relationship, Risk
from blastradius.parser.program import aws_provider_major
from blastradius.parser.traced import Blocks, changed_sources, reached, same_value, switch, with_instance_inputs
from blastradius.parser.plan_parser import FORGOTTEN, GROUP_REPLACED
from blastradius.parser.protection import (
    CHANGED_SETTING, SETTINGS, WEAKER_SETTING, explained, label, number, review_note, values, weaker, weaker_note, without_certain,
)
from blastradius.parser.other_files import LOCK, beside_diagnostics, lock_diagnostics, shown
from blastradius.parser.script_files import FileDigests, changed_names, command_reads, server_reads
from blastradius.parser.tracked import changed_settings
from blastradius.security import explain, network
from blastradius.security.ingress_facts import NewPublicIngress, new_public_ingress
from blastradius.security.service_access import wider_service_access
from blastradius.security.exposures import (
    ALL_REMOVED,
    PUBLIC_S3_POLICY,
    MARKER_REMOVED,
    PROTECTED_REMOVED,
    STARTUP_SCRIPT_CHANGED,
    WEAKER_PROTECTION,
    ExposureFinding,
    all_removed_finding,
    command_file_finding,
    file_names,
    deny_removed_finding,
    guard_removed_finding,
    data_read_findings,
    marker_removed_finding,
    new_findings,
    protected_removed_finding,
    provider_changed_finding,
    provider_region_changed_finding,
    provider_targets,
    encryption_finding,
    script_file_finding,
    server_findings,
    with_new_names,
)

NOTHING_TO_ANALYZE = "NOTHING_TO_ANALYZE"
EMPTY_BASELINE = "EMPTY_BASELINE"
VALUES_CAN_DIFFER = "VARIABLE_VALUES_CAN_DIFFER"
SCRIPT_FILE_NOT_SEEN = "SCRIPT_FILE_NOT_SEEN"
_ABOUT_A_NEW_RESOURCE = ("UNKNOWN_PLAN_VALUE", "UNRESOLVED_RELATIONSHIP", CHANGED_SETTING, WEAKER_SETTING)
_NO_PREVENT_DESTROY = "lifecycle.prevent_destroy is no longer set, so Terraform can delete or replace it"


class Verdict(str, Enum):
    REGRESSION = "SECURITY REGRESSION"
    IMPROVED = "SECURITY IMPROVED"
    UNCHANGED = "NO SECURITY CHANGE"
    INCOMPLETE = "INCOMPLETE ANALYSIS"


@dataclass
class GraphDiff:
    """Structural and reachability delta between two analyses."""

    before: AnalysisResult
    after: AnalysisResult

    new_nodes: List[str] = field(default_factory=list)
    removed_nodes: List[str] = field(default_factory=list)
    new_edges: List[GraphEdge] = field(default_factory=list)
    removed_edges: List[GraphEdge] = field(default_factory=list)

    newly_exposed: List[str] = field(default_factory=list)
    no_longer_exposed: List[str] = field(default_factory=list)
    newly_reachable_sensitive: List[str] = field(default_factory=list)
    no_longer_reachable_sensitive: List[str] = field(default_factory=list)

    new_attack_paths: List[AttackPath] = field(default_factory=list)
    removed_attack_paths: List[AttackPath] = field(default_factory=list)

    # Public ranges this change lets in that the earlier side did not; the policy decides what they mean.
    new_ingress_facts: List[NewPublicIngress] = field(default_factory=list)

    # Named single-resource exposures that this change introduced.
    new_findings: List[ExposureFinding] = field(default_factory=list)

    # The edited parts that nothing here settled. Not a danger, but what a person still has to look at.
    places: List[Place] = field(default_factory=list)
    # Other changed files that were not read, when the code reads files.
    files_not_read: List[str] = field(default_factory=list)

    verdict: Verdict = Verdict.UNCHANGED
    summary: str = ""

    # Preserve the comparison context for policy previews of the same analysis.
    _can_inherit: bool = False
    _same_files: Optional[bool] = None

    def inherited_after_delegation(self, services: tuple[str, ...]) -> Optional[list[Diagnostic]]:
        if (not self._can_inherit or self.files_not_read
                or self.before.paths_truncated or self.after.paths_truncated
                or not self.places or any(p.provider not in services for p in self.places)):
            return None
        return inherited_without_services(
            self.before.graph.graph.get("blocks"), self.after.graph.graph.get("blocks"),
            self.before.diagnostics, self.after.diagnostics, _short_names(self.before, self.after),
            services, self._same_files)

    # --- convenience for the UI -------------------------------------------
    @property
    def complete(self) -> bool:
        return self.before.complete and self.after.complete

    @property
    def change_complete(self) -> bool:
        """Every gap on both sides is one this change did not touch. Never implies `complete`."""
        return not (self.before.paths_truncated or self.after.paths_truncated) and all(
            d.inherited for result in (self.before, self.after) for d in result.diagnostics if d.blocks_analysis)

    @property
    def inherited_only(self) -> bool:
        """Incomplete, but only because of parts this change did not touch."""
        return self.change_complete and not self.complete

    @property
    def inherited_diagnostics(self) -> List[Diagnostic]:
        return list(dict.fromkeys(d for d in self.after.diagnostics if d.inherited))

    @property
    def nothing_to_analyze(self) -> bool:
        return any(d.code == NOTHING_TO_ANALYZE for d in self.after.diagnostics)

    @property
    def all_removed(self) -> bool:
        return any(f.kind == ALL_REMOVED for f in self.new_findings)

    @property
    def new_critical_paths(self) -> List[AttackPath]:
        return [p for p in self.new_attack_paths if p.reaches_sensitive]

    @property
    def removed_critical_paths(self) -> List[AttackPath]:
        return [p for p in self.removed_attack_paths if p.reaches_sensitive]

    @property
    def score_delta(self) -> int:
        return self.after.score - self.before.score

    @property
    def is_regression(self) -> bool:
        return self.verdict is Verdict.REGRESSION

    def metric_rows(self) -> List[Dict[str, object]]:
        """Before/after table rows for the comparison screen."""
        return [
            _row("Risk level", self.before.risk_level.value, self.after.risk_level.value),
            _row("Security score", self.before.score, self.after.score),
            _row("Internet-reachable resources", len(self.before.exposed_resources), len(self.after.exposed_resources)),
            _row("Sensitive resources reachable", len(self.before.reachable_sensitive), len(self.after.reachable_sensitive)),
            _row("Critical attack paths", len(self.before.critical_paths), len(self.after.critical_paths)),
        ]

    def display_path(self, path: AttackPath, source: str = "after") -> List[str]:
        """Human-readable node labels for a path, from whichever graph has it."""
        result = self.after if source == "after" else self.before
        graph = result.graph
        return [
            node_of(graph, n).name if graph.has_node(n) else n
            for n in path.nodes
        ]


def _row(metric: str, before: object, after: object) -> Dict[str, object]:
    return {"metric": metric, "before": before, "after": after, "changed": before != after}


def _edge_key(edge: GraphEdge) -> Tuple[str, str]:
    return edge.source, edge.target


def _everyone(edge: GraphEdge) -> set[int]:
    """The IP versions from which everyone gets in: none when a condition limits it."""
    if edge.relationship is not Relationship.PUBLIC_ACCESS or edge.confidence == "conditional":
        return set()
    return set(edge.metadata.get("only", (4, 6)))


def _edges(result: AnalysisResult) -> Dict[Tuple[str, str], GraphEdge]:
    return {_edge_key(data["edge"]): data["edge"] for _, _, data in result.graph.edges(data=True)}


def _settle_unchanged_defaults(before: AnalysisResult, after: AnalysisResult) -> Tuple[AnalysisResult, AnalysisResult]:
    """Stop an assumed default from needing review when this change does not touch it.

    Whatever really overrides the variable applies to both sides, and without a new
    node or link it cannot open anything new.
    """
    known_before = before.graph.graph.get("assumed_defaults", {})
    known_after = after.graph.graph.get("assumed_defaults", {})

    def settle(result: AnalysisResult) -> AnalysisResult:
        return replace(result, diagnostics=[
            replace(d, blocks_analysis=False)
            if d.code == VARIABLE_DEFAULT
            and known_before.get((d.resource, d.attribute)) == known_after.get((d.resource, d.attribute)) else d
            for d in result.diagnostics
        ])

    return settle(before), settle(after)


def _settle_unchanged_trust(diff: "GraphDiff") -> None:
    """An unreadable trust policy that this change does not touch need not block it.

    Only when the trust expression and everything it refers to are identical on both
    sides, and the change adds no node, link or finding.
    """
    if diff.new_nodes or diff.new_edges or diff.new_findings:
        return
    old = diff.before.graph.graph.get("trust_sources", {})
    new = diff.after.graph.graph.get("trust_sources", {})

    def settle(result: AnalysisResult) -> AnalysisResult:
        return replace(result, diagnostics=[
            replace(d, blocks_analysis=False)
            if d.code == TRUST_POLICY_UNRESOLVED and new.get(d.resource) is not None
            and old.get(d.resource) == new.get(d.resource) else d
            for d in result.diagnostics
        ])

    diff.before, diff.after = settle(diff.before), settle(diff.after)


def _sensitive_buckets(result: AnalysisResult) -> set[str]:
    return {
        n for n in result.graph.nodes
        if node_of(result.graph, n).type is NodeType.S3_BUCKET and node_of(result.graph, n).sensitive
    }


def _determine_verdict(diff: GraphDiff) -> Verdict:
    """Prioritise sensitive-data reachability, then paths, then score."""
    if diff.newly_reachable_sensitive or diff.new_critical_paths:
        return Verdict.REGRESSION
    if any(f.severity is Risk.CRITICAL for f in diff.new_findings):
        return Verdict.REGRESSION
    if not (diff.complete or diff.change_complete):
        return Verdict.INCOMPLETE
    if any(f.kind in (MARKER_REMOVED, ALL_REMOVED, PROTECTED_REMOVED) for f in diff.new_findings):
        return Verdict.REGRESSION
    if diff.no_longer_reachable_sensitive or diff.removed_critical_paths:
        return Verdict.IMPROVED
    if diff.after.score < diff.before.score or diff.new_attack_paths or diff.newly_exposed or diff.new_findings:
        return Verdict.REGRESSION
    if diff.after.score > diff.before.score or diff.removed_attack_paths or diff.no_longer_exposed:
        return Verdict.IMPROVED
    return Verdict.UNCHANGED


def _managed(result: AnalysisResult) -> Dict[str, str] | None:
    return result.graph.graph.get("managed")


def _with_diagnostic(result: AnalysisResult, code: str, message: str, blocks: bool) -> AnalysisResult:
    if any(d.code == code for d in result.diagnostics):
        return result
    return replace(result, diagnostics=[*result.diagnostics, Diagnostic(code, message, blocks_analysis=blocks)])


def _renames(before: AnalysisResult, after: AnalysisResult) -> Dict[str, str]:
    """`moved` blocks that really rename: {old address: new address}.

    The old address must be gone, and the target must be new in the change, of the
    same type, and named by one `moved` block only.
    """
    old, new = _managed(before) or {}, _managed(after) or {}
    moved = dict(after.graph.graph.get("moved", {}))
    # Moving a module instance moves its resources with their relative names intact.
    for source, target in list(moved.items()):
        if source.startswith("module.") and source not in old and target.startswith("module.") and target not in new:
            # Of a call without an index all instances move, but one only when it goes to an index.
            whole = not (source.endswith("]") or target.endswith("]"))
            for address in old:
                if address.startswith((source + ".", source + "[") if whole else source + "."):
                    moved.setdefault(address, target + address[len(source):])
    targets = Counter(moved.values())
    return {
        source: target for source, target in moved.items()
        if source in old and source not in new and target in new and target not in old
        and old[source] == new[target] and targets[target] == 1
    }


_PROTECTED = {
    **dict.fromkeys(DATABASE_TYPES, "database"),
    "aws_rds_cluster": "database cluster",
    "aws_s3_bucket": "bucket marked sensitive",
    "aws_dynamodb_table": "data store",
    "aws_kinesis_stream": "data store",
    "aws_sqs_queue": "queue",
    "aws_ecr_repository": "container image repository",
    "aws_secretsmanager_secret": "secret",
    "aws_ssm_parameter": "parameter",
    "aws_kms_key": "encryption key",
    "aws_kms_replica_key": "encryption key replica",
    "aws_kms_replica_external_key": "encryption key replica",
    "aws_ebs_volume": "disk",
    "aws_ebs_snapshot": "snapshot",
    "aws_efs_file_system": "file system",
    "aws_backup_vault": "backup vault",
    "aws_cognito_user_pool": "user pool",
    "aws_opensearch_domain": "search domain",
    "aws_elasticsearch_domain": "search domain",
    "aws_elasticache_cluster": "cache cluster",
    "aws_elasticache_replication_group": "cache replication group",
    "aws_docdb_cluster": "document database cluster",
    "aws_neptune_cluster": "graph database cluster",
    "aws_cloudwatch_log_group": "log group",
    "aws_msk_cluster": "Kafka cluster",
    "aws_mq_broker": "message broker",
    "aws_fsx_lustre_file_system": "FSx file system",
    "aws_fsx_windows_file_system": "FSx file system",
    "aws_fsx_ontap_file_system": "FSx file system",
    "aws_fsx_openzfs_file_system": "FSx file system",
    "aws_memorydb_cluster": "MemoryDB cluster",
    "aws_timestreamwrite_table": "Timestream table",
    "aws_glacier_vault": "Glacier vault",
}

_LOSS_NOTES = {
    "aws_sqs_queue": "Waiting messages in this queue are lost.",
    "aws_ecr_repository": "Container images in this repository are lost if force_delete = true; without it, deleting a repository that holds images fails.",
    "aws_kms_key": "Data encrypted with this key can no longer be decrypted.",
    "aws_kms_replica_key": "Data encrypted with this key can no longer be decrypted.",
    "aws_kms_replica_external_key": "Data encrypted with this key can no longer be decrypted.",
    "aws_secretsmanager_secret": "Stored secret values and versions are deleted (immediately if recovery_window_in_days is 0).",
    "aws_ssm_parameter": "The stored parameter value and its history are deleted.",
    "aws_backup_vault": "Recovery points stored in this vault are at risk (deletion fails while recovery points exist unless force_destroy is true).",
    "aws_cognito_user_pool": "All users of this pool are deleted.",
    "aws_rds_cluster": "All data in this database cluster is deleted.",
    "aws_efs_file_system": "All files stored on this EFS file system are deleted.",
    "aws_opensearch_domain": "All indexed data in this search domain is deleted.",
    "aws_elasticsearch_domain": "All indexed data in this search domain is deleted.",
    "aws_elasticache_cluster": "All cached data in this cluster is lost.",
    "aws_elasticache_replication_group": "All cached data in this replication group is lost.",
    "aws_docdb_cluster": "All data in this DocumentDB cluster is deleted.",
    "aws_neptune_cluster": "All data in this Neptune cluster is deleted.",
    "aws_msk_cluster": "Kafka topics and messages in this cluster are lost.",
    "aws_mq_broker": "Queues and messages on this broker are lost.",
    "aws_fsx_lustre_file_system": "All files on this FSx file system are deleted.",
    "aws_fsx_windows_file_system": "All files on this FSx file system are deleted.",
    "aws_fsx_ontap_file_system": "All files on this FSx file system are deleted.",
    "aws_fsx_openzfs_file_system": "All files on this FSx file system are deleted.",
    "aws_memorydb_cluster": "All durable data in this MemoryDB cluster is lost.",
    "aws_timestreamwrite_table": "All time-series records in this table are deleted.",
    "aws_glacier_vault": "Archives stored in this Glacier vault are at risk (deletion fails while archives exist).",
}


_REPLACE_SETTINGS = {
    "aws_db_instance": ("engine", "username", "db_name", "storage_encrypted", "kms_key_id",
                        "availability_zone", "character_set_name", "timezone", "nchar_character_set_name",
                        "custom_iam_instance_profile", "snapshot_identifier", "restore_to_point_in_time",
                        "identifier_prefix", "replicate_source_db"),
    "aws_rds_cluster": ("cluster_identifier", "cluster_identifier_prefix", "engine", "master_username",
                        "database_name", "storage_encrypted", "kms_key_id", "snapshot_identifier"),
    "aws_rds_cluster_instance": ("cluster_identifier", "availability_zone", "identifier",
                                 "identifier_prefix", "engine"),
    "aws_redshift_cluster": ("master_username", "cluster_identifier"),
    "aws_ebs_volume": ("availability_zone", "encrypted", "kms_key_id", "snapshot_id",
                       "multi_attach_enabled", "outpost_arn"),
    "aws_ebs_snapshot": ("volume_id", "description"),
    "aws_efs_file_system": ("creation_token", "encrypted", "kms_key_id", "availability_zone_name"),
    "aws_dynamodb_table": ("name", "hash_key", "range_key"),
    "aws_kinesis_stream": ("name",),
    "aws_sqs_queue": ("name", "name_prefix", "fifo_queue"),
    "aws_ecr_repository": ("name", "encryption_configuration"),
    "aws_kms_key": ("customer_master_key_spec", "key_usage", "multi_region"),
    "aws_kms_replica_key": ("primary_key_arn",),
    "aws_kms_replica_external_key": ("primary_key_arn",),
    "aws_secretsmanager_secret": ("name", "name_prefix"),
    "aws_ssm_parameter": ("name",),
    "aws_backup_vault": ("name", "kms_key_arn"),
    "aws_cognito_user_pool": ("name", "alias_attributes", "username_attributes"),
    "aws_opensearch_domain": ("domain_name",),
    "aws_elasticsearch_domain": ("domain_name",),
    "aws_elasticache_cluster": ("cluster_id", "engine"),
    "aws_elasticache_replication_group": ("replication_group_id", "at_rest_encryption_enabled", "kms_key_id"),
    "aws_docdb_cluster": ("cluster_identifier", "cluster_identifier_prefix", "master_username",
                          "storage_encrypted", "kms_key_id", "snapshot_identifier"),
    "aws_neptune_cluster": ("cluster_identifier", "cluster_identifier_prefix",
                            "storage_encrypted", "kms_key_id", "snapshot_identifier"),
    "aws_cloudwatch_log_group": ("name", "name_prefix"),
    "aws_s3_bucket": ("bucket", "bucket_prefix"),
    "aws_msk_cluster": ("cluster_name", "encryption_info"),
    "aws_mq_broker": ("broker_name", "deployment_mode", "engine_type", "publicly_accessible",
                      "subnet_ids", "encryption_options",
                      "data_replication_primary_broker_arn", "ldap_server_metadata"),
    "aws_fsx_lustre_file_system": ("deployment_type", "kms_key_id", "subnet_ids", "storage_type",
                                   "security_group_ids", "copy_tags_to_backups", "backup_id",
                                   "drive_cache_type", "efa_enabled", "export_path", "import_path",
                                   "imported_file_chunk_size"),
    "aws_fsx_windows_file_system": ("deployment_type", "kms_key_id", "subnet_ids", "preferred_subnet_id",
                                    "storage_type", "active_directory_id", "backup_id",
                                    "copy_tags_to_backups", "network_type", "security_group_ids"),
    "aws_fsx_ontap_file_system": ("deployment_type", "kms_key_id", "subnet_ids", "preferred_subnet_id",
                                  "storage_type", "endpoint_ip_address_range", "network_type",
                                  "security_group_ids"),
    "aws_fsx_openzfs_file_system": ("deployment_type", "kms_key_id", "subnet_ids", "preferred_subnet_id",
                                    "storage_type", "backup_id", "endpoint_ip_address_range",
                                    "network_type", "security_group_ids"),
    "aws_memorydb_cluster": ("name", "name_prefix", "kms_key_arn", "subnet_group_name",
                             "tls_enabled", "data_tiering", "auto_minor_version_upgrade",
                             "port", "snapshot_arns", "snapshot_name",
                             "multi_region_cluster_name", "network_type"),
    "aws_timestreamwrite_table": ("database_name", "table_name"),
    "aws_glacier_vault": ("name",),
}

# Nested ForceNew attributes on protected data resources.
_REPLACE_NESTED: Dict[str, Dict[str, tuple[str, ...]]] = {
    "aws_msk_cluster": {"broker_node_group_info": ("client_subnets", "security_groups", "az_distribution")},
    "aws_fsx_openzfs_file_system": {"root_volume_configuration": ("copy_tags_to_snapshots",)},
}

# Attributes on protected data resources that may replace depending on provider/AWS rules.
_REPLACE_MAYBE_SETTINGS: Dict[str, tuple[str, ...]] = {
    "aws_fsx_lustre_file_system": ("file_system_type_version",),
    "aws_fsx_ontap_file_system": ("ha_pairs", "throughput_capacity_per_ha_pair"),
}

_REPLACE_MAYBE_NESTED: Dict[str, Dict[str, tuple[str, ...]]] = {
    "aws_fsx_lustre_file_system": {"metadata_configuration": ("iops",)},
}


# What the provider uses when the setting is missing. Every other one is chosen by AWS or must be set.
_REPLACE_DEFAULTS: Dict[str, object] = {
    "storage_encrypted": False, "multi_region": False, "multi_attach_enabled": False,
    "fifo_queue": False, "at_rest_encryption_enabled": False,
    "range_key": '""', "outpost_arn": '""', "replicate_source_db": '""',
    "description": '""', "custom_iam_instance_profile": '""', "restore_to_point_in_time": [],
    "snapshot_identifier": '""',   # users report a replacement when it is removed
    "customer_master_key_spec": '"SYMMETRIC_DEFAULT"', "key_usage": '"ENCRYPT_DECRYPT"',
}


def _literal(value: object) -> bool:
    return (isinstance(value, (bool, int))
            or (isinstance(value, str) and value.startswith('"') and value.endswith('"')
                and "${" not in value and "%{" not in value)
            or (isinstance(value, list) and all(_literal(item) for item in value)))


def _matches_default(expression: object, literal: object, blocks: Blocks) -> bool:
    match = re.fullmatch(r"\$\{(var\.[\w-]+)\}", str(expression))
    if not match or not _literal(literal):
        return False
    source = blocks.get(match[1])
    return bool(source and not source.duplicate and not source.overrides and isinstance(source.body, dict)
                and same_value(source.body.get("default"), literal))


def _literal_restore(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, dict) and all(_literal(x) for x in item.values()) for item in value)


def _triggers(block: Block) -> list:
    lifecycle = block.body.get("lifecycle")
    return [entry["replace_triggered_by"] for entry in (lifecycle if isinstance(lifecycle, list) else [])
            if isinstance(entry, dict) and "replace_triggered_by" in entry]


def _has_prevent_destroy(block: Optional[Block]) -> bool:
    if not block or not isinstance(block.body, dict):
        return False
    lifecycle = block.body.get("lifecycle")
    return any(isinstance(entry, dict) and switch(entry.get("prevent_destroy")) is True
               for entry in (lifecycle if isinstance(lifecycle, list) else []))


def _timestream_partition_key(body: dict) -> Any:
    schemas = [s for s in (body.get("schema") or []) if isinstance(s, dict)]
    keys = []
    for schema in schemas:
        for cpk in (schema.get("composite_partition_key") or []):
            if isinstance(cpk, dict):
                keys.append((cpk.get("name"), cpk.get("type")))
    return keys


def _replacement_changes(old: Block, new: Block, sources: set[str], left: Blocks, right: Blocks,
                         changed: set[str]) -> tuple[list[str], list[str], list[str]]:
    if old.duplicate or new.duplicate or not isinstance(old.body, dict) or not isinstance(new.body, dict):
        return [], [], ["replacement settings"] if instances.inputs_changed(old, new, changed) else []
    forced, maybe, unknown = [], [], []
    if not same_value(old.body.get("provider"), new.body.get("provider")):
        unknown.append("provider")
    triggers = _triggers(new)
    if triggers and (not same_value(_triggers(old), triggers) or reached(triggers, changed)):
        unknown.append("replace_triggered_by")
    for key in _REPLACE_SETTINGS.get(new.type, ()):
        prior, current = (with_instance_inputs(b.body, key) for b in (old, new))
        if same_value(prior, current) and not reached(current, sources):
            continue
        if _matches_default(prior[0], current[0], left) or _matches_default(current[0], prior[0], right):
            continue
        a, b = (_REPLACE_DEFAULTS.get(key) if v is None else v for v in (prior[0], current[0]))
        if key == "restore_to_point_in_time":
            if _literal_restore(a) and _literal_restore(b):
                forced.append(key)
            else:
                unknown.append(key)
        elif any(v is not None and not _literal(v) for v in (a, b)):
            unknown.append(key)
        elif a is None and b is not None:
            # A configured name and a generated name use mutually exclusive settings.
            other = key.removesuffix("_prefix") if key.endswith("_prefix") else key + "_prefix"
            if (other in _REPLACE_SETTINGS[new.type] or key == "identifier_prefix") and _literal(old.body.get(other)) and other not in new.body:
                forced.append(key)
            else:
                unknown.append(key)   # it can be the value that AWS chose before
        elif a is not None and b is None and key == "identifier_prefix":
            if _literal(new.body.get("identifier")):
                forced.append(key)
            else:
                unknown.append(key)
        elif b is not None and a != b:
            if key == "replicate_source_db" and b == '""':
                continue   # removing replicate_source_db promotes a replica in place
            if key != "engine" or str(a).lower() != str(b).lower():
                forced.append(key)
    for block_name, nested_keys in _REPLACE_NESTED.get(new.type, {}).items():
        forced.extend(_nested_block_force_new(old.body, new.body, block_name, nested_keys, sources, set()))
    if new.type == "aws_timestreamwrite_table":
        old_cpk, new_cpk = _timestream_partition_key(old.body), _timestream_partition_key(new.body)
        if not same_value(old_cpk, new_cpk) or reached(new.body.get("schema"), sources):
            forced.append("schema.composite_partition_key")
    for key in _REPLACE_MAYBE_SETTINGS.get(new.type, ()):
        prior, current = (with_instance_inputs(b.body, key) for b in (old, new))
        if same_value(prior, current) and not reached(current, sources):
            continue
        if _matches_default(prior[0], current[0], left) or _matches_default(current[0], prior[0], right):
            continue
        maybe.append(key)
    for block_name, nested_keys in _REPLACE_MAYBE_NESTED.get(new.type, {}).items():
        maybe.extend(_nested_block_force_new(old.body, new.body, block_name, nested_keys, sources, set()))
    if new.type == "aws_fsx_lustre_file_system":
        old_cap = number(old.body.get("storage_capacity"))
        new_cap = number(new.body.get("storage_capacity"))
        if type(old_cap) is int and type(new_cap) is int and new_cap < old_cap:
            maybe.append("storage_capacity")
    # Terraform leaves these settings of an existing resource as they are.
    ignored = _ignored_by_both(old, new)

    def counts(name: str) -> bool:
        return name in ("provider", "replace_triggered_by") or not ignored(name)

    return [n for n in forced if counts(n)], [n for n in maybe if counts(n)], [n for n in unknown if counts(n)]


_UNMARKED_BUCKET_DETAIL = (
    "Terraform deletes this bucket. That fails while it holds objects, "
    "unless force_destroy is set; then all objects are deleted."
)


# Standalone aws_instance ForceNew attributes measured with Terraform 1.17.3,
# hashicorp/aws 5.100.0 and 6.75.0 (one argument changed at a time).
# Source: internal/service/ec2/ec2_instance.go and
# https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/instance
_INSTANCE_REPLACE_SETTINGS = (
    "ami",
    "availability_zone",
    "subnet_id",
    "key_name",
    "private_ip",
    "host_id",
    "ipv6_addresses",
    "hibernation",
    "enclave_options",
    "cpu_core_count",
    "cpu_threads_per_core",
    # launch_template (name or id); a new version alone was not measured and is treated as replacing today.
    "launch_template",
    "network_interface",
    "ephemeral_block_device",
    "associate_public_ip_address",
    "ebs_optimized",
    "security_groups",
    "tenancy",
    "instance_market_options",
    "private_dns_name_options",
    # AWS provider 6.x only attributes (always ForceNew when present and changed):
    "primary_network_interface",
    "secondary_network_interface",
)
# Replace in provider 5.x; in 6.x replace when disable_api_stop & force_destroy are true or on a Spot server:
_INSTANCE_PLACEMENT_SETTINGS = (
    "placement_group",
    "placement_group_id",
    "placement_partition_number",
)
# Nested ForceNew fields in both 5.x & 6.x.
# ebs_block_device: only device_name and snapshot_id replace; encrypted/kms_key_id/size/type are no-ops in plan.
# cpu_options: amd_sev_snp replaces in both; nested_virtualization updates in place.
_INSTANCE_NESTED_REPLACE: Dict[str, tuple[str, ...]] = {
    "root_block_device": ("encrypted", "kms_key_id"),
    "ebs_block_device": ("device_name", "snapshot_id"),
    "cpu_options": ("amd_sev_snp",),
}
# Nested fields that replace in 5.x and update in place in 6.x:
_INSTANCE_V5_ONLY_NESTED: Dict[str, tuple[str, ...]] = {
    "cpu_options": ("core_count", "threads_per_core"),
}


_USER_DATA = ("user_data", "user_data_base64")


def _private_dns_key(value: Any) -> Any:
    """Normalize `private_dns_name_options` so unset matches AWS defaults."""
    entries = [e for e in (value or []) if isinstance(e, dict)] if isinstance(value, list) else []
    if not entries:
        return ("ip-name", False, False)
    if len(entries) == 1:
        e = entries[0]
        known = {"hostname_type", "enable_resource_name_dns_a_record", "enable_resource_name_dns_aaaa_record", "__is_block__"}
        if set(e.keys()) <= known:
            ht = str(e.get("hostname_type") or '"ip-name"').strip('"')
            return (ht, switch(e.get("enable_resource_name_dns_a_record")),
                    switch(e.get("enable_resource_name_dns_aaaa_record")))
    return value


def _same_instance_default(key: str, prior_val: Any, proposed_val: Any) -> bool:
    if key == "hibernation":
        return same_value(switch(prior_val), switch(proposed_val))
    if key == "tenancy":
        a = "default" if prior_val is None else str(prior_val).strip('"')
        b = "default" if proposed_val is None else str(proposed_val).strip('"')
        return a == b
    if key == "private_dns_name_options":
        return _private_dns_key(prior_val) == _private_dns_key(proposed_val)
    return False


def _ignored_changes(block: Block) -> tuple[bool, set[str]]:
    """Return `(ignore_all, ignored_paths)` from `lifecycle.ignore_changes`."""
    if not isinstance(block.body, dict):
        return False, set()
    lifecycle = block.body.get("lifecycle")
    ignored: set[str] = set()
    for entry in (lifecycle if isinstance(lifecycle, list) else []):
        if not isinstance(entry, dict) or "ignore_changes" not in entry:
            continue
        raw = entry["ignore_changes"]
        if isinstance(raw, str) and raw.strip().strip('"').strip("${}") == "all":
            return True, set()
        for item in (raw if isinstance(raw, list) else [raw]):
            if not isinstance(item, str):
                continue
            text = item.strip()
            if text.startswith("${") and text.endswith("}"):
                text = text[2:-1].strip()
            text = text.strip('"')
            if text == "all":
                return True, set()
            clean = re.sub(r"\[[^\]]*\]", "", text)
            ignored.add(clean)
    return False, ignored


def _ignored_by_both(old: Block, new: Block) -> Callable[[str], bool]:
    """Whether `ignore_changes` names a setting, or all of them, before and after."""
    sides = [_ignored_changes(block) for block in (old, new)]
    return lambda name: all(everything or name in ignored or name.partition(".")[0] in ignored
                            for everything, ignored in sides)


def _is_create_before_destroy(block: Optional[Block]) -> bool:
    if not block or not isinstance(block.body, dict):
        return False
    lifecycle = block.body.get("lifecycle")
    return any(isinstance(entry, dict) and switch(entry.get("create_before_destroy")) is True
               for entry in (lifecycle if isinstance(lifecycle, list) else []))


def _nested_block_force_new(old_body: dict, new_body: dict, block_name: str, keys: tuple[str, ...],
                            sources: set[str], ignored: set[str]) -> list[str]:
    if block_name in ignored:
        return []
    old_entries = [e for e in (old_body.get(block_name) or []) if isinstance(e, dict)]
    new_entries = [e for e in (new_body.get(block_name) or []) if isinstance(e, dict)]
    if block_name in ("root_block_device", "cpu_options"):
        old_entries = old_entries or [{}]
        new_entries = new_entries or [{}]
    elif block_name == "ebs_block_device":
        old_named = [e for e in old_entries if e.get("device_name") is not None]
        new_named = [e for e in new_entries if e.get("device_name") is not None]
        if (old_named or new_named) and len(old_entries) != len(new_entries):
            return [block_name]
        if len(old_entries) != len(new_entries):
            return [f"{block_name}.{k}" for k in keys if any(e.get(k) for e in old_entries + new_entries) and f"{block_name}.{k}" not in ignored]
        old_entries = sorted(old_entries, key=lambda e: str(e.get("device_name") or ""))
        new_entries = sorted(new_entries, key=lambda e: str(e.get("device_name") or ""))
    causes: list[str] = []
    for key in keys:
        path = f"{block_name}.{key}"
        if path in ignored:
            continue
        old_vals = [e.get(key) for e in old_entries]
        new_vals = [e.get(key) for e in new_entries]
        if same_value(old_vals, new_vals) and not reached(new_vals, sources):
            continue
        if key == "encrypted":
            if same_value([switch(v) for v in old_vals], [switch(v) for v in new_vals]) and not reached(new_vals, sources):
                continue
        if key in ("kms_key_id", "snapshot_id", "device_name") and all(v is None for v in old_vals) and all(v is None for v in new_vals):
            continue
        causes.append(path)
    return causes


def _server_replacement_changes(was: Block, current: Block, sources: set[str], left: Dict[str, Block],
                                right: Dict[str, Block], changed: set[str],
                                old_regions: Dict[str, str], new_regions: Dict[str, str],
                                provider_major: Optional[int] = None) -> tuple[list[str], list[str]]:
    if was.duplicate or current.duplicate or not isinstance(was.body, dict) or not isinstance(current.body, dict):
        return [], []
    ignore_all, ignored = _ignored_changes(current)
    if ignore_all:
        return [], []
    value_sources = sources | {a for a in changed if (b := right.get(a) or left.get(a)) is not None and b.kind == "data"}
    forced: list[str] = []
    maybe: list[str] = []
    triggers = _triggers(current)
    if triggers and (not same_value(_triggers(was), triggers) or reached(triggers, changed)):
        forced.append("replace_triggered_by")
    if "region" not in ignored and "provider" not in ignored:
        if _effective_region(was, left, old_regions) != _effective_region(current, right, new_regions):
            forced.append("region" if _own_region(was, left) != _own_region(current, right) else "provider region")
    keys = list(_INSTANCE_REPLACE_SETTINGS)
    replaced_by_data = switch(current.body.get("user_data_replace_on_change"))
    if replaced_by_data is not False:
        keys.extend(_USER_DATA)
    for key in keys:
        if key in ignored:
            continue
        prior, proposed = (with_instance_inputs(b.body, key) for b in (was, current))
        if same_value(prior, proposed) and not reached(proposed, value_sources):
            continue
        if _matches_default(prior[0], proposed[0], left) or _matches_default(proposed[0], prior[0], right):
            continue
        if _same_instance_default(key, prior[0], proposed[0]) and not reached(proposed, value_sources):
            continue
        if (key == "associate_public_ip_address" and (prior[0] is None) != (proposed[0] is None)
                or key in _USER_DATA and replaced_by_data is not True):
            maybe.append(key)
            continue
        forced.append(key)
    for block_name, nested_keys in _INSTANCE_NESTED_REPLACE.items():
        forced.extend(_nested_block_force_new(was.body, current.body, block_name, nested_keys, value_sources, ignored))
    # Provider 6 replaces a Spot server, which the files need not say: a launch template or the server's state can.
    placement_target = forced if provider_major == 5 else maybe
    for key in _INSTANCE_PLACEMENT_SETTINGS:
        if key in ignored:
            continue
        prior, proposed = (with_instance_inputs(b.body, key) for b in (was, current))
        if same_value(prior, proposed) and not reached(proposed, value_sources):
            continue
        if _matches_default(prior[0], proposed[0], left) or _matches_default(proposed[0], prior[0], right):
            continue
        placement_target.append(key)
    if provider_major != 6:
        nested_target = forced if provider_major == 5 else maybe
        for block_name, nested_keys in _INSTANCE_V5_ONLY_NESTED.items():
            nested_target.extend(_nested_block_force_new(was.body, current.body, block_name, nested_keys, value_sources, ignored))
    return forced, maybe


def _server_replacement(address: str, settings: list[str], *,
                        before_body: Optional[Mapping[str, Any]] = None,
                        create_before_destroy: bool = False,
                        uncertain_version: bool = False) -> ExposureFinding:
    body = before_body if isinstance(before_body, Mapping) else {}
    root_blocks = [e for e in (body.get("root_block_device") or []) if isinstance(e, dict)]
    root_kept = any(e.get("delete_on_termination") is not None and switch(e["delete_on_termination"]) is False for e in root_blocks)
    ebs_blocks = [e for e in (body.get("ebs_block_device") or []) if isinstance(e, dict)]
    eph_blocks = [e for e in (body.get("ephemeral_block_device") or [])
                  if isinstance(e, dict) and switch(e.get("no_device")) is not True]
    verb = "may replace" if uncertain_version else "replaces"
    delete_verb = "delete" if uncertain_version else "deletes"
    if root_kept:
        detail = (f"Terraform {verb} this server; its root disk is kept (delete_on_termination = false), "
                  "but the new server starts with an empty root disk.")
    else:
        detail = f"Terraform {verb} this server and {delete_verb} its root disk (delete_on_termination is true by default)."
    notes: list[str] = []
    if ebs_blocks:
        if any(e.get("delete_on_termination") is None or switch(e["delete_on_termination"]) is not False for e in ebs_blocks):
            notes.append("attached ebs_block_device volumes are deleted unless delete_on_termination = false")
        else:
            notes.append("attached ebs_block_device volumes stay unattached")
    if eph_blocks:
        notes.append("instance store (ephemeral) data is wiped")
    if create_before_destroy:
        notes.append("create_before_destroy does not copy disk data")
    if notes:
        second = "; ".join(notes)
        detail += f" {second[0].upper()}{second[1:]}."
    if settings:
        detail += f" Caused by: {', '.join(settings)}."
    title = f"{address} may be replaced" if uncertain_version else f"{address} is replaced"
    return ExposureFinding(
        kind=PROTECTED_REMOVED, title=title, detail=detail,
        current="Replacement",
        fix="Run terraform plan; back up data on the server's disks, or add lifecycle { ignore_changes = [...] } if replacement is not intended.",
        severity=Risk.MEDIUM, resource=address, subject=address,
    )


def _replacement(address: str, what: str, settings: list[str], *, resource_type: str = "",
                 unmarked_bucket: bool = False, uncertain: bool = False) -> ExposureFinding:
    cause = f" Settings {'that may force' if uncertain else 'forcing'} replacement include {', '.join(settings)}." if settings else ""
    title = f"{address} may be replaced" if uncertain else f"{address} is replaced"
    if unmarked_bucket:
        return ExposureFinding(
            kind=PROTECTED_REMOVED, title=title,
            detail=f"{_UNMARKED_BUCKET_DETAIL}{cause}",
            current="Replacement", fix="Run terraform plan, back up or migrate the data first, or revert the setting that forces replacement.",
            severity=Risk.MEDIUM, resource=address, subject=address,
        )
    loss = f" {_LOSS_NOTES[resource_type]}" if resource_type in _LOSS_NOTES else ""
    action = f"Terraform may destroy the old {what} and create a new one." if uncertain else f"Terraform destroys the old {what} and creates a new one."
    return ExposureFinding(
        kind=PROTECTED_REMOVED, title=title,
        detail=f"{action}{loss}{cause} "
               "A snapshot omits later writes. The create_before_destroy option does not copy data.",
        current="Replacement", fix="Run terraform plan, back up or migrate the data first, or revert the setting that forces replacement.",
        severity=Risk.HIGH, resource=address, subject=address,
    )


def _removed(address: str, what: str, instance_title: str = "", *, resource_type: str = "",
             unmarked_bucket: bool = False) -> ExposureFinding:
    finding = protected_removed_finding(address, what, instance_title)
    if unmarked_bucket:
        return replace(finding, detail=_UNMARKED_BUCKET_DETAIL, severity=Risk.MEDIUM)
    if resource_type in _LOSS_NOTES:
        return replace(finding, detail=f"{finding.detail} {_LOSS_NOTES[resource_type]}")
    return finding


def _as_configured(finding: ExposureFinding, was: Optional[Block], now: Optional[Block], settings: Iterable[str] = ()) -> ExposureFinding:
    """The finding, corrected where a setting keeps Terraform from deleting anything.

    `now` is the block that stays; None: it left the configuration, and with it its prevent_destroy.
    """
    if _has_prevent_destroy(now):
        cause = f" Caused by: {', '.join(settings)}." if settings else ""
        needs = "may need" if " may be " in finding.title else "needs"
        return replace(finding, title=f"{finding.resource}: prevent_destroy stops this change", severity=Risk.MEDIUM,
                       detail=f"The change {needs} Terraform to delete this resource or a copy of it. With prevent_destroy = true the plan then fails, so nothing is deleted.{cause}",
                       current="The plan fails", fix="Revert the setting, or move the data first and then remove prevent_destroy on purpose.")
    body = was.body if was and isinstance(was.body, dict) else {}
    # Terraform deletes with the settings of the state, which are those from before the change.
    if was and was.type == "aws_cloudwatch_log_group" and switch(body.get("skip_destroy")) is True:
        return replace(finding, severity=Risk.MEDIUM, detail="skip_destroy = true keeps this log group and its logs in AWS, but Terraform no longer manages it."
                       + (" It creates a new, empty log group." if now else ""),
                       current="Kept in AWS, not managed", fix="Confirm that this is intended. Nothing deletes the old logs any more, except their retention time.")
    return finding


def _removal_findings(before: AnalysisResult, after: AnalysisResult, sources: set[str],
                      gaps: List[Diagnostic]) -> List[ExposureFinding]:
    """Resources that left the configuration; an absent resource is not a safe one."""
    old, new = _managed(before), _managed(after)
    if not old or new is None:
        return []
    if any(d.code == "UNSUPPORTED_HCL_JSON" for d in after.diagnostics):
        return []  # resources may have moved into a .tf.json file that is not read
    unread = modules_not_read(after.diagnostics)
    # What was in a module that can no longer be read is not gone for that reason.
    old = {address: kind for address, kind in old.items() if inside(address, unread) is None}
    findings = [all_removed_finding(len(old))] if old and not new else []
    renamed = _renames(before, after)
    sensitive = _sensitive_buckets(before) | set(before.graph.graph.get("sensitive_buckets", ()))
    left, right = (side.graph.graph.get("blocks") or {} for side in (before, after))
    short = _short_names(before, after)
    moves = instances.literal_moves(right)
    changed = sources | {a for a in left.keys() | right.keys()
                         if a not in left or a not in right or left[a].fingerprint != right[a].fingerprint}
    while True:
        more = {a for a, b in right.items() if a not in changed and b.references & changed}
        if not more:
            break
        changed |= more
    collections = None
    replacements = after.graph.graph.get("replacements", {})
    old_regions, new_regions = _provider_regions(left), _provider_regions(right)
    for address, resource_type in sorted(old.items()):
        what = _PROTECTED.get(resource_type)
        if not what:
            continue
        unmarked_bucket = resource_type == "aws_s3_bucket" and address not in sensitive
        if unmarked_bucket:
            what = "bucket"
        now = renamed.get(address, address)
        if now not in new:
            findings.append(_as_configured(_removed(address, what, resource_type=resource_type, unmarked_bucket=unmarked_bucket),
                                           left.get(short.get(address, address)), None))
            continue
        if now in replacements:
            findings.append(_replacement(now, what, replacements[now], resource_type=resource_type,
                                         unmarked_bucket=unmarked_bucket))
            continue
        was, current = left.get(short.get(address, address)), right.get(short.get(now, now))
        if not was or not current:  # plans already have one address per instance
            continue
        prior, proposed = instances.keys(was, left), instances.keys(current, right)
        forced, maybe, unknown = _replacement_changes(was, current, sources, left, right, changed)
        if _effective_region(was, left, old_regions) != _effective_region(current, right, new_regions):
            forced.append("region" if _own_region(was, left) != _own_region(current, right) else "provider region")
        unresolved = False
        lost = ""
        if prior is None or proposed is None:
            if collections is None:
                collections = instances.changed_collections(left, right, sources)
            unresolved = (instances.inputs_changed(was, current, collections)
                          and not instances.only_growth(was, current, left, right))
        else:
            lost = instances.missing(address, now, prior, proposed, moves)
        if (forced or maybe) and all(keys is None or keys for keys in (prior, proposed)):
            finding = _replacement(now, what, forced + maybe, resource_type=resource_type,
                                   unmarked_bucket=unmarked_bucket, uncertain=bool(maybe) and not forced)
            findings.append(_as_configured(replace(finding, detail=f"{finding.detail} {lost}.") if lost else finding, was, current, forced + maybe))
        elif lost:
            findings.append(_as_configured(_removed(address, what, lost, resource_type=resource_type, unmarked_bucket=unmarked_bucket), was, current))
        elif unknown:
            gaps.append(review_note(now, unknown))
        elif unresolved:
            gaps.append(Diagnostic("INSTANCE_COUNT_UNRESOLVED",
                                   "The number of copies could not be compared. Check the Terraform plan.",
                                   resource=now))
    for address, resource_type in sorted(old.items()):
        if resource_type != "aws_instance":
            continue
        now = renamed.get(address, address)
        if now not in new:
            continue
        if now in replacements:
            before_attrs = node_of(before.graph, address).attributes if before.graph.has_node(address) else {}
            findings.append(_server_replacement(now, replacements[now], before_body=before_attrs))
            continue
        was, current = left.get(short.get(address, address)), right.get(short.get(now, now))
        if not was or not current:
            continue
        prior, proposed = instances.keys(was, left), instances.keys(current, right)
        if prior is not None and not prior or proposed is not None and not proposed:
            continue
        provider_major = after.graph.graph.get("aws_provider_major")
        forced, maybe = _server_replacement_changes(
            was, current, sources, left, right, changed, old_regions, new_regions, provider_major=provider_major
        )
        key_swap = (
            prior is not None and proposed is not None
            and bool(instances.missing(address, now, prior, proposed, moves))
            and bool(set(proposed) - set(prior))
        )
        if forced or maybe or key_swap:
            causes = forced + maybe
            if key_swap and not causes:
                causes = ["count/for_each"]
            findings.append(_as_configured(_server_replacement(
                now, causes, before_body=was.body if isinstance(was.body, dict) else {},
                create_before_destroy=_is_create_before_destroy(current),
                uncertain_version=bool(maybe) and not forced and not key_swap,
            ), was, current, causes))
    return findings


def _weakened_findings(before: AnalysisResult, after: AnalysisResult) -> List[ExposureFinding]:
    """Protections that this change takes away from something that stays."""
    renamed, present = _renames(before, after), _managed(after) or {}
    sensitive = _sensitive_buckets(before) | _sensitive_buckets(after)
    managed = _managed(before) or {}

    def stays(bucket: str) -> bool:
        """Only a bucket of this configuration can be known to be gone."""
        return renamed.get(bucket, bucket) in present or managed.get(bucket) != "aws_s3_bucket"

    findings = []
    new_guards = after.graph.graph.get("bucket_guards", {})
    for bucket, flags in sorted(before.graph.graph.get("bucket_guards", {}).items()):
        now = renamed.get(bucket, bucket)
        lost = set(flags) - set(new_guards.get(now, ()))
        if lost and stays(bucket):
            findings.append(guard_removed_finding(now, lost, bucket in sensitive or now in sensitive))
    new_encryption = after.graph.graph.get("bucket_encryption", {})
    old_encryption = {renamed.get(b, b): (algorithm, renamed.get(key, key)) for b, (algorithm, key)
                      in before.graph.graph.get("bucket_encryption", {}).items()}
    for bucket in sorted(set(old_encryption) | set(new_encryption)):
        found = encryption_finding(bucket, old_encryption.get(bucket), new_encryption.get(bucket))
        if found and (stays(bucket) or bucket in new_encryption):
            findings.append(found)
    new_denies = after.graph.graph.get("denies", {})
    for target, denies in sorted(before.graph.graph.get("denies", {}).items()):
        now = renamed.get(target, target)
        if now in present and set(denies) - set(new_denies.get(now, ())):
            findings.append(deny_removed_finding(now))
    findings.extend(wider_service_access(before.graph.graph.get("service_grants", {}), after.graph.graph.get("service_grants", {}), renamed))
    old_blocks, new_blocks = before.graph.graph.get("blocks"), after.graph.graph.get("blocks")
    if _managed(before):
        old_targets = provider_targets(old_blocks)
        changed = [address for address, digest in provider_targets(new_blocks).items()
                   if digest != old_targets.get(address, "")]
        changed += [address for address, digest in old_targets.items() if digest and address not in (new_blocks or {})]
        in_modules = {f"provider.{short}": real for side in (before, after)
                      for short, real in (side.graph.graph.get("aliases") or {}).items()}
        findings.extend(provider_changed_finding(in_modules.get(address, address)) for address in changed)
        old_regions, new_regions = _provider_regions(old_blocks), _provider_regions(new_blocks)
        if old_blocks is not None and new_blocks is not None:
            short = _short_names(before, after)
            region_providers: set[str] = set()
            region_resources: set[str] = set()
            for address, resource_type in sorted(managed.items()):
                now = renamed.get(address, address)
                if now not in present or not resource_type.startswith("aws_"):
                    continue
                was, current = old_blocks.get(short.get(address, address)), new_blocks.get(short.get(now, now))
                if not was or not current:
                    continue
                if _effective_region(was, old_blocks, old_regions) != _effective_region(current, new_blocks, new_regions):
                    if resource_type == "aws_instance":
                        continue  # already reported by _server_replacement (one finding per edit)
                    old_prov, new_prov = _provider_address(was), _provider_address(current)
                    if old_prov == new_prov and _own_region(was, old_blocks) == _own_region(current, new_blocks):
                        if new_prov not in changed:
                            region_providers.add(new_prov)
                    else:
                        region_resources.add(now)
            for mod_addr, mod_block in old_blocks.items():
                if mod_block.kind != "module" or mod_addr not in new_blocks:
                    continue
                for prov in _module_providers(mod_block) | _module_providers(new_blocks[mod_addr]):
                    if prov not in changed and old_regions.get(prov, "") != new_regions.get(prov, ""):
                        region_providers.add(prov)
            findings.extend(provider_region_changed_finding(in_modules.get(address, address))
                            for address in sorted(region_providers))
            findings.extend(provider_region_changed_finding(address) for address in sorted(region_resources))
        else:
            for address, attrs in sorted((after.graph.graph.get("replacements") or {}).items()):
                if "region" in attrs and managed.get(address) not in _PROTECTED and managed.get(address) != "aws_instance":
                    findings.append(provider_region_changed_finding(address))
    scripts = old_blocks is not None and new_blocks is not None
    short_names = _short_names(before, after) if scripts else {}
    for address in before.graph.nodes:
        now = renamed.get(address, address)
        old_node = node_of(before.graph, address)
        if old_node.type is NodeType.EC2 and after.graph.has_node(now):
            cur_block = (new_blocks or {}).get(short_names.get(now, now))
            replaced_by_ud = bool(cur_block and isinstance(cur_block.body, dict)
                                  and switch(cur_block.body.get("user_data_replace_on_change")) is not False)
            for finding in server_findings(now, old_node.attributes, node_of(after.graph, now).attributes, scripts):
                if replaced_by_ud and finding.kind == "startup_script_changed":
                    continue  # already reported by _server_replacement (one finding per edit)
                findings.append(finding)
    return findings


def _changed_values(old: Any, old_blocks: Mapping, new: Any, new_blocks: Mapping) -> List[str]:
    """The locals, variables and data sources behind a setting that hold something else now."""
    before, after = values_behind(old, old_blocks), values_behind(new, new_blocks)
    return sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))


def _script_parts(block: Any, server: bool) -> Any:
    if block is None or not isinstance(block.body, dict):
        return None
    if server:
        return [block.body.get(name) for name in ("user_data", "user_data_base64")]
    if block.kind == "data":
        return block.body
    return [block.body.get(name) for name in ("provisioner", "triggers", "triggers_replace")]


def _script_file_findings(before: AnalysisResult, after: AnalysisResult,
                          files: Optional[Tuple[Optional[FileDigests], Optional[FileDigests]]]
                          ) -> Tuple[List[ExposureFinding], List[Diagnostic]]:
    """Start scripts and commands whose text stayed the same, while a file or a value that they use changed."""
    old_blocks, new_blocks = before.graph.graph.get("blocks"), after.graph.graph.get("blocks")
    if old_blocks is None or new_blocks is None:   # a plan shows no files
        return [], []
    old_files, new_files = files or (None, None)
    short = _short_names(before, after)
    real = {name: address for address, name in short.items()}
    folders = {posixpath.dirname(block.source_file) or "." for blocks in (old_blocks, new_blocks)
               for block in blocks.values() if block.source_file}
    renamed = _renames(before, after)
    findings: List[ExposureFinding] = []
    notes: List[Diagnostic] = []

    def check(address: str, old_block: Any, new_block: Any, server: bool) -> None:
        reads = (server_reads if server else command_reads)
        names, possible, unseen = changed_names(reads(old_block, old_blocks) | reads(new_block, new_blocks),
                                      folders, old_files, new_files)
        values = _changed_values(_script_parts(old_block, server), old_blocks, _script_parts(new_block, server), new_blocks)
        if names or values or possible:
            findings.append((script_file_finding if server else command_file_finding)(address, names, values, possible))
        elif unseen:
            notes.append(Diagnostic(
                SCRIPT_FILE_NOT_SEEN,
                f"The script {file_names(unseen)} is not part of what you gave. If it changed, look at it yourself. "
                "Files that the script calls in turn are not followed either.",
                severity="info", resource=address, blocks_analysis=False))

    for address in before.graph.nodes:
        now = renamed.get(address, address)
        if node_of(before.graph, address).type is NodeType.EC2 and after.graph.has_node(now):
            check(now, old_blocks.get(short.get(address, address)), new_blocks.get(short.get(now, now)), True)
    old_commands = command_blocks(old_blocks)
    for name in sorted(set(command_blocks(new_blocks)) & set(old_commands)):
        check(real.get(name, name), old_blocks[name], new_blocks[name], False)
    return findings, notes


def _provider_address(block: Block) -> str:
    raw = block.body.get("provider") if isinstance(block.body, dict) else None
    if isinstance(raw, str):
        name = raw[2:-1] if raw.startswith("${") and raw.endswith("}") else raw.strip('"')
        if name.startswith("aws."):
            return f"provider.{name}"
    return "provider.aws"


def _resolve_region(value: object, blocks: Dict[str, Block]) -> str:
    """Canonical key for an AWS region setting; literal values and unoverridden variable defaults match."""
    if value is None:
        return ""
    if isinstance(value, str):
        text = value.strip()
        if "${" not in text and "%{" not in text:
            return "lit:" + text.strip('"')
        match = re.fullmatch(r"\$\{\s*var\.([\w-]+)\s*\}", text)
        if match:
            variable = blocks.get("var." + match[1])
            if (variable and not variable.duplicate and not variable.overrides and not variable.outside
                    and isinstance(variable.body, dict)):
                default = variable.body.get("default")
                if isinstance(default, str) and "${" not in default and "%{" not in default:
                    return "lit:" + default.strip('"')
    return value_digest(value, blocks)


def _own_region(block: Block, blocks: Dict[str, Block]) -> Optional[str]:
    raw = block.body.get("region") if isinstance(block.body, dict) else None
    return _resolve_region(raw, blocks) if raw is not None else None


def _effective_region(block: Block, blocks: Dict[str, Block], provider_regions: Dict[str, str]) -> str:
    own = _own_region(block, blocks)
    return own if own is not None else provider_regions.get(_provider_address(block), "")


def _module_providers(block: Block) -> set[str]:
    given = block.body.get("providers") if isinstance(block.body, dict) else None
    found: set[str] = set()
    if isinstance(given, dict):
        for outer in given.values():
            if isinstance(outer, str):
                name = outer[2:-1] if outer.startswith("${") and outer.endswith("}") else outer.strip('"')
                if name == "aws" or name.startswith("aws."):
                    found.add(f"provider.{name}")
    return found or {"provider.aws"}


def _provider_regions(blocks: Optional[Dict[str, Block]]) -> Dict[str, str]:
    """{AWS provider block: canonical key or digest of its region setting}."""
    found = {}
    for address, block in (blocks or {}).items():
        if block.kind == "provider" and address.startswith("provider.aws"):
            if block.duplicate or not isinstance(block.body, dict):
                found[address] = value_digest({"duplicate": block.fingerprint}, blocks or {})
            elif "region" in block.body:
                found[address] = _resolve_region(block.body["region"], blocks or {})
            else:
                found[address] = ""
    return found


def _short_names(before: AnalysisResult, after: AnalysisResult) -> Dict[str, str]:
    """`{address: its name in the blocks}` of what is in local modules."""
    return {real: name for side in (before, after) for name, real in (side.graph.graph.get("aliases") or {}).items()}


def _only_renamed(before: AnalysisResult, after: AnalysisResult, renamed: Dict[str, str]) -> bool:
    """Whether the Terraform files differ in these names only. A renamed server can be another server."""
    old, new = before.graph.graph.get("blocks"), after.graph.graph.get("blocks")
    if not renamed or old is None or new is None:   # a plan
        return False
    short = _short_names(before, after)
    renamed = {short.get(was, was): short.get(now, now) for was, now in renamed.items()}
    word = re.compile(r"(?<![\w.-])(" + "|".join(
        re.escape(a) for a in sorted(renamed, key=len, reverse=True)) + r")(?![\w-])")

    def content(blocks: Dict[str, Block]) -> Dict[str, str]:
        return {word.sub(lambda m: renamed[m[1]], address): word.sub(lambda m: renamed[m[1]], json.dumps(
            [block.kind, block.body if block.body is not None else block.fingerprint, block.overrides, block.duplicate],
            sort_keys=True, default=str)) for address, block in blocks.items() if block.type != "moved"}

    return content(old) == content(new)


def _retention_defaults(
    left: Dict[str, Block], right: Dict[str, Block], was: dict, now: dict, attr: str,
    assumed: Optional[set[str]] = None,
) -> Tuple[dict, dict]:
    """Keeping logs or backups longer is harmless when the exact same `var.<name>` is on both sides."""
    from blastradius.graph.inherited import _same_variable_overrides

    def _literal_local(blocks: Dict[str, Block], body: dict) -> dict:
        match = re.fullmatch(r"\$\{local\.([\w-]+)\}", str(body.get(attr)))
        source = blocks.get(f"local.{match[1]}") if match else None
        if source is None or source.duplicate or source.kind != "local":
            return body
        value = number(source.body)
        return {**body, attr: value} if type(value) is int else body

    raw_was, raw_now = was.get(attr), now.get(attr)
    if raw_was == raw_now:
        match = re.fullmatch(r"\$\{var\.([\w-]+)\}", str(raw_now))
        if match:
            address = f"var.{match[1]}"
            old_src, new_src = left.get(address), right.get(address)
            if (old_src is not None and new_src is not None
                    and not old_src.duplicate and not new_src.duplicate
                    and old_src.kind == "variable" and new_src.kind == "variable"
                    and _same_variable_overrides(old_src, new_src)
                    and isinstance(old_src.body, dict) and isinstance(new_src.body, dict)):
                # The same automatic assignment supersedes both fallback defaults.
                if old_src.automatic_number is not None and old_src.automatic_number == new_src.automatic_number:
                    return {**was, attr: old_src.automatic_number}, {**now, attr: new_src.automatic_number}
                old_val = number(old_src.body.get("default"))
                new_val = number(new_src.body.get("default"))
                if type(old_val) is int and type(new_val) is int:
                    if assumed is not None and old_val != new_val:
                        assumed.add(address)
                    return {**was, attr: old_val}, {**now, attr: new_val}
    return _literal_local(left, was), _literal_local(right, now)


# Settings whose change makes Terraform replace a security group, measured with AWS provider 5.100.0 and 6.75.0.
_GROUP_REPLACE_SETTINGS = ("description", "name", "name_prefix", "vpc_id")
_GROUP_DEFAULT_DESCRIPTION = '"Managed by Terraform"'


def _replaced_groups(before: AnalysisResult, after: AnalysisResult, sources: set[str]) -> List[Diagnostic]:
    """A replaced security group loses no data, but deleting it fails or waits while servers still use it."""
    old, new = _managed(before) or {}, _managed(after) or {}
    renamed, short = _renames(before, after), _short_names(before, after)
    replacements = after.graph.graph.get("replacements") or {}
    left, right = (side.graph.graph.get("blocks") or {} for side in (before, after))
    aliases = after.graph.graph.get("aliases") or {}
    notes = []
    for address, kind in sorted(old.items()):
        now = renamed.get(address, address)
        if kind != "aws_security_group" or new.get(now) != kind:
            continue
        if now in replacements:
            causes = list(replacements[now])
        else:
            was, current = left.get(short.get(address, address)), right.get(short.get(now, now))
            if not was or not current or not isinstance(was.body, dict) or not isinstance(current.body, dict):
                continue
            causes = []
            for key in _GROUP_REPLACE_SETTINGS:
                prior, proposed = (with_instance_inputs(b.body, key) for b in (was, current))
                if key == "description":
                    prior, proposed = ([_GROUP_DEFAULT_DESCRIPTION if v[0] is None else v[0], *v[1:]] for v in (prior, proposed))
                if not same_value(prior, proposed) or reached(proposed, sources):
                    causes.append(key)
            if not causes:
                continue
        named = " and ".join(causes)
        notes.append(Diagnostic(
            GROUP_REPLACED,
            f"{aliases.get(now, now)} is replaced" + (f" because its {named} changed." if causes else ".")
            + " Deleting the old group fails or waits while servers still use it.",
            resource=aliases.get(now, now), blocks_analysis=False))
    return notes


# Types that hold no data and protect nothing: Terraform may stop managing them without a review.
_FORGET_HOLDS_NOTHING = frozenset({
    "aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
    "aws_vpc_security_group_egress_rule", "aws_iam_role", "aws_subnet", "aws_route_table", "aws_route",
    "aws_route_table_association"})


def _with_forgotten(after: AnalysisResult) -> AnalysisResult:
    """A `removed` block with `destroy = false`: the resource stays in AWS, but Terraform no longer manages it."""
    aliases = after.graph.graph.get("aliases") or {}
    notes = []
    for address, kind in sorted((after.graph.graph.get("forgotten") or {}).items()):
        real = aliases.get(address, address)
        what = "bucket" if kind == "aws_s3_bucket" else _PROTECTED.get(kind)
        harmless = kind in _FORGET_HOLDS_NOTHING
        notes.append(Diagnostic(
            FORGOTTEN,
            f"{real} stays in AWS as it is, but Terraform no longer manages it: nothing in this configuration protects or "
            "restores it any more." + ("" if harmless else (f" It is a {what}, which holds data." if what else
                                       " It may hold data or protect other resources.") + " Confirm who looks after it now."),
            resource=real, blocks_analysis=not harmless))
    return replace(after, diagnostics=[*after.diagnostics, *notes]) if notes else after


def _with_changed_settings(before: AnalysisResult, after: AnalysisResult) -> AnalysisResult:
    old, new, renamed = _managed(before) or {}, _managed(after) or {}, _renames(before, after)
    types = {**{renamed.get(address, address): kind for address, kind in old.items()}, **new}
    # When every change of a plan is on the list of harmless ones, so are the settings that are not evaluated.
    # Keep the generic check for older plans with only a settings digest.
    checked = {renamed.get(address, address) if side is before else address for side in (before, after)
               for address, state in side.graph.graph.get("network", {}).items()
               if types.get(renamed.get(address, address)) == "aws_main_route_table_association" and state.table}
    changed = [] if _harmless_plan(before, after) else changed_settings(
        before.graph.graph.get("tracked", {}), after.graph.graph.get("tracked", {}), types, renamed, checked)
    left, right = (side.graph.graph.get("blocks") or {} for side in (before, after))
    sources = changed_sources(left, right)
    short = _short_names(before, after)
    names = {short.get(was, was): short.get(now, now) for was, now in renamed.items()}
    notes = [Diagnostic(
        CHANGED_SETTING, "This change alters or removes a resource whose settings are not evaluated, such as how data is encrypted, kept or deleted.",
        resource=address) for address in changed]
    aliases = after.graph.graph.get("aliases") or {}
    for source in sorted(left):
        address = names.get(source, source)
        if address not in right or right[address].type not in SETTINGS or right[address].kind != "resource":
            continue
        was, now = left[source].body, right[address].body
        kind = right[address].type
        real = aliases.get(address, address)
        if left[source].duplicate or right[address].duplicate:
            if left[source].fingerprint != right[address].fingerprint or right[address].references & sources:
                notes.append(review_note(real, ["data protection"]))
            continue
        if not isinstance(was, dict) or not isinstance(now, dict):
            continue
        assumed_vars: set[str] = set()
        written = was, now
        if kind == "aws_cloudwatch_log_group":
            was, now = _retention_defaults(left, right, was, now, "retention_in_days", assumed_vars)
        elif "backup_retention_period" in SETTINGS[kind]:
            was, now = _retention_defaults(left, right, was, now, "backup_retention_period", assumed_vars)
        ignored = _ignored_by_both(left[source], right[address])
        paths = [path for path in weaker(kind, was, now) if not ignored(path)]
        # The default of a variable is no certain value. A local with a plain number is.
        certain, open_ = explained(kind, paths, *(written if assumed_vars else (was, now)))
        added = []
        for path in (*SETTINGS[kind], *(["lifecycle_rule"] if kind == "aws_s3_bucket" else [])):
            if label(path) in open_ or ignored(path):
                continue
            # A weaker setting of one disk says nothing about the same setting of another one.
            sides = without_certain(kind, path, was, now) if path in paths else (values(was, path), values(now, path))
            old_inputs, inputs = (with_instance_inputs({**body, path: side}, path) for body, side in zip((was, now), sides))
            if reached(inputs, sources) or not same_value(inputs[1:], old_inputs[1:]):
                added.append(label(path))
        if certain:
            notes.append(weaker_note(real, certain))
        if open_ or added:
            notes.append(review_note(real, [*open_, *added]))
        elif assumed_vars and not certain:
            from blastradius.graph.inherited import UNSEEN_VALUES
            for var_addr in sorted(assumed_vars):
                named = re.compile(re.escape(var_addr) + r"(?![\w-])")   # `var.days` is not `var.days_long`
                if not any(d.code == UNSEEN_VALUES and named.search(d.message) for d in (*after.diagnostics, *notes)):
                    notes.append(Diagnostic(
                        UNSEEN_VALUES,
                        f"The default of {var_addr} was used. A -var flag, TF_VAR_ environment variable or .tfvars file can override it.",
                        resource=var_addr,
                        blocks_analysis=False,
                    ))
    before_aliases = before.graph.graph.get("aliases") or {}
    for source, old_block in sorted(left.items()):
        if old_block.kind != "resource" or not _has_prevent_destroy(old_block):
            continue
        address = names.get(source, source)
        new_block = right.get(address)
        real = before_aliases.get(source, source)
        if new_block is None and inside(real, modules_not_read(after.diagnostics)):
            continue
        if new_block is None or not _has_prevent_destroy(new_block):
            notes.append(weaker_note(real, [_NO_PREVENT_DESTROY]))
    for address, block in sorted(right.items()):
        if block.type != "import":
            continue
        prior = left.get(address)
        if prior is not None and prior.fingerprint == block.fingerprint and not (block.references & sources):
            continue
        target = ""
        if isinstance(block.body, dict) and isinstance(block.body.get("to"), str):
            raw = block.body["to"]
            target = raw[2:-1] if raw.startswith("${") and raw.endswith("}") else raw.strip('"')
        subject = aliases.get(target, target) or "import"
        notes.append(Diagnostic(
            CHANGED_SETTING,
            f"{subject} is imported from existing AWS infrastructure. Run terraform plan and confirm Terraform does not modify or replace the existing AWS resource.",
            resource=subject,
        ))
    if not notes:
        return after
    return replace(after, diagnostics=[*after.diagnostics, *notes])


def _weaker_settings(after: AnalysisResult) -> tuple[AnalysisResult, list[ExposureFinding]]:
    """One finding per resource for the settings that are certainly weaker."""
    by_resource: dict[str, list[str]] = {}
    for item in after.diagnostics:
        if item.code == WEAKER_SETTING:
            by_resource.setdefault(item.resource, []).append(item.message)
    if not by_resource:
        return after, []
    return replace(after, diagnostics=[d for d in after.diagnostics if d.code != WEAKER_SETTING]), [
        ExposureFinding(
            kind=WEAKER_PROTECTION, resource=resource, subject=resource, severity=Risk.MEDIUM,
            title=f"{resource}: {'; '.join(dict.fromkeys(parts))}",
            detail="The value of this setting is known, and it protects less than before.",
            current=resource,
            fix="Restore prevent_destroy = true unless you intend to delete or replace it." if parts == [_NO_PREVENT_DESTROY]
            else "Confirm that this is intended.",
        ) for resource, parts in by_resource.items()]


def _harmless_plan(before: AnalysisResult, after: AnalysisResult) -> bool:
    return bool(before.graph.graph.get("harmless_change") and after.graph.graph.get("harmless_change"))


def _has_variables(result: AnalysisResult) -> bool:
    return any(block.kind == "variable" for block in (result.graph.graph.get("blocks") or {}).values())


def _module_folders(side: AnalysisResult) -> set[str]:
    """The folders of the local modules, by their path from the analyzed folder, also of those that were not read."""
    blocks = (side.graph.graph.get("blocks") or {}).values()
    folders = {posixpath.dirname(block.source_file) or "." for block in blocks if block.source_file}
    calls = [local_folder((block.body.get("call") or block.body).get("source"), posixpath.dirname(block.source_file) or ".")
             for block in blocks if isinstance(block.body, dict) and (
                 block.kind == "module" or block.type == "module_call" and isinstance(block.body.get("call"), dict))]
    return folders | {folder for folder in calls if folder}


def _changed_in_unread_modules(before: AnalysisResult, after: AnalysisResult, was: Mapping[str, str], now: Mapping[str, str]) -> set[str]:
    """Changed files of a local module whose folder is not part of the input, for example beside a `.tf.json` file."""
    read = {posixpath.dirname(block.source_file) or "." for side in (before, after)
            for block in (side.graph.graph.get("blocks") or {}).values() if block.source_file}
    folders = (_module_folders(before) | _module_folders(after)) - read
    return {path for path in was.keys() | now.keys()
            if was.get(path) != now.get(path) and posixpath.dirname(path) in folders and not path.endswith((".md", LOCK))}


def _changed_beside(before: AnalysisResult, after: AnalysisResult, was: Mapping[str, str], now: Mapping[str, str]) -> tuple[list[str], list[str]]:
    """Changed files that the code reads by name, and all others that were not read, when the code reads files at all."""
    readers = [block for side in (before, after) for block in (side.graph.graph.get("blocks") or {}).values() if block.outside]
    if not readers:
        return [], []
    text = json.dumps([block.body for block in readers], default=str)
    named = [path for path in _changed_files(was, now) if posixpath.basename(path) in text]
    return named, [path for path in _not_read(before, after, was, now) if path not in named]


def _changed_files(was: Mapping[str, str], now: Mapping[str, str]) -> list[str]:
    return sorted(path for path in was.keys() | now.keys()
                  if was.get(path) != now.get(path) and posixpath.basename(path) not in (".", ".."))


def _not_read(before: AnalysisResult, after: AnalysisResult, was: Mapping[str, str], now: Mapping[str, str]) -> list[str]:
    """Changed files that are not a part of the analyzed Terraform code."""
    read = {posixpath.dirname(block.source_file) or "." for side in (before, after)
            for block in (side.graph.graph.get("blocks") or {}).values() if block.source_file}
    return [path for path in _changed_files(was, now) if not (path.endswith(".tf") and (posixpath.dirname(path) or ".") in read)]


def _block_names(side: AnalysisResult) -> set[str]:
    aliases = side.graph.graph.get("aliases") or {}
    return {aliases.get(address, address) for address in side.graph.graph.get("blocks") or {}}


def compare(before: AnalysisResult, after: AnalysisResult, inherit: bool = True, same_values: bool = True,
            same_files: Optional[bool] = None,
            files: Optional[Tuple[Optional[FileDigests], Optional[FileDigests]]] = None,
            locks: Optional[Tuple[Optional[str], Optional[str]]] = None, values_file: str = "") -> GraphDiff:
    """Compute the security diff between a BEFORE and an AFTER analysis.

    `inherit=False` leaves every coverage gap as it is, whether or not the change touched it.
    `same_values=False` says that the change touches a file that was not read and that can give the
    variables other values. A default, or a part that uses a variable, then counts as changed.
    `same_files=True` says that the change touches no file that Terraform reads as data, `False` that it may.
    `files` holds the digests of the other files on both sides, so that a start script or a command that
    reads a changed file is noticed. Without them such a file is not seen, and a note says so. They also
    show OpenTofu and Terragrunt files beside the Terraform files. `locks` holds the provider lock file of
    both sides. `values_file` names the file that makes `same_values` False, when it is known.
    """
    if locks:   # the folders of a Git range or of the GitHub App do not hold the lock file
        after.graph.graph["aws_provider_major"] = aws_provider_major(after.graph.graph.get("blocks"), locks[1])
    same_commands = same_values
    if not same_values and (_has_variables(before) or _has_variables(after)):
        inherit = False
        after = _with_diagnostic(
            after, VALUES_CAN_DIFFER,
            f"This change also touches {shown([values_file])}, which chooses the Terraform version."
            if posixpath.basename(values_file) == ".terraform-version" else
            "This change also touches a file outside the analyzed Terraform files that can give the variables other values"
            + (f" ({shown([values_file])})" if values_file else "") + ", such as a variable file, a workflow or a script.", False)
    else:
        same_values = True
    old, new = _managed(before), _managed(after)
    if old is not None and new is not None and not old:
        if new:
            before = _with_diagnostic(
                before, EMPTY_BASELINE,
                "The baseline has no managed resources; everything in the change is treated as new.", False)
        else:
            after = _with_diagnostic(
                after, NOTHING_TO_ANALYZE,
                "Neither side contains a managed resource or module call, so nothing was analyzed.", True)
    if inherit:
        old_notes, new_notes = mark_inherited(
            before.graph.graph.get("blocks"), after.graph.graph.get("blocks"), before.diagnostics, after.diagnostics,
            _harmless_plan(before, after), _short_names(before, after),
            plan_tags=any(side.graph.graph.get("tags_change", True) for side in (before, after)),
            no_tags=set(before.graph.graph.get("policies_without_tags") or ()) & set(after.graph.graph.get("policies_without_tags") or ()),
            same_files=same_files, same_commands=same_commands)
        if old_notes is not before.diagnostics:
            before, after = replace(before, diagnostics=old_notes), replace(after, diagnostics=new_notes)
    after = _with_changed_settings(before, after)
    after = _with_forgotten(after)
    if inherit and _harmless_plan(before, after):
        # Every new resource was found to be empty and to give nobody access, so what it is part of does not matter.
        created = set(new or {}) - set(old or {})
        after = replace(after, diagnostics=[
            d for d in after.diagnostics if d.resource not in created or d.code not in _ABOUT_A_NEW_RESOURCE])
        # A type that is not read, of which every resource is new and was judged in full.
        types = new or {}
        judged = {kind for kind in JUDGED_WHEN_NEW if kind in types.values()
                  and all(address in created for address, of in types.items() if of == kind)}
        after = replace(after, diagnostics=[
            replace(d, blocks_analysis=False) if d.code == "UNSUPPORTED_RESOURCE" and not d.resource and d.blocks_analysis
            and d.message.rsplit(": ", 1)[-1] in judged else d for d in after.diagnostics])
    diff = GraphDiff(before=before, after=after)

    before_nodes, after_nodes = set(before.graph.nodes), set(after.graph.nodes)
    diff.new_nodes = sorted(after_nodes - before_nodes)
    diff.removed_nodes = sorted(before_nodes - after_nodes)

    before_edges, after_edges = _edges(before), _edges(after)
    diff.new_edges = [after_edges[k] for k in sorted(set(after_edges) - set(before_edges))]
    diff.removed_edges = [before_edges[k] for k in sorted(set(before_edges) - set(after_edges))]

    if same_values and not diff.new_nodes and not diff.new_edges:
        diff.before, diff.after = _settle_unchanged_defaults(before, after)

    # A resource that only got a new name was already reachable.
    renamed = _renames(before, after)
    # Public access that had a condition and no longer has one is new access for everyone.
    let_in = {renamed.get(target, target): _everyone(edge) for (_, target), edge in before_edges.items()
              if edge.relationship is Relationship.PUBLIC_ACCESS}
    opened = {target for (source, target), edge in after_edges.items()
              if source == INTERNET_ID and target in let_in and _everyone(edge) - let_in[target]}
    before_exposed = {renamed.get(name, name) for name in before.exposed_resources} - opened
    after_exposed = set(after.exposed_resources)
    diff.newly_exposed = sorted(after_exposed - before_exposed)
    diff.no_longer_exposed = sorted(before_exposed - after_exposed)

    # When the change is nothing but a new name, so was everything behind it: compare paths under the new names.
    names = {**renamed, **{sensitive_node_id(old): sensitive_node_id(new) for old, new in renamed.items()
                           if (_managed(before) or {}).get(old) == "aws_s3_bucket"}} if inherit and _only_renamed(before, after, renamed) else {}

    def now_named(node: str) -> str:
        return names.get(node, node)

    before_sensitive = set(map(now_named, before.reachable_sensitive)) - opened
    after_sensitive = set(after.reachable_sensitive)
    diff.newly_reachable_sensitive = sorted(after_sensitive - before_sensitive)
    diff.no_longer_reachable_sensitive = sorted(before_sensitive - after_sensitive)

    # Dropping a bucket's tag must not hide that this same change exposes it.
    unmarked = sorted(
        {renamed.get(b, b) for b in _sensitive_buckets(before)} & after_nodes - _sensitive_buckets(after))
    diff.newly_reachable_sensitive = sorted(
        {*diff.newly_reachable_sensitive,
         *(b for b in unmarked if b in diff.newly_exposed)}
    )

    before_paths = {" -> ".join(map(now_named, p.nodes)): p for p in before.attack_paths}
    known_steps = {(now_named(a), now_named(b)) for a, b in before_edges}
    after_paths = {p.key: p for p in after.attack_paths}
    diff.new_attack_paths = [
        p for k, p in after_paths.items()
        if k not in before_paths and not known_steps.issuperset(zip(p.nodes, p.nodes[1:])) or opened.intersection(p.nodes[1:2])
    ]
    diff.removed_attack_paths = [
        p for k, p in before_paths.items()
        if k not in after_paths and not after_edges.keys() >= set(zip(k.split(" -> "), k.split(" -> ")[1:]))
    ]
    diff.new_attack_paths.sort(key=lambda p: (-p.severity.rank, len(p)))
    diff.removed_attack_paths.sort(key=lambda p: (-p.severity.rank, len(p)))

    sources = changed_sources(before.graph.graph.get("blocks") or {}, after.graph.graph.get("blocks") or {})
    paths, gaps = network.changes(
        before.graph.graph.get("network", {}), after.graph.graph.get("network", {}), renamed,
        changed=sources,
        plan=after.graph.graph.get("blocks") is None, existing=_block_names(before))
    removals = _removal_findings(before, after, sources, gaps)
    gaps.extend(_replaced_groups(before, after, sources))
    if gaps:
        diff.after = replace(diff.after, diagnostics=[*diff.after.diagnostics, *gaps])
    diff.after, weakened = _weaker_settings(diff.after)
    previous = [*before.exposures, *before.graph.graph.get("covered_ports", [])]
    told = {*diff.newly_reachable_sensitive, *(node for path in diff.new_attack_paths for node in path.nodes)}
    diff.new_findings = [
        *new_findings(with_new_names(previous, renamed), after.exposures), *paths, *map(marker_removed_finding, unmarked),
        *removals, *_weakened_findings(before, after), *weakened,
        # When the change opens a path from the internet to the data, the path says so.
        *(f for f in data_read_findings(before.graph.graph.get("object_reads", {}), after.graph.graph.get("sensitive_reads", {}), renamed,
                                        {renamed.get(name, name) for name in before_nodes}) if f.scope not in told),
    ]
    from_files, unseen = _script_file_findings(before, after, files)
    written = {(f.kind, f.subject) for f in diff.new_findings}
    diff.new_findings += [f for f in from_files if (f.kind, f.subject) not in written]
    if unseen:
        diff.after = replace(diff.after, diagnostics=[*diff.after.diagnostics, *unseen])
    old_files, new_files = files or (None, None)
    beside = [*beside_diagnostics(dict(old_files.digests) if old_files is not None else None,
                                  dict(new_files.digests) if new_files is not None else None,
                                  _module_folders(before) | _module_folders(after),
                                  cut=any(side is not None and side.cut for side in files or ())),
              *(lock_diagnostics(*locks) if locks else [])]
    if beside:
        diff.after = replace(diff.after, diagnostics=[*diff.after.diagnostics, *beside])
    # Dropping the tag does not make opening the bucket less serious.
    diff.new_findings = [
        replace(f, severity=Risk.CRITICAL) if f.kind == PUBLIC_S3_POLICY and f.subject in unmarked else f
        for f in diff.new_findings
    ]

    diff.new_ingress_facts = new_public_ingress(
        before.graph.graph.get("ingress_groups", {}), after.ingress_facts, renamed,
        unreaching=set(before.graph.graph.get("ingress_groups", {})) - before.reaching_groups)

    if same_values:
        _settle_unchanged_trust(diff)
    diff._can_inherit = inherit and same_commands
    diff._same_files = same_files
    if not diff.complete and not diff.change_complete:
        old_blocks, new_blocks = before.graph.graph.get("blocks"), after.graph.graph.get("blocks")
        full_names = {short: real for real, short in _short_names(before, after).items()}
        diff.places = find_places(old_blocks, new_blocks, full_names)
        if old_files is not None and new_files is not None:
            unread = _changed_in_unread_modules(before, after, old_files.digests, new_files.digests)
            # A file of a module that was read before, or is read now, has only one side: its digest tells whether it changed.
            changed = {*_changed_files(old_files.digests, new_files.digests)}
            diff.places = [place for place in diff.places if place.change != UNREAD or place.source_file in changed]
            diff.places += file_places(unread, UNREAD)
            if any(f"/{values_file}".endswith("/" + path.lstrip("./")) for path in unread):
                values_file = ""   # it is named already
            if same_files is False:
                named, diff.files_not_read = _changed_beside(before, after, old_files.digests, new_files.digests)
                # A changed link or submodule has its whole path in `values_file`.
                named = [values_file if values_file.endswith(f"/{path}") else path for path in named if path not in unread]
                diff.places += file_places(path for path in named if same_values or path != values_file)
        if not same_values and values_file:
            diff.places += file_places([values_file], VALUES)
        others: list[str] = []   # changed files that the code may use
        if same_files is False and (same_values or not values_file) and old_files is not None and new_files is not None:
            others = _not_read(before, after, old_files.digests, new_files.digests)
            if values_file and all(f"/{values_file}".endswith(f"/{path}") for path in others):   # a changed link or submodule
                others = [values_file]
        if not diff.places and not all(path.endswith(".tf") for path in others):
            diff.places = file_places(others)
        if not diff.places and old_blocks is not None and new_blocks is not None:
            diff.places = edited_places(old_blocks, new_blocks, full_names)
        diff.places = without_unread(diff.places or file_places(others), modules_not_read(after.diagnostics), new_blocks or {})
        diff.places.sort(key=lambda place: (place.rank, place.address))
    diff.verdict = _determine_verdict(diff)
    diff.summary = explain.summarize_regression(
        diff.new_attack_paths,
        len(before.reachable_sensitive),
        len(after.reachable_sensitive),
    )
    if hidden := sorted(set(unmarked) & set(diff.newly_reachable_sensitive)):
        diff.summary = (
            f"This change makes {', '.join(hidden)} reachable from the internet and also removes the tag that marks "
            "it as sensitive. It counts as sensitive here, because it was before the change.")
    if diff.new_findings:
        diff.summary += " It also introduces: " + "; ".join(f.title for f in diff.new_findings) + "."
    if diff.nothing_to_analyze:
        diff.summary = "Neither side contains a managed resource or module call, so nothing was analyzed."
    elif diff.all_removed:
        diff.summary = ("Every managed resource was removed, so there is nothing left to analyze. "
                        "Removed paths are listed, but an empty configuration is not evidence of safety.")
    if diff.inherited_only:
        diff.summary += " Parts that were already there were not checked."
    elif not diff.complete:
        diff.summary += " Analysis is incomplete; absent or removed paths do not establish safety."
    return diff


def highlight_nodes(diff: GraphDiff) -> List[str]:
    """Node ids on newly-created critical paths (for graph highlighting)."""
    highlighted: List[str] = []
    for path in diff.new_critical_paths or diff.new_attack_paths:
        for node_id in path.nodes:
            if node_id not in highlighted:
                highlighted.append(node_id)
    return highlighted


def highlight_edges(diff: GraphDiff) -> List[Tuple[str, str]]:
    """Edges on newly-created critical paths (for graph highlighting)."""
    edges: List[Tuple[str, str]] = []
    for path in diff.new_critical_paths or diff.new_attack_paths:
        for edge in path.edges:
            key = _edge_key(edge)
            if key not in edges:
                edges.append(key)
    return edges
