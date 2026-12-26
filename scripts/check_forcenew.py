"""Compare BlastRadius ForceNew lists against hashicorp/terraform-provider-aws Go source.

Run by hand for a given provider tag, e.g.:
    python scripts/check_forcenew.py --tag v5.100.0
    python scripts/check_forcenew.py --tag v6.75.0
"""

from __future__ import annotations

import argparse
import re
import sys
import urllib.request
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from blastradius.graph.diff_engine import (  # noqa: E402
    _INSTANCE_NESTED_REPLACE,
    _INSTANCE_PLACEMENT_SETTINGS,
    _INSTANCE_REPLACE_SETTINGS,
    _INSTANCE_V5_ONLY_NESTED,
    _REPLACE_MAYBE_NESTED,
    _REPLACE_MAYBE_SETTINGS,
    _REPLACE_NESTED,
    _REPLACE_SETTINGS,
)

RAW_BASE = "https://raw.githubusercontent.com/hashicorp/terraform-provider-aws"

# Resource type -> Go source file in hashicorp/terraform-provider-aws.
RESOURCE_FILES: dict[str, str] = {
    "aws_instance": "internal/service/ec2/ec2_instance.go",
    "aws_msk_cluster": "internal/service/kafka/cluster.go",
    "aws_mq_broker": "internal/service/mq/broker.go",
    "aws_fsx_lustre_file_system": "internal/service/fsx/lustre_file_system.go",
    "aws_fsx_windows_file_system": "internal/service/fsx/windows_file_system.go",
    "aws_fsx_ontap_file_system": "internal/service/fsx/ontap_file_system.go",
    "aws_fsx_openzfs_file_system": "internal/service/fsx/openzfs_file_system.go",
    "aws_memorydb_cluster": "internal/service/memorydb/cluster.go",
    "aws_timestreamwrite_table": "internal/service/timestreamwrite/table.go",
    "aws_glacier_vault": "internal/service/glacier/vault.go",
}

# Common hashicorp/terraform-provider-aws `names.Attr*` constants that do not follow simple CamelCase.
_KNOWN_ATTRS: dict[str, str] = {
    "AttrARN": "arn",
    "AttrID": "id",
    "AttrIPAddress": "ip_address",
    "AttrKMSKeyARN": "kms_key_arn",
    "AttrKMSKeyID": "kms_key_id",
    "AttrNetworkInterfaceID": "network_interface_id",
    "AttrSecurityGroupIDs": "security_group_ids",
    "AttrSecurityGroups": "security_groups",
    "AttrSubnetID": "subnet_id",
    "AttrSubnetIDs": "subnet_ids",
    "AttrVPCID": "vpc_id",
    "AttrVPCConfig": "vpc_config",
    "AttrDatabaseName": "database_name",
    "AttrTableName": "table_name",
    "AttrClusterName": "cluster_name",
    "AttrName": "name",
    "AttrNamePrefix": "name_prefix",
    "AttrPort": "port",
    "AttrAutoMinorVersionUpgrade": "auto_minor_version_upgrade",
    "AttrPubliclyAccessible": "publicly_accessible",
    "AttrEngineType": "engine_type",
    "AttrStorageType": "storage_type",
    "AttrRegion": "region",
    "AttrAvailabilityZone": "availability_zone",
    "AttrInstanceType": "instance_type",
    "AttrKeyName": "key_name",
    "AttrPrivateIP": "private_ip",
    "AttrHostID": "host_id",
    "AttrIPv6Addresses": "ipv6_addresses",
    "AttrUserData": "user_data",
    "AttrUserDataBase64": "user_data_base64",
    "AttrAssociatePublicIPAddress": "associate_public_ip_address",
    "AttrEBSOptimized": "ebs_optimized",
    "AttrTenancy": "tenancy",
    "AttrPlacementGroup": "placement_group",
    "AttrEncrypted": "encrypted",
    "AttrDeviceName": "device_name",
    "AttrSnapshotID": "snapshot_id",
    "AttrBackupID": "backup_id",
    "AttrStorageCapacity": "storage_capacity",
    "AttrType": "type",
    "AttrSchema": "schema",
    "AttrForceDestroy": "force_destroy",
}

_ENTRY_RE = re.compile(r'(?:"([a-z0-9_]+)"|names\.(Attr[A-Za-z0-9]+))\s*:\s*\{')


def _names_const_to_attr(const: str) -> str:
    if const in _KNOWN_ATTRS:
        return _KNOWN_ATTRS[const]
    stem = const.removeprefix("Attr")
    step1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", stem)
    step2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1)
    return step2.lower()


def _balanced_block(text: str, open_brace: int) -> tuple[str, int]:
    depth = 0
    in_str = False
    escape = False
    for idx in range(open_brace, len(text)):
        ch = text[idx]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace + 1 : idx], idx + 1
    return text[open_brace + 1 :], len(text)


def _find_schema_map(text: str) -> str | None:
    match = re.search(r"(?:Schema\s*:\s*|return\s+)map\[string\]\*schema\.Schema\s*\{", text)
    if not match:
        return None
    body, _ = _balanced_block(text, match.end() - 1)
    return body


def _parse_schema_forcenew(schema_body: str, prefix: str = "") -> set[str]:
    found: set[str] = set()
    pos = 0
    while pos < len(schema_body):
        match = _ENTRY_RE.search(schema_body, pos)
        if not match:
            break
        attr = match.group(1) or _names_const_to_attr(match.group(2))
        body, end = _balanced_block(schema_body, match.end() - 1)
        pos = end
        full = f"{prefix}.{attr}" if prefix else attr
        nested = _find_schema_map(body)
        own_text = body[: body.find("Schema:")] if nested and "Schema:" in body else body
        if re.search(r"\bForceNew\s*:\s*true\b", own_text):
            found.add(full)
        if nested:
            found.update(_parse_schema_forcenew(nested, full))
    return found


def _ours_for(resource: str) -> set[str]:
    if resource == "aws_instance":
        items = set(_INSTANCE_REPLACE_SETTINGS) | set(_INSTANCE_PLACEMENT_SETTINGS) | {"user_data", "user_data_base64", "region"}
        for parent, keys in _INSTANCE_NESTED_REPLACE.items():
            items.update(f"{parent}.{k}" for k in keys)
        for parent, keys in _INSTANCE_V5_ONLY_NESTED.items():
            items.update(f"{parent}.{k}" for k in keys)
        return items
    items = set(_REPLACE_SETTINGS.get(resource, ())) | set(_REPLACE_MAYBE_SETTINGS.get(resource, ()))
    for mapping in (_REPLACE_NESTED, _REPLACE_MAYBE_NESTED):
        for parent, keys in mapping.get(resource, {}).items():
            items.update(f"{parent}.{k}" for k in keys)
    if resource == "aws_timestreamwrite_table":
        items.update({"schema.composite_partition_key.name", "schema.composite_partition_key.type"})
    if resource == "aws_fsx_lustre_file_system":
        items.add("storage_capacity")
    return items


def _read_source(rel_path: str, tag: str, provider_dir: Path | None) -> str:
    if provider_dir is not None:
        return (provider_dir / rel_path).read_text(encoding="utf-8")
    url = f"{RAW_BASE}/{tag}/{rel_path}"
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310
        return bytes(resp.read()).decode("utf-8")


def check(tag: str, provider_dir: Path | None = None, resources: Iterable[str] | None = None) -> int:
    selected = list(resources) if resources else list(RESOURCE_FILES)
    print(f"### ForceNew comparison against hashicorp/terraform-provider-aws `{tag}`\n")
    print("| Resource | Static `ForceNew: true` | Missing from ours | Extra in ours (CustomizeDiff / conditional / 6.x) |")
    print("| --- | --- | --- | --- |")
    for resource in selected:
        rel_path = RESOURCE_FILES[resource]
        source = _read_source(rel_path, tag, provider_dir)
        schema_body = _find_schema_map(source)
        provider_fn = _parse_schema_forcenew(schema_body) if schema_body else set()
        ours = _ours_for(resource)
        # Skip nested ForceNew paths when our list already tracks the whole parent block.
        missing = sorted(
            attr for attr in provider_fn
            if attr not in ours and not any(attr.startswith(parent + ".") for parent in ours)
        )
        extra = sorted(
            attr for attr in ours
            if attr not in provider_fn and not any(p.startswith(attr + ".") for p in provider_fn)
        )
        print(
            f"| `{resource}` | {len(provider_fn)} | "
            f"{', '.join(f'`{m}`' for m in missing) or 'none'} | "
            f"{', '.join(f'`{e}`' for e in extra) or 'none'} |"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="v6.75.0", help="terraform-provider-aws git tag (e.g. v5.100.0, v6.75.0)")
    parser.add_argument("--provider-dir", type=Path, default=None, help="Optional local terraform-provider-aws checkout")
    parser.add_argument("--resource", action="append", choices=sorted(RESOURCE_FILES), help="Limit to specific resource(s)")
    args = parser.parse_args(argv)
    return check(args.tag, provider_dir=args.provider_dir, resources=args.resource)


if __name__ == "__main__":
    raise SystemExit(main())
