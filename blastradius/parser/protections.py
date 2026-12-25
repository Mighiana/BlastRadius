"""Settings that protect stored data, on types that open nothing.

These types need no review when they are new or stay as they are. A change to one of these
settings can lose data, or leave it without encryption, so that needs review.
"""

from __future__ import annotations

from typing import Any, Mapping

from blastradius.parser.blocks import Block, value_digest

PROTECTION_SETTINGS = {
    "aws_dynamodb_table": ("point_in_time_recovery", "server_side_encryption", "ttl", "deletion_protection_enabled"),
    "aws_kinesis_stream": ("encryption_type", "kms_key_id", "retention_period"),
    "aws_s3_bucket_versioning": ("bucket", "versioning_configuration"),
    "aws_s3_bucket_logging": ("bucket", "target_bucket"),
    "aws_s3_bucket_lifecycle_configuration": ("bucket", "rule"),
}
LIFECYCLE = "aws_s3_bucket_lifecycle_configuration"
_REPEATS = ("count", "for_each")


def protection_digest(resource_type: str, values: object, blocks: Mapping[str, Block] | None, side: str = "") -> str:
    """Digest of these settings. `side` makes a plan without any of them differ from its other side."""
    values = values if isinstance(values, dict) else {}
    kept: dict[str, Any] = {name: values.get(name) for name in PROTECTION_SETTINGS[resource_type]}
    if blocks is None and not values.keys() & kept.keys():
        return f"not in the plan ({side})"
    if blocks is not None:
        kept.update({name: values[name] for name in _REPEATS if name in values})
    return value_digest(kept, blocks or {})


def changed_protections(before: Mapping[str, str], after: Mapping[str, str], types: Mapping[str, str],
                        renamed: Mapping[str, str], keeps_a_bucket: bool) -> list[str]:
    """Addresses of which the protection is changed or taken away. `types` names the type of each address."""
    now = {renamed.get(address, address): digest for address, digest in before.items()}
    found = {address for address, digest in now.items() if address in after and after[address] != digest}
    # A removed table or stream is reported on its own; without a lifecycle rule, data stays longer.
    found |= {address for address, digest in now.items() if address not in after
              and types.get(address) in ("aws_s3_bucket_versioning", "aws_s3_bucket_logging")}
    if keeps_a_bucket:   # a new rule can delete what is in a bucket that exists
        found |= {address for address in after if address not in now and types.get(address) == LIFECYCLE}
    return sorted(found)
