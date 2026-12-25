"""Settings that protect stored data, on types that open nothing.

These types need no review when they are new or stay as they are. A change to one of these
settings can lose data, or leave it without encryption, so that needs review.
"""

from __future__ import annotations

import re
from typing import Any, Container, Iterable, Mapping

from blastradius.parser.blocks import Block, value_digest
from blastradius.parser.values import references

PROTECTION_SETTINGS = {
    # With another name or key, Terraform makes a new, empty table or stream.
    "aws_dynamodb_table": ("name", "hash_key", "range_key", "local_secondary_index",
                           "point_in_time_recovery", "server_side_encryption", "ttl", "deletion_protection_enabled"),
    "aws_kinesis_stream": ("name", "encryption_type", "kms_key_id", "retention_period"),
    "aws_s3_bucket_versioning": ("bucket", "versioning_configuration"),
    "aws_s3_bucket_logging": ("bucket", "target_bucket"),
    "aws_s3_bucket_lifecycle_configuration": ("bucket", "rule"),
}
_BUCKET_ID = re.compile(r"^\$\{(aws_s3_bucket\.[\w-]+\.(?:id|bucket))\}$")
LIFECYCLE = "aws_s3_bucket_lifecycle_configuration"
_REPEATS = ("count", "for_each", "dynamic")
_OWN = "own bucket "


def protection_digest(resource_type: str, values: object, blocks: Mapping[str, Block] | None, side: str = "",
                      buckets: Container[str] = ()) -> str:
    """Digest of these settings. `side` makes a plan without any of them differ from its other side.

    `buckets` holds the managed buckets: addresses for files, names for a plan.
    """
    values = values if isinstance(values, dict) else {}
    kept: dict[str, Any] = {name: values.get(name) for name in PROTECTION_SETTINGS[resource_type]}
    if blocks is None and not values.keys() & kept.keys():
        return f"not in the plan ({side})"
    if blocks is not None:
        kept.update({name: values[name] for name in _REPEATS if name in values})
    digest = value_digest(kept, blocks or {})
    if resource_type != LIFECYCLE:
        return digest
    bucket = kept["bucket"]
    # The name of a bucket is unknown in a plan only when the plan makes that bucket.
    own = (any(".".join(ref.split(".")[:2]) in buckets for ref in references(_BUCKET_ID.sub(r"\1", str(bucket))))
           if blocks is not None else bucket is None or bucket in buckets)
    return _OWN + digest if own else digest


def replaced(changes: Iterable[Mapping[str, Any]]) -> set[str]:
    """Addresses that a plan deletes and makes again."""
    return {str(entry.get("address")) for entry in changes
            if {"create", "delete"} <= set((entry.get("change") or {}).get("actions") or [])}


def changed_protections(before: Mapping[str, str], after: Mapping[str, str], types: Mapping[str, str],
                        renamed: Mapping[str, str], keeps_a_bucket: bool) -> list[str]:
    """Addresses of which the protection is changed or taken away. `types` names the type of each address."""
    now = {renamed.get(address, address): digest for address, digest in before.items()}
    found = {address for address, digest in now.items() if address in after and after[address] != digest}
    # A removed table or stream is reported on its own; without a lifecycle rule, data stays longer.
    found |= {address for address, digest in now.items() if address not in after
              and types.get(address) in ("aws_s3_bucket_versioning", "aws_s3_bucket_logging")}
    # A new rule can delete what is in a bucket that exists.
    found |= {address for address, digest in after.items() if address not in now and types.get(address) == LIFECYCLE
              and (keeps_a_bucket or not digest.startswith(_OWN))}
    return sorted(found)
