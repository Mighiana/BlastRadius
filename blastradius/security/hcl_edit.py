"""Targeted, text-level edits to Terraform source.

Both remediation (narrow a CIDR) and what-if simulation (widen a CIDR) need to
rewrite the same construct, so the block-aware logic lives here once.

These edits are deliberately conservative:
  * only `ingress` blocks are touched - public `egress` is normal
  * only blocks that reach an administrative port (22/3389) are touched, so a
    legitimately public listener on 443 is never "fixed" into an outage
  * rewriting is idempotent: widening an already-public rule, or restricting an
    already-private one, is a no-op

Ingress blocks in supported configurations contain no nested braces, so a
non-greedy block match is sufficient and much safer than a blind replace.
"""

from __future__ import annotations

import re
from ipaddress import ip_network
from typing import Tuple

from blastradius.parser.values import broad_public_ranges
from blastradius.security.rules import ADMIN_PORTS

DEFAULT_PUBLIC_CIDR = "0.0.0.0/0"
DEFAULT_PRIVATE_CIDR = "10.0.0.0/24"

_INGRESS_BLOCK_RE = re.compile(r"ingress\s*\{.*?\n\s*\}", re.DOTALL)
_CIDR_LINE_RE = re.compile(r'(?P<indent>[ \t]*)(?<!\w)cidr_blocks\s*=\s*\[[^\]]*\]')
_SOURCE_LIST_RE = re.compile(r'(?<!\w)(?P<name>(?:ipv6_)?cidr_blocks)(?P<equals>\s*=\s*)\[(?P<items>[^\]]*)\]')
_CIDR_VALUE_RE = re.compile(r'"([0-9A-Fa-f.:]+/\d+)"')
_PORT_RE = re.compile(r"(?:from|to)_port\s*=\s*(\d+)")
_ACL_RE = re.compile(r'(?P<prefix>acl\s*=\s*)"(?P<acl>[a-z-]+)"')


def _reaches_admin_port(block: str) -> bool:
    if re.search(r'protocol\s*=\s*"(-1|all)"', block):
        return True
    ports = [int(p) for p in _PORT_RE.findall(block)]
    if not ports:
        return False
    low, high = min(ports), max(ports)
    return any(low <= port <= high for port in ADMIN_PORTS)


def _is_public(block: str) -> bool:
    return bool(broad_public_ranges(_CIDR_VALUE_RE.findall(block)))


def widen_admin_ingress(source: str, public_cidr: str = DEFAULT_PUBLIC_CIDR) -> Tuple[str, int]:
    """Open administrative ingress to the internet (used by the simulator)."""
    replacements = 0

    def rewrite_block(match: re.Match) -> str:
        nonlocal replacements
        block = match.group(0)
        if not _reaches_admin_port(block) or _is_public(block):
            return block
        block, count = _CIDR_LINE_RE.subn(
            lambda m: f'{m.group("indent")}cidr_blocks = ["{public_cidr}"]', block, count=1
        )
        replacements += count
        return block

    return _INGRESS_BLOCK_RE.sub(rewrite_block, source), replacements


def _size(item: str) -> int:
    """Addresses in a literal CIDR; -1 for a reference, which is always kept."""
    literal = _CIDR_VALUE_RE.fullmatch(item)
    try:
        return ip_network(literal.group(1), strict=False).num_addresses if literal else -1
    except ValueError:
        return -1


def _without_broad(items: list[str]) -> list[str]:
    """Drop the widest literal ranges until what is left is no longer broadly public."""
    kept = list(items)
    while _is_public(" ".join(kept)):
        kept.remove(max(kept, key=_size))
    return kept


def restrict_admin_ingress(source: str, private_cidr: str = DEFAULT_PRIVATE_CIDR) -> Tuple[str, int]:
    """Restrict internet-open administrative ingress (used by remediation).

    Only the ranges that open the port are removed. Office addresses and variable
    references in the same rule stay, and IPv4 and IPv6 are both closed.
    """
    replacements = 0

    def rewrite_block(match: re.Match) -> str:
        nonlocal replacements
        block = match.group(0)
        if not _reaches_admin_port(block) or not _is_public(block):
            return block
        lists = list(_SOURCE_LIST_RE.finditer(block))
        # Indexes, calls, templates and comments need a real parser: leave the rule to a person.
        if any(re.search(r"[\[({#]|//|/\*", found["items"]) for found in lists):
            return block
        has_ipv4 = any(found["name"] == "cidr_blocks" for found in lists)

        def rewrite_list(found: re.Match) -> str:
            nonlocal replacements
            items = [item.strip() for item in found["items"].split(",") if item.strip()]
            kept = _without_broad(items)
            if kept == items:
                return found.group(0)
            replacements += 1
            name = found["name"]
            if not kept and (name == "cidr_blocks" or not has_ipv4):
                name, kept = "cidr_blocks", [f'"{private_cidr}"']
            return f'{name}{found["equals"]}[{", ".join(kept)}]'

        return _SOURCE_LIST_RE.sub(rewrite_list, block)

    return _INGRESS_BLOCK_RE.sub(rewrite_block, source), replacements


def broaden_s3_policy(source: str) -> Tuple[str, int]:
    """Replace a scoped S3 action list with `s3:*` (used by the simulator)."""
    pattern = re.compile(r'"Action":\s*\[(?![^\]]*"s3:\*")[^\]]*"s3:[^\]]*\]')
    return pattern.subn('"Action": ["s3:*"]', source, count=1)


def make_bucket_acls_private(source: str) -> Tuple[str, int]:
    """Turn public canned ACLs back into `private` (used by remediation)."""
    replacements = 0

    def rewrite(match: re.Match) -> str:
        nonlocal replacements
        if not match.group("acl").startswith("public-"):
            return match.group(0)
        replacements += 1
        return f'{match.group("prefix")}"private"'

    return _ACL_RE.sub(rewrite, source), replacements
