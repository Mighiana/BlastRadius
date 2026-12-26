"""Targeted, text-level edits to Terraform source.

Both remediation (narrow a CIDR) and what-if simulation (widen a CIDR) need to
rewrite the same construct, so the block-aware logic lives here once.

Inline ingress edits are deliberately conservative:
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
from dataclasses import dataclass
from pathlib import Path
from ipaddress import ip_network
from typing import Iterator, Tuple

import hcl2
from lark import Tree

from blastradius.parser.coverage import DATABASE_TYPES, SECURITY_ATTRIBUTES
from blastradius.parser.file_names import configuration_files
from blastradius.parser.limits import read_bounded
from blastradius.parser.models import ParsedConfig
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


ACCESS_BLOCK = "aws_s3_bucket_public_access_block"
ACCESS_FLAGS = SECURITY_ATTRIBUTES[ACCESS_BLOCK][1:]
_SETTINGS = {
    **{kind: ("publicly_accessible",) for kind in DATABASE_TYPES},
    ACCESS_BLOCK: ACCESS_FLAGS,
    "aws_lambda_function_url": ("authorization_type",),
    "aws_security_group_rule": ("cidr_blocks", "ipv6_cidr_blocks"),
    "aws_vpc_security_group_ingress_rule": ("cidr_ipv4", "cidr_ipv6"),
}


_NARROWED = ("aws_security_group", "aws_s3_bucket", "aws_s3_bucket_acl")


@dataclass(frozen=True)
class Value:
    start: int
    end: int
    text: str


def _resources(source: str, config: ParsedConfig) -> Iterator[tuple[str, str, Tree]]:
    """Restrict edits to unique resource bodies, excluding lookalikes in comments and strings."""
    tree = hcl2.parses_to_tree(source)
    for block in tree.children[0].children:
        if not isinstance(block, Tree) or block.data != "block":
            continue
        text = source[block.meta.start_pos:block.meta.end_pos]
        header = re.match(r'resource\s+"(\w+)"\s+"([\w-]+)"\s*\{', text)
        if not header:
            continue
        kind, name = header.groups()
        address = f"{kind}.{name}"
        info = (config.blocks or {}).get(address)
        if not info or info.duplicate:
            continue
        # Narrowing a literal inside one ingress block or ACL is right for every instance.
        if kind not in _NARROWED and (
                "<<" in text or any(k in info.body for k in ("count", "for_each", "dynamic"))):
            continue
        yield address, kind, block.children[-2]


def _values(source: str, body: Tree) -> dict[str, Value]:
    """Use the original expression spans, never the evaluated variable defaults."""
    if next(body.find_data("block"), None) is not None:
        return {}
    attrs = {}
    for attr in body.find_data("attribute"):
        if len(attr.children) != 3:
            return {}
        key, _, expr = attr.children
        name = source[key.meta.start_pos:key.meta.end_pos]
        if name in attrs:
            return {}
        start, end = expr.meta.start_pos, expr.meta.end_pos
        attrs[name] = Value(start, end, source[start:end])
    return attrs


def _ingress_blocks(source: str, body: Tree) -> Iterator[tuple[int, int, str]]:
    for block in body.children:
        if isinstance(block, Tree) and block.data == "block":
            start, end = block.meta.start_pos, block.meta.end_pos
            if _INGRESS_BLOCK_RE.fullmatch(source[start:end]):
                yield start, end, source[start:end]


def _without_sources(block: str) -> str:
    """An ingress block without its address lists and spacing, to find the same rule in the baseline."""
    return re.sub(r"\s+", "", _SOURCE_LIST_RE.sub("", block))


def baseline(
    directory: Path, config: ParsedConfig,
) -> tuple[dict[str, dict[str, Value]], dict[str, list[str]]]:
    """The settings and the literal inline ingress blocks before the change, read in one pass."""
    values: dict[str, dict[str, Value]] = {}
    blocks: dict[str, list[str]] = {}
    for path in configuration_files(directory):
        source = read_bounded(path).removeprefix("\ufeff")
        for address, kind, body in _resources(source, config):
            if kind in _SETTINGS:
                values[address] = _values(source, body)
            if kind == "aws_security_group":
                blocks[address] = [text for _, _, text in _ingress_blocks(source, body)]
    return values, blocks


def baseline_ingress(directory: Path, config: ParsedConfig) -> dict[str, list[str]]:
    """The literal inline ingress blocks of each security group before the change."""
    return baseline(directory, config)[1]


def _earlier_ingress(block: str, earlier: list[str]) -> str | None:
    """The customer's own version of an opened rule, when exactly one matches and it was not public."""
    if not _reaches_admin_port(block) or not _is_public(block):
        return None
    same = [text for text in earlier if _without_sources(text) == _without_sources(block)]
    if len(same) != 1 or _is_public(same[0]):
        return None
    lists = list(_SOURCE_LIST_RE.finditer(same[0]))
    if not lists or not all(_ranges(found["name"], f"[{found['items']}]") for found in lists):
        return None
    return same[0]


def baseline_values(directory: Path, config: ParsedConfig) -> dict[str, dict[str, Value]]:
    return baseline(directory, config)[0]


def _ranges(name: str, text: str) -> list[str]:
    if name.endswith("_blocks"):
        if not (text.startswith("[") and text.endswith("]")):
            return []
        items = text[1:-1].strip().removesuffix(",").split(",")
    else:
        items = [text]
    version = 6 if "ipv6" in name else 4
    ranges = []
    for item in items:
        match = _CIDR_VALUE_RE.fullmatch(item.strip())
        if not match:
            return []
        try:
            if ip_network(match[1]).version != version:
                return []
        except ValueError:
            return []
        ranges.append(match[1])
    return ranges


def _restore(name: str, current: str, old: str, attrs: dict[str, Value]) -> str | None:
    if name in ACCESS_FLAGS:
        return old if (old, current) == ("true", "false") else None
    if name == "publicly_accessible":
        return old if (old, current) == ("false", "true") else None
    if name == "authorization_type":
        return old if (old, current) == ('"AWS_IAM"', '"NONE"') else None

    ranges = _ranges(name, current)
    if not broad_public_ranges(ranges):
        return None
    prior = _ranges(name, old)
    if prior and not broad_public_ranges(prior):
        if len(prior) == len(ranges):
            replacements = iter(prior)
            return _CIDR_VALUE_RE.sub(lambda _: f'"{next(replacements)}"', current)
        return old
    # Without a safe earlier list, delete only one broad literal and its separator.
    public = [item for item in ranges if broad_public_ranges([item])]
    if len(public) != 1 or not name.endswith("_blocks"):
        return None
    ranges.remove(public[0])
    if not ranges:
        other = "cidr_blocks" if name == "ipv6_cidr_blocks" else "ipv6_cidr_blocks"
        ranges = _ranges(other, attrs[other].text) if other in attrs else []
    if not ranges or broad_public_ranges(ranges):
        return None
    left, _, right = current.partition(f'"{public[0]}"')
    if "," in right:
        return left + right.replace(",", "", 1)
    prefix, _, space = left.rpartition(",")
    return prefix + space + right


def restore_settings(source: str, config: ParsedConfig, baseline: dict[str, dict[str, Value]],
                     targets: dict[str, set[str]], ingress: dict[str, list[str]] | None = None) -> str:
    edits = []
    for address, kind, body in _resources(source, config):
        if kind == "aws_security_group":
            for start, end, text in _ingress_blocks(source, body):
                fixed = _earlier_ingress(text, (ingress or {}).get(address, []))
                if fixed is None:
                    fixed, _ = restrict_admin_ingress(text)
                if fixed != text:
                    edits.append((start, end, fixed))
            continue
        if kind in ("aws_s3_bucket", "aws_s3_bucket_acl"):
            acl = _values(source, body).get("acl")
            if acl and re.fullmatch(r'"public-[a-z-]+"', acl.text):
                edits.append((acl.start, acl.end, '"private"'))
            continue
        if kind not in _SETTINGS or (kind != ACCESS_BLOCK and address not in targets):
            continue
        attrs = _values(source, body)
        if not attrs:
            continue
        if kind == "aws_security_group_rule" and (
            "type" not in attrs or attrs["type"].text != '"ingress"'
        ):
            continue
        for name in _SETTINGS[kind]:
            if name not in attrs or (kind != ACCESS_BLOCK and name not in targets[address]):
                continue
            value = attrs[name]
            old = baseline.get(address, {}).get(name)
            replacement = _restore(name, value.text, old.text if old else "", attrs)
            if replacement:
                edits.append((value.start, value.end, replacement))
    parts: list[str] = []
    cursor = 0
    for start, end, replacement in sorted(edits):
        parts.extend((source[cursor:start], replacement))
        cursor = end
    return "".join([*parts, source[cursor:]])
