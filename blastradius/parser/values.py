"""Small, non-evaluating helpers for normalized Terraform values."""

import json
import re
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_network
from typing import Any, Iterable

from blastradius.parser.expression import (
    ExpressionError,
    PolicyString,
    evaluate_expression,
    jsonencode_argument,
    traversal_addresses,
)
from blastradius.parser.limits import check_structure, check_text_depth, InputLimitError

_REFERENCE_RE = re.compile(
    r"(?<![\w.])(aws_[a-z0-9_]+)\.([A-Za-z_][A-Za-z0-9_-]*)(?![\w\[-])"
)
_JSON_INTERPOLATION = re.compile(r"(?<!\$)\$\{\s*(aws_[^}]*?)\s*\}")
_POLICY_CACHE_SIZE = 256


class DuplicateKeyError(ValueError):
    """JSON has ambiguous duplicate object members."""


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError("JSON object contains duplicate keys")
        result[key] = value
    return result


def references(value: object) -> list[str]:
    found: list[str] = []
    pending = [value]
    while pending:
        node = pending.pop()
        if isinstance(node, PolicyString):
            found.extend(a for a in node.addresses if a not in found)
        elif isinstance(node, str):
            for match in _REFERENCE_RE.finditer(node):
                address = f"{match[1]}.{match[2]}"
                if address not in found:
                    found.append(address)
        elif isinstance(node, list):
            pending.extend(reversed(node))
        elif isinstance(node, dict):
            pending.extend(reversed(list(node.values())))
    return found


_ONE_RESOURCE = re.compile(
    r"(?:\$\{\s*)?(aws_[a-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*)(\[(?:\d+|\"[^\"\]]*\")\])?"
    r"(?:\.(?:id|arn|name|bucket|key_id|key_arn))?(?:\s*\})?"
)


def nested(value: Any, *names: str) -> list[Any]:
    """Everything under these names in blocks inside blocks."""
    found = [value]
    for name in names:
        found = [item[name] for item in flat(found) if isinstance(item, dict) and name in item]
    return found


def flat(value: Any) -> list[Any]:
    return [inner for item in value for inner in flat(item)] if isinstance(value, list) else [value]


def named_resource(value: object) -> str:
    """The resource that a value is a plain reference to, or an empty string.

    `true ? "other" : aws_s3_bucket.d.id` mentions a bucket but does not name it.
    An index stays in the answer: `aws_kms_key.k[0]` and `aws_kms_key.k[1]` are different keys.
    """
    match = _ONE_RESOURCE.fullmatch(value.strip()) if isinstance(value, str) else None
    return match[1] + (match[2] or "") if match else ""


def policy_references(value: object) -> list[str]:
    """Resource addresses genuinely referenced by normalized policy values.

    Only ``PolicyString`` provenance counts; plain strings are literal text even
    when they look like Terraform addresses.
    """
    found: list[str] = []
    pending = [value]
    while pending:
        node = pending.pop()
        if isinstance(node, PolicyString):
            found.extend(a for a in node.addresses if a not in found)
        elif isinstance(node, list):
            pending.extend(reversed(node))
        elif isinstance(node, dict):
            pending.extend(reversed(list(node.values())))
    return found


def _with_provenance(node: object) -> object:
    """Mark JSON policy strings with the resources their ``${aws_*}`` templates name."""
    if isinstance(node, str):
        addresses: tuple[str, ...] = ()
        for match in _JSON_INTERPOLATION.finditer(node):
            addresses += traversal_addresses(match[1])
        return PolicyString(node, tuple(dict.fromkeys(addresses)))
    if isinstance(node, list):
        return [_with_provenance(item) for item in node]
    if isinstance(node, dict):
        return {key: _with_provenance(value) for key, value in node.items()}
    return node


def evaluate_policy_document(raw: object) -> tuple[dict | None, str | None]:
    """Normalize an IAM policy source into a canonical JSON-shaped document.

    Returns ``(document, unresolved_reason)``:

    - ``(dict, None)`` — fully normalized (heredoc/literal JSON, a dict value,
      or a supported ``jsonencode({...})`` literal).
    - ``(None, reason)`` — a ``jsonencode`` expression we could not completely
      evaluate (unsupported function, unresolved reference, malformed syntax).
      The reason is a short, bounded description safe for diagnostics.
    - ``(None, None)`` — not a policy document at all.
    """
    if isinstance(raw, dict):
        marked_raw = _with_provenance(raw)
        return (_without_open_conditions(marked_raw) if isinstance(marked_raw, dict) else None), None
    if not isinstance(raw, str):
        return None, None
    document, reason = _evaluate_policy_text(str(raw))
    copied = _copy_tree(document)
    return (_without_open_conditions(copied) if isinstance(copied, dict) else None), reason


def open_families(ranges: object) -> frozenset[int]:
    """The IP versions, 4 and 6, of which the ranges together hold every address."""
    try:
        networks = [ip_network(str(item).strip(), strict=False) for item in as_list(ranges)]
    except ValueError:
        return frozenset()
    v4, v6 = ([n for n in networks if isinstance(n, IPv4Network)], [n for n in networks if isinstance(n, IPv6Network)])
    return frozenset({*(4 for n in collapse_addresses(v4) if n.prefixlen == 0), *(6 for n in collapse_addresses(v6) if n.prefixlen == 0)})


def callers(statement: dict) -> tuple[bool, frozenset[int]]:
    """Whether an Allow has a condition that limits who calls, and the IP versions that are open to every address.

    `aws:SourceIp` from `0.0.0.0/0` is no limit, but it does not let IPv6 callers in.
    """
    condition = statement.get("Condition")
    if not isinstance(condition, dict):
        return "Condition" in statement, frozenset({4, 6})
    families, limited = frozenset({4, 6}), False
    for op, keys in condition.items():
        for key, value in keys.items() if isinstance(keys, dict) else [("", None)]:
            open_to = open_families(value) if op.lower() == "ipaddress" and key.lower() == "aws:sourceip" else frozenset()
            families, limited = families & open_to if open_to else families, limited or not open_to
    return limited or not families, families


def _without_open_conditions(policy: dict) -> dict:
    """An Allow for callers from every IPv4 and IPv6 address is an Allow without that condition."""
    def simpler(statement: object) -> object:
        condition = statement.get("Condition") if isinstance(statement, dict) and statement.get("Effect") == "Allow" else None
        if not isinstance(statement, dict) or not isinstance(condition, dict):
            return statement
        left = {op: {key: value for key, value in keys.items()
                     if not (op.lower() == "ipaddress" and key.lower() == "aws:sourceip" and len(open_families(value)) == 2)}
                if isinstance(keys, dict) else keys for op, keys in condition.items()}
        if left == condition:
            return statement
        left = {op: keys for op, keys in left.items() if keys != {}}
        return {**{key: value for key, value in statement.items() if key != "Condition"}, **({"Condition": left} if left else {})}

    raw = policy.get("Statement")
    return {**policy, "Statement": [simpler(item) for item in raw] if isinstance(raw, list) else simpler(raw)} if raw else policy


def _copy_tree(node: object) -> object:
    """Fresh containers around shared immutable leaves, so cached documents stay pristine."""
    if isinstance(node, dict):
        return {key: _copy_tree(value) for key, value in node.items()}
    if isinstance(node, list):
        return [_copy_tree(item) for item in node]
    return node


@lru_cache(maxsize=_POLICY_CACHE_SIZE)
def _evaluate_policy_text(raw: str) -> tuple[dict | None, str | None]:
    try:
        check_text_depth(raw)
        document = json.loads(raw, object_pairs_hook=unique_object)
        check_structure(document)
        if not isinstance(document, dict):
            return None, None
        marked = _with_provenance(document)
        return (marked if isinstance(marked, dict) else None), None
    except (json.JSONDecodeError, InputLimitError, RecursionError, DuplicateKeyError):
        pass
    argument = jsonencode_argument(raw)
    if argument is None:
        return None, None
    try:
        value, problems = evaluate_expression(argument)
        check_structure(value)
    except (ExpressionError, InputLimitError, RecursionError) as error:
        return None, f"expression could not be evaluated ({error})"
    if problems:
        return None, problems[0].reason
    if not isinstance(value, dict):
        return None, "jsonencode() did not produce an object"
    return value, None


def parse_policy_document(raw: object) -> dict:
    document, _unresolved = evaluate_policy_document(raw)
    return document or {}


def policy_statements(policy: dict) -> list[dict]:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return []
    return [statement for statement in statements if isinstance(statement, dict)]


def as_list(value: object) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


# Address space that is never the public internet, and the part of IPv6 that is.
_NOT_PUBLIC_V4 = tuple(map(IPv4Network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
)))
_PUBLIC_V6 = IPv6Network("2000::/3")
# A rule this wide cannot be a list of known callers: as many public addresses as
# an IPv4 /8, or an IPv6 /16 (networks are given a /19 at most, usually a /32).
_BROAD_V4 = 2 ** 24
_BROAD_V6 = 2 ** 112


def broad_public_ranges(cidrs: Iterable[object]) -> list[str]:
    """The merged ranges, per IP version, that together open much of the internet.

    Ranges are merged first, so `0.0.0.0/1` plus `128.0.0.0/1` is `0.0.0.0/0`.
    Empty when the ranges are narrow, private, or not valid CIDRs.
    """
    v4: list[IPv4Network] = []
    v6: list[IPv6Network] = []
    for cidr in cidrs:
        try:
            network = ip_network(cidr.strip(), strict=False) if isinstance(cidr, str) else None
        except ValueError:
            continue
        if isinstance(network, IPv4Network):
            v4.append(network)
        elif isinstance(network, IPv6Network):
            v6.append(network)
    found: list[str] = []
    merged_v4 = list(collapse_addresses(v4))
    if sum(map(_public_v4_addresses, merged_v4)) >= _BROAD_V4:
        found.extend(str(n) for n in merged_v4 if _public_v4_addresses(n))
    merged_v6 = [n for n in collapse_addresses(v6) if n.overlaps(_PUBLIC_V6)]
    if sum(min(n.num_addresses, _PUBLIC_V6.num_addresses) for n in merged_v6) >= _BROAD_V6:
        found.extend(map(str, merged_v6))
    return found


def _public_v4_addresses(network: IPv4Network) -> int:
    # CIDR ranges are nested or disjoint, so an overlap is always the smaller one.
    reserved = sum(min(network.num_addresses, r.num_addresses) for r in _NOT_PUBLIC_V4 if network.overlaps(r))
    return max(0, network.num_addresses - reserved)


Intervals = tuple[tuple[int, int], ...]   # sorted, disjoint, inclusive address ranges
_FAMILIES = {"ipv4": (IPv4Network, 32), "ipv6": (IPv6Network, 128)}


def _span(network: IPv4Network | IPv6Network) -> tuple[int, int]:
    return int(network.network_address), int(network.broadcast_address)


def merge_intervals(intervals: Iterable[tuple[int, int]]) -> Intervals:
    merged: list[tuple[int, int]] = []
    for low, high in sorted(intervals):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return tuple(merged)


def subtract_intervals(left: Intervals, right: Intervals) -> Intervals:
    """The addresses in `left` that are not in `right`; both sorted and disjoint."""
    result: list[tuple[int, int]] = []
    index = 0
    for low, high in left:
        while index < len(right) and right[index][1] < low:
            index += 1
        cursor, position = low, index
        while position < len(right) and right[position][0] <= high:
            if right[position][0] > cursor:
                result.append((cursor, right[position][0] - 1))
            cursor = max(cursor, right[position][1] + 1)
            position += 1
        if cursor <= high:
            result.append((cursor, high))
    return tuple(result)


def interval_size(intervals: Intervals) -> int:
    return sum(high - low + 1 for low, high in intervals)


_RESERVED_V4 = merge_intervals(map(_span, _NOT_PUBLIC_V4))
_OUTSIDE_V6 = subtract_intervals(((0, 2 ** 128 - 1),), (_span(_PUBLIC_V6),))


def cidr_intervals(cidrs: Iterable[object], family: str) -> Intervals:
    """The addresses of one family that the valid CIDRs in `cidrs` cover, reserved space included."""
    kind = _FAMILIES[family][0]
    spans = []
    for cidr in cidrs:
        try:
            network = ip_network(cidr.strip(), strict=False) if isinstance(cidr, str) else None
        except ValueError:
            continue
        if network is not None and isinstance(network, kind):
            spans.append(_span(network))
    return merge_intervals(spans)


BROAD = {"ipv4": _BROAD_V4, "ipv6": _BROAD_V6}   # so many public addresses are much of the internet


def public_intervals(cidrs: Iterable[object], family: str) -> Intervals:
    """The public addresses of one family that `cidrs` cover (same reserved space as `broad_public_ranges`)."""
    return subtract_intervals(cidr_intervals(cidrs, family), _RESERVED_V4 if family == "ipv4" else _OUTSIDE_V6)


def interval_cidrs(intervals: Intervals, family: str, limit: int = 4) -> tuple[str, ...]:
    """CIDR text for the first `limit` ranges; a last entry counts what is left out."""
    width = _FAMILIES[family][1]
    shown: list[str] = []
    for low, high in intervals:
        while low <= high:
            if len(shown) == limit:
                return (*shown, "more")
            # Largest aligned block that starts at `low` and fits.
            size = min(low & -low if low else 1 << width, 1 << (high - low + 1).bit_length() - 1)
            prefix = width - (size.bit_length() - 1)
            address = IPv4Network((low, prefix)).network_address if family == "ipv4" \
                else IPv6Network((low, prefix)).network_address
            shown.append(f"{address}/{prefix}")
            low += size
    return tuple(shown)
