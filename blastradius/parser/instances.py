"""Read only literal instance identities and simple selections between them."""

import json
import re
from collections import Counter
from itertools import islice
from typing import Any

import hcl2

from blastradius.parser.blocks import Block
from blastradius.parser.traced import CONVERTED, Blocks, reached, same_value, split_arguments, with_instance_inputs

# None denotes the unindexed singleton inside a known collection.
Keys = range | set[str] | set[None]
_REFERENCE = r"(?:var|local)\.[\w-]+"


def _parse(text: str) -> Any:
    try:
        document = hcl2.loads("value = " + text)
    except Exception:
        return None
    return document["value"] if document.keys() == {"value"} else None


def _resolve(value: Any, blocks: Blocks, depth: int = 0, *, collection: bool = False) -> Any:
    if depth > 20:
        return None
    if not isinstance(value, str) or not value.startswith("${") or not value.endswith("}"):
        return value
    text = value[2:-1].strip()
    if re.fullmatch(_REFERENCE, text):
        source = blocks.get(text)
        if not source or source.duplicate:
            return None
        value = source.body
        if source.kind == "variable":
            if source.overrides or not isinstance(value, dict):
                return None
            if "object(" in str(value.get("type")):  # conversion can discard keys
                return None
            value = value.get("default")
        return _resolve(value, blocks, depth + 1, collection=collection)
    if collection and text.startswith("toset(") and text.endswith(")"):
        parts = split_arguments(text[6:-1])
        if parts and len(parts) == 1:
            items = _resolve(_parse(parts[0]), blocks, depth + 1, collection=True)
            if isinstance(items, (list, set)):
                return set(items) if all(isinstance(item, str) for item in items) else None
    condition = re.fullmatch(rf"(true|false|{_REFERENCE}) \? (.+)", text, re.S)
    if condition and " ? " not in condition[2]:
        choice = _resolve(_parse(condition[1]), blocks, depth + 1)
        if isinstance(choice, bool):
            # Ignore colons inside strings, maps and calls.
            branches = condition[2]
            for separator in re.finditer(" : ", branches):
                yes, no = branches[:separator.start()], branches[separator.end():]
                if split_arguments(yes) is not None and split_arguments(no) is not None:
                    return _resolve(_parse(yes if choice else no), blocks, depth + 1, collection=collection)
    return None


def _key(text: str) -> str | None:
    if "${" in text or "%{" in text:
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, str) else None


def _literal_list(text: str, blocks: Blocks, *, string_set: bool = False) -> list | None:
    source = blocks.get(text)
    if not source or source.duplicate or source.overrides:
        return None
    items = source.body
    if source.kind == "variable" and isinstance(items, dict):
        kind = items.get("type")
        if string_set:
            if kind != "${set(string)}":
                return None
        elif kind is not None and not re.fullmatch(r"\$\{list\(.*\)\}", str(kind)):
            return None
        items = items.get("default")
    elif string_set or source.kind != "local":
        return None
    if not isinstance(items, list) or any(marker in str(items) for marker in ("${", "%{")):
        return None
    return items


def keys(block: Block, blocks: Blocks) -> Keys | None:
    body = block.body
    if block.duplicate or not isinstance(body, dict):
        return None
    if "count" in body:
        count = _resolve(body["count"], blocks)
        match = re.fullmatch(rf"\$\{{length\(({_REFERENCE})\)\}}", str(body["count"]))
        if match and (items := _literal_list(match[1], blocks)) is not None:
            count = len(items)
        if "for_each" not in body and type(count) in (int, float) and 0 <= count < 2**63 and int(count) == count:
            return range(int(count))
        return None
    if "for_each" not in body:
        return {None}
    value = _resolve(body["for_each"], blocks, collection=True)
    if isinstance(value, list):
        match = re.fullmatch(rf"\$\{{({_REFERENCE})\}}", str(body["for_each"]))
        items = _literal_list(match[1], blocks, string_set=True) if match else None
        if items is not None and all(isinstance(item, str) for item in items):
            value = set(items)
    if not isinstance(value, (dict, set)) or CONVERTED in value:
        return None
    names = set()
    for raw in value:
        name = raw if isinstance(value, dict) and re.fullmatch(r"[\w-]+", raw) else _key(raw)
        if name is None:
            return None
        names.add(name)
    return names


def inputs_changed(old: Block, new: Block, sources: set[str]) -> bool:
    if old.duplicate or new.duplicate:
        return old.fingerprint != new.fingerprint or bool((old.references | new.references) & sources)

    def inputs(block: Block):
        return {k: with_instance_inputs(block.body, k) for k in ("count", "for_each") if k in block.body}

    current = inputs(new)
    return not same_value(inputs(old), current) or reached(current, sources)


def changed_collections(left: Blocks, right: Blocks, sources: set[str]) -> set[str]:
    """Follow collection sizes through resources, data lookups and locals."""
    changed = sources.copy()
    pending = {a for a, b in {**left, **right}.items() if b.kind in ("resource", "data", "local")}
    while True:
        more = set()
        for address in pending - changed:
            old, new = left.get(address), right.get(address)
            if not old or not new:
                more.add(address)
            elif new.kind == "resource":
                if inputs_changed(old, new, changed):
                    more.add(address)
            elif old.fingerprint != new.fingerprint or reached(new.body, changed):
                more.add(address)
        if not more:
            return changed
        changed.update(more)


def _address(address, key):
    return address if key is None else f"{address}[{json.dumps(key, ensure_ascii=False)}]"


def _index(base: str, name: str) -> int | str | None:
    if name == base:
        return None
    suffix = name[len(base):]
    if re.fullmatch(r"\[[0-9]{1,19}\]", suffix):
        return int(suffix[1:-1])
    return _key(suffix[1:-1]) if suffix.startswith("[") and suffix.endswith("]") else None


def _contains(keys: Keys, key: int | str | None) -> bool:
    # Python scans the whole range for non-integers.
    return (not isinstance(keys, range) or isinstance(key, int)) and key in keys


def missing(address: str, now: str, old: Keys, new: Keys, moves: dict[str, str]) -> str:
    """Summarize losses without enumerating large counts. Singleton and index zero correspond."""
    remaining: range | set[Any]
    if isinstance(old, range):
        remaining = range(len(new) if isinstance(new, range) else int(None in new), len(old))
    elif None in old:
        remaining = set() if _contains(new, None) or 0 in new else {None}
    else:
        remaining = old.difference(new) if isinstance(new, set) else old
    kept: set[int | str | None] = set()
    for source, target in moves.items():
        if not source.startswith(address) or not target.startswith(now):
            continue
        a, b = _index(address, source), _index(now, target)
        if (_contains(remaining, a) and _contains(new, b) and not _contains(old, b)
                and not (b is None and 0 in old) and not (b == 0 and _contains(old, None))
                and _address(address, a) == source and _address(now, b) == target):
            kept.add(a)
    count = len(remaining) - len(kept)
    if not count:
        return ""
    ordered = sorted(remaining) if isinstance(remaining, set) else remaining
    sample = islice((k for k in ordered if k not in kept), 3)
    names = ", ".join(_address(address, k) for k in sample)
    if count > 3:
        names += f" and {count - 3} more"
    return names + (" were removed" if count > 1 else " was removed")


def literal_moves(blocks: Blocks) -> dict[str, str]:
    """Keep only unambiguous one-to-one moves. Validate literal indices in missing()."""
    pairs: list[tuple[str, str]] = []
    for block in blocks.values():
        if block.type != "moved" or not isinstance(block.body, dict):
            continue
        source, target = (block.body.get(k) for k in ("from", "to"))
        if all(isinstance(v, str) and v.startswith("${") and v.endswith("}") for v in (source, target)):
            pairs.append((str(source)[2:-1], str(target)[2:-1]))
    starts, ends = Counter(a for a, b in pairs), Counter(b for a, b in pairs)
    return {a: b for a, b in pairs if starts[a] == ends[b] == 1}


def only_growth(old: Block, new: Block, left: Blocks, right: Blocks) -> bool:
    """Prove strict growth only for an unchanged count = length(resource.name)."""
    if old.duplicate or new.duplicate or "for_each" in old.body or "for_each" in new.body:
        return False
    count = old.body.get("count")
    match = re.fullmatch(r"\$\{length\(([\w-]+\.[\w-]+)\)\}", str(count))
    if not match or count != new.body.get("count"):
        return False
    a, b = left.get(match[1]), right.get(match[1])
    if not a or not b or a.kind != "resource" or b.kind != "resource":
        return False
    if a.duplicate or b.duplicate:
        return False
    if all(type(block.body.get("count")) is int for block in (a, b)):
        before, after = keys(a, left), keys(b, right)
        return isinstance(before, range) and isinstance(after, range) and len(before) < len(after)
    if all(str(block.body.get("for_each")).startswith("${toset([") for block in (a, b)):
        before, after = keys(a, {}), keys(b, {})
        return isinstance(before, set) and isinstance(after, set) and before < after
    return False
