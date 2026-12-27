"""Follows variables and locals to where they are used. Nothing here evaluates an expression.

A variable that a change does not touch has the same value on both sides, whatever that
value is. One that the change does touch can matter only where it is used. So the question
is never what a variable holds, only which settings a changed one reaches, and for tags
which keys it can change.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Collection, Iterable, Mapping, Optional, Union

from blastradius.parser.blocks import Block, expression
from blastradius.parser.harmless import neutral_tags

Blocks = Mapping[str, Block]
Layer = Union[str, dict[str, str]]   # an expression that is not followed, or the text of each value by key

SOURCES = ("variable", "local")
CONVERTED = "(type)"   # a module input that Terraform converts to this type: `{CONVERTED: type, "value": value}`
_ENTRY = re.compile(r'([A-Za-z_][\w-]*|"[^"]*"|\([^()]*\))\s*[=:](?![=>])\s*(.+)', re.DOTALL)
_LOCAL = re.compile(r"local\s*\.\s*([A-Za-z_][\w-]*)")
_MAX_DEPTH = 20
# What a variable is given, apart from its value: texts, and checks that can only stop Terraform.
_ABOUT_A_VARIABLE = ("description", "validation", "sensitive", "ephemeral")


def _content(block: Optional[Block]) -> Any:
    if block is None:
        return None
    if block.kind == "variable" and isinstance(block.body, dict):
        return [{k: v for k, v in block.body.items() if k not in _ABOUT_A_VARIABLE}, dict(block.overrides)]
    return [block.fingerprint]


def changed_sources(before: Blocks, after: Blocks) -> set[str]:
    """Variables and locals that can have another value than before, also through one another."""
    names = [a for a in {**before, **after} if (after.get(a) or before[a]).kind in SOURCES]
    changed = {a for a in names if not same_value(_content(before.get(a)), _content(after.get(a)))}
    while True:
        more = {a for a in names if a not in changed for side in (before, after)
                if a in side and side[a].kind == "local" and reached(side[a].body, changed)}
        if not more:
            return changed
        changed |= more


def reached(value: Any, changed: Collection[str]) -> bool:
    """Whether an expression uses one of the changed names, or one that cannot be read."""
    if not changed:
        return False
    used = expression(value)
    return used.everything or not used.references.isdisjoint(changed)


def with_instance_inputs(body: Any, name: str) -> list[Any]:
    """A setting, and the collection or number that gives it its `each.` or `count.` value."""
    if not isinstance(body, dict):
        return [None]
    text = json.dumps(body.get(name), default=str)
    inputs = [body.get(name), *(body.get(source) for source, word in (("for_each", "each"), ("count", "count"))
                                if re.search(rf"(?<![\w.-]){word}\s*[.\[]", text))]
    if len(inputs) > 1 and isinstance(inputs[1], dict) and not re.search(r"(?<![\w.-])each\s*(?!\.key\b)[.\[]", text):
        inputs[1] = sorted(map(str, inputs[1]))   # the setting uses the names in the collection, not what they hold
    elif len(inputs) > 1 and isinstance(inputs[1], dict):
        inputs[1] = _used_parts(inputs[1], text)
    return inputs


def _used_parts(collection: dict[str, Any], text: str) -> dict[str, Any]:
    """The collection without the parts that no `each.value.name` in `text` uses. All of it when that is not certain."""
    uses = [re.match(r"each\.(?:key\b|value\.([A-Za-z_]\w*))", text[found.start():])
            for found in re.finditer(r"(?<![\w.-])each\s*[.\[]", text)]
    if not all(uses) or not all(isinstance(item, dict) and all(re.fullmatch(r"[A-Za-z_]\w*", _plain(str(name))) for name in item)
                                for item in collection.values()):
        return collection
    used = {use[1] for use in uses if use}
    return {key: {_plain(str(name)): value for name, value in item.items() if _plain(str(name)) in used}
            for key, item in collection.items()}


def same_value(old: Any, new: Any) -> bool:
    """Equal as Terraform sees it. Python takes `true` and `1` for the same."""
    return json.dumps(old, sort_keys=True, default=str) == json.dumps(new, sort_keys=True, default=str)


def switch(value: Any) -> Any:
    """True or False as Terraform reads the setting, also from text; False when it is not there. Else the value itself."""
    if value is None:
        return False
    text = value.strip('"') if isinstance(value, str) else value
    return {"true": True, "1": True, "false": False, "0": False}.get(text, value) if isinstance(text, str) else value


def from_inputs(value: Any, blocks: Blocks) -> bool:
    """Whether a value is made of literals and of declared variables and locals alone."""
    used = expression(value)
    return not used.everything and not used.outside and all(
        name in blocks and blocks[name].kind in SOURCES for name in used.references)


def retagged(old: Any, new: Any, before: Blocks, after: Blocks, changed: Collection[str],
             keys: Optional[set[str]] = None) -> Optional[bool]:
    """Whether tags change. None when a key could change that has a meaning, or that is not known.

    `merge(var.tags, { Name = "web" })` is read as two layers. Whatever `var.tags` holds, another
    `Name` changes no other key. So everything but the plain keys must be the same on both sides.
    """
    sides = (layers_of(old, before), layers_of(new, after))
    kept: list[list[Layer]] = []
    plain: list[list[tuple[str, str]]] = []
    for layers in sides:
        kept.append([])
        plain.append([])
        for layer in layers:
            if isinstance(layer, str):
                kept[-1].append(layer)
                continue
            rest = {key: text for key, text in layer.items() if not neutral_tags({}, {key: True})}
            plain[-1].extend((key, text) for key, text in layer.items() if key not in rest)
            if rest:
                kept[-1].append(rest)
    if kept[0] != kept[1] or any(reached(_wrapped(layer), changed) for layer in kept[1]):
        return None
    # A later layer wins: a key that moves past a layer that is not known can get its value.
    places = [_between(layers) for layers in sides]
    if any(places[0][key] != places[1][key] for key in places[0].keys() & places[1].keys()):
        return None
    same = set(plain[0]) & set(plain[1])
    moved = [(entry, blocks) for entries, blocks in zip(plain, (before, after)) for entry in entries
             if entry not in same or reached(_wrapped(entry[1]), changed)]
    if not all(from_inputs(_wrapped(text), blocks) for (_, text), blocks in moved):
        return None
    final = [dict(entries) for entries in plain]   # the last value of a key is the one that counts
    differ = {key for (key, _), _ in moved} | {key for key in final[0].keys() | final[1].keys()
                                               if final[0].get(key) != final[1].get(key)}
    if keys is not None:   # the keys whose value can differ
        keys.update(differ)
    if plain[0] != plain[1] and not differ and sorted(plain[0]) != sorted(plain[1]):
        return None   # something changes, but not a key that can be named
    return bool(differ)


def _between(layers: list[Layer]) -> dict[str, int]:
    """For each plain key, after how many layers that are not plain keys it is written last."""
    place, last = 0, {}
    for layer in layers:
        if isinstance(layer, str) or any(not neutral_tags({}, {key: True}) for key in layer):
            place += 1
        if not isinstance(layer, str):
            last.update(dict.fromkeys(layer, place))
    return last


def _wrapped(layer: Layer) -> list[str]:
    return ["${" + text + "}" for text in ([layer] if isinstance(layer, str) else [*layer.keys(), *layer.values()])]


def layers_of(value: Any, blocks: Blocks, depth: int = 0) -> list[Layer]:
    """The maps that `merge` puts on top of each other, first to last. A text is a layer that is not known."""
    if value is None:
        return []
    if isinstance(value, dict):
        return [{_plain(str(key)): _text(item) for key, item in value.items()}]
    return _read(_text(value), blocks, depth)


def _text(value: Any) -> str:
    """The expression as it is written inside another one."""
    if isinstance(value, str):
        return value[2:-1].strip() if value.startswith("${") and value.endswith("}") else value
    return json.dumps(value, sort_keys=True, default=str)


def _plain(key: str) -> str:
    return key[1:-1] if len(key) >= 2 and key[0] == key[-1] == '"' else key


def _read(text: str, blocks: Blocks, depth: int) -> list[Layer]:
    text = text.strip()
    if depth > _MAX_DEPTH:
        return [text]
    if text == "null":
        return []
    for call in ("merge", "tomap"):
        inside = _inside(text, call + "(", ")")
        if inside is None:
            continue
        parts = split_arguments(inside)
        if parts is None or any(part.endswith("...") for part in parts) or call == "tomap" and len(parts) != 1:
            return [text]
        return [layer for part in parts for layer in _read(part, blocks, depth + 1)]
    inside = _inside(text, "{", "}")
    if inside is not None:
        entries = [_ENTRY.fullmatch(part) for part in split_arguments(inside) or ()]
        if all(entries) and (entries or not inside.strip()):
            found = [(_plain(entry[1]), entry[2].strip()) for entry in entries if entry]
            if len(dict(found)) == len(found):
                return [dict(found)]
        return [text]
    local = _LOCAL.fullmatch(text)
    block = blocks.get(f"local.{local[1]}") if local else None
    if block is not None and not block.duplicate:
        if isinstance(block.body, dict) and CONVERTED in block.body:   # the type can add and drop keys, so it is a layer too
            return [json.dumps(hashlib.sha256(_text(block.body[CONVERTED]).encode()).hexdigest()),
                    *layers_of(block.body["value"], blocks, depth + 1)]
        return layers_of(block.body, blocks, depth + 1)
    return [text]


def _inside(text: str, start: str, end: str) -> Optional[str]:
    """What is between the brackets, when they enclose the whole text."""
    if not text.startswith(start) or not text.endswith(end):
        return None
    inside = text[len(start):-len(end)]
    return inside if split_arguments(inside) is not None else None


def split_arguments(text: str) -> Optional[list[str]]:
    """The parts between commas that are not inside brackets or strings. None when it does not add up."""
    parts, start, open_ = [], 0, []   # type: list[str], int, list[str]
    position = 0
    while position < len(text):
        char = text[position]
        in_string = bool(open_) and open_[-1] == '"'
        if in_string:
            if char == "\\" or text[position:position + 3] in ("$${", "%%{"):
                position += 2 if char == "\\" else 3
                continue
            if char == '"':
                open_.pop()
            elif text[position:position + 2] in ("${", "%{"):
                open_.append("}")
                position += 1
        elif char == '"':
            open_.append('"')
        elif char in "([{":
            open_.append({"(": ")", "[": "]", "{": "}"}[char])
        elif char in ")]}":
            if not open_ or open_.pop() != char:
                return None
        elif char == "," and not open_:
            parts.append(text[start:position].strip())
            start = position + 1
        position += 1
    if open_:
        return None
    last = text[start:].strip()
    return parts + [last] if last else parts


def without_names(texts: Iterable[str]) -> str:
    """The texts without the names of variables and locals: `var.tags` does not read the tags of anything."""
    return "\n".join(_NAME.sub(" ", text) for text in texts)


_NAME = re.compile(r"(?<![\w.-])(?:var|local)\s*\.\s*[A-Za-z_][\w-]*")
