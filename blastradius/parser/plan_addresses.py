"""Resources inside modules, `count` and `for_each` in Terraform plans.

A plan lists every instance with its full address, such as
`module.app["blue"].aws_instance.web[0]`. The rules and the graph read plain
`aws_type.name` references, and those also stand inside JSON policy text, where a
quoted key would break the document. So the plan parser gives such an instance a
short alias of the form `aws_type.m_<hash>`, and `restore` puts the real address
back when the graph is finished. The alias never equals the address of another
resource in the plan.

`PlanReferences` answers which instances an expression names. It returns an answer
only when the configuration proves it; otherwise the caller keeps the unknown value
and the result needs review.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, fields, is_dataclass, replace
from typing import Any, Container, Iterable, Mapping, Optional

_NAME = re.compile(r"[A-Za-z_][\w-]*")
_INDEX = re.compile(r'\[(?:(\d+)|("(?:[^"\\]|\\.)*"))\]')
_ALIAS = re.compile(r"(?<![\w.-])((?:data\.)?[a-z][a-z0-9_]*)\.(m_[0-9a-f]{32})(?![\w-])")
_MAX_DEPTH = 32

Key = int | str | None
ModulePath = tuple[tuple[str, Key], ...]


@dataclass(frozen=True)
class Address:
    modules: ModulePath
    type: str
    name: str
    key: Key = None


def _segments(text: str) -> Optional[list[tuple[str, Key]]]:
    """`module.a["x"].aws_y.z[0]` as `[(module, None), (a, "x"), (aws_y, None), (z, 0)]`."""
    found: list[tuple[str, Key]] = []
    position = 0
    while True:
        name = _NAME.match(text, position)
        if not name:
            return None
        position = name.end()
        key: Key = None
        index = _INDEX.match(text, position)
        if index:
            try:
                key = int(index[1]) if index[1] is not None else json.loads(index[2])
            except ValueError:
                return None
            position = index.end()
        found.append((name[0], key))
        if position == len(text):
            return found
        if text[position] != ".":
            return None
        position += 1


def without_keys(address: str) -> str:
    """The address as written in the configuration: `module.a["x]y"].b_c.d[0]` is `module.a.b_c.d`."""
    return _INDEX.sub("", address)


def is_module_address(text: str) -> bool:
    """A path of module calls with optional literal indices."""
    steps = _segments(text)
    return bool(steps and len(steps) % 2 == 0 and all(step == ("module", None) for step in steps[::2]))


def parse_address(text: str) -> Optional[Address]:
    """A managed resource instance address, or None when it has another form."""
    segments = _segments(text)
    if not segments:
        return None
    modules: list[tuple[str, Key]] = []
    while len(segments) > 2 and segments[0] == ("module", None):
        modules.append(segments[1])
        segments = segments[2:]
    if len(segments) != 2 or segments[0][1] is not None or segments[0][0] == "module":
        return None
    return Address(tuple(modules), segments[0][0], segments[1][0], segments[1][1])


def alias(address: str, resource_type: str, taken: Container[str] = ()) -> str:
    """A short name for this instance that no address in `taken` uses."""
    text = address
    while True:
        short = f"{resource_type}.m_{hashlib.sha256(text.encode()).hexdigest()[:32]}"
        if short not in taken:
            return short
        text += "#"


def restore(value: Any, aliases: Mapping[str, str]) -> Any:
    """Copy of `value` with every alias replaced by the real address."""
    if not aliases:
        return value

    def text(match: re.Match) -> str:
        if match[1] != "sensitive_data":
            return aliases.get(match[0], match[0])
        address = aliases.get(f"aws_s3_bucket.{match[2]}")
        return f"sensitive_data.{address.removeprefix('aws_s3_bucket.')}" if address else match[0]

    def walk(node: Any) -> Any:
        if isinstance(node, str):
            changed = _ALIAS.sub(text, node)
            return node if changed == node else changed
        if isinstance(node, dict):
            return {walk(key): walk(item) for key, item in node.items()}
        if isinstance(node, tuple) and hasattr(node, "_fields"):
            return type(node)(*[walk(item) for item in node])
        if isinstance(node, (list, tuple, set, frozenset)):
            return type(node)([walk(item) for item in node])
        if is_dataclass(node) and not isinstance(node, type):
            return replace(node, **{f.name: walk(getattr(node, f.name)) for f in fields(node) if f.init})
        return node

    return walk(value)


class PlanReferences:
    """Follows `configuration` references through variables, outputs and instances."""

    def __init__(self, configuration_root: Mapping[str, Any], addresses: Iterable[str]):
        self._root = configuration_root
        self._expressions: dict[tuple[str, ...], dict[str, Mapping[str, Any]]] = {}
        self._instances: dict[tuple[ModulePath, str, str], dict[Key, str]] = {}
        self._modules: dict[tuple[ModulePath, str], set[Key]] = {}
        for text in addresses:
            address = parse_address(text)
            if address is None:
                continue
            self._instances.setdefault((address.modules, address.type, address.name), {})[address.key] = text
            for depth, (name, key) in enumerate(address.modules):
                self._modules.setdefault((address.modules[:depth], name), set()).add(key)

    def targets(self, address: str, references: Iterable[str], types: tuple[str, ...]) -> Optional[list[str]]:
        """Instances of `types` that `references`, written on `address`, name. None when not proven."""
        owner = parse_address(address)
        if owner is None:
            return None
        found: list[str] = []
        return found if self._follow(references, owner.modules, types, found, 0) and found else None

    def sources(self, address: str, setting: str, types: tuple[str, ...], only: Container[str] = ()) -> list[str]:
        """Every instance of `types` that a setting can take its value from. Empty when anything else takes part.

        With `only`, nothing but one of these attributes of one resource may take part.
        """
        owner = parse_address(address)
        found: list[str] = []
        if owner is None or not self._follow_all(
                _references(self.expressions(address).get(setting)), owner.modules, f"{owner.type}.{owner.name}", types, found, 0, only):
            return []
        return found

    def _follow_all(self, references: Iterable[str], path: ModulePath, resource: str, types: tuple[str, ...],
                    found: list[str], depth: int, only: Container[str] = ()) -> bool:
        names = list(dict.fromkeys(references))
        # Which instance is meant does not matter here, so `count.index` and `each.key` say nothing.
        leaves = [n for n in names if not any(o.startswith((f"{n}.", f"{n}[")) for o in names)
                  and not re.match(r"(?:count\.index|each\.key)\b", n) and n != "each"]
        if not leaves or depth > _MAX_DEPTH or only and len(leaves) > 1:
            return False
        for leaf in leaves:
            segments = _segments(leaf)
            if not segments or len(segments) < 2:
                return False
            (kind, _), (name, _) = segments[0], segments[1]
            if kind in types:
                instances = (self._instances.get((path, kind, name)) or {}).values()
                if not instances or only and (len(segments) < 3 or segments[2][0] not in only):
                    return False
                found.extend(a for a in instances if a not in found)
                continue
            following: list[tuple[list[str], ModulePath, str]] = []
            if kind == "each" and name == "value":
                following = [(_references(self._module_resource(path, resource).get("for_each_expression")), path, "")]
            elif kind == "var" and path:
                parent, call_name = path[:-1], path[-1][0]
                call = ((self._module(parent) or {}).get("module_calls") or {}).get(call_name) or {}
                following = [(_references((call.get("expressions") or {}).get(name)), parent, "")]
            elif kind == "module" and len(segments) > 2:
                for key in self._modules.get((path, name)) or ():
                    child = (*path, (name, key))
                    output = ((self._module(child) or {}).get("outputs") or {}).get(segments[2][0]) or {}
                    following.append((_references(output.get("expression")), child, ""))
            if not following or not all(
                    self._follow_all(refs, where, of, types, found, depth + 1, only) for refs, where, of in following):
                return False
        return True

    def _module_resource(self, path: ModulePath, resource: str) -> Mapping[str, Any]:
        return next((r for r in (self._module(path) or {}).get("resources") or [] if r.get("address") == resource), {})

    def repeated(self, address: str) -> bool:
        """Whether this root address stands for instances of a `count` or `for_each`."""
        parsed = parse_address(address)
        found = self._instances.get((parsed.modules, parsed.type, parsed.name)) if parsed else None
        return found is not None and None not in found

    def expressions(self, address: str) -> Mapping[str, Any]:
        """Configured expressions of the resource that this instance comes from."""
        owner = parse_address(address)
        if owner is None:
            return {}
        path = tuple(name for name, _ in owner.modules)
        if path not in self._expressions:
            self._expressions[path] = {
                str(r.get("address")): r.get("expressions") or {}
                for r in (self._module(owner.modules) or {}).get("resources") or []}
        return self._expressions[path].get(f"{owner.type}.{owner.name}", {})

    def configured(self, address: str) -> Optional[Mapping[str, Any]]:
        """The same, or None when the configuration does not hold the resource."""
        found = self.expressions(address)
        owner = parse_address(address)
        if owner is None:
            return None
        path = tuple(name for name, _ in owner.modules)
        return found if f"{owner.type}.{owner.name}" in self._expressions[path] else None

    def _module(self, path: ModulePath) -> Optional[Mapping[str, Any]]:
        module: Optional[Mapping[str, Any]] = self._root
        for name, _ in path:
            call = ((module or {}).get("module_calls") or {}).get(name) or {}
            module = call.get("module")
            if not isinstance(module, dict):
                return None
        return module

    def _follow(self, references: Iterable[str], path: ModulePath, types: tuple[str, ...],
                found: list[str], depth: int) -> bool:
        """Add what `references` name to `found`. False when any part is not proven."""
        names = list(dict.fromkeys(references))
        # `aws_x.y[0].id` also lists `aws_x.y[0]` and `aws_x.y`; only the longest says which instance.
        leaves = [n for n in names if not any(o.startswith((f"{n}.", f"{n}[")) for o in names)]
        if not leaves or depth > _MAX_DEPTH:
            return False
        for leaf in leaves:
            segments = _segments(leaf)
            if not segments or len(segments) < 2:
                return False
            (kind, _), (name, index) = segments[0], segments[1]
            if kind in types:
                target = _pick(self._instances.get((path, kind, name)) or {}, index)
                if target is None:
                    return False
                if target not in found:
                    found.append(target)
            elif kind == "var" and path:
                parent, call_name = path[:-1], path[-1][0]
                call = ((self._module(parent) or {}).get("module_calls") or {}).get(call_name) or {}
                expression = (call.get("expressions") or {}).get(name)
                if not self._follow(_references(expression), parent, types, found, depth + 1):
                    return False
            elif kind == "module" and len(segments) > 2:
                child = _pick({k: (*path, (name, k)) for k in self._modules.get((path, name)) or ()}, index)
                if child is None:
                    return False
                output = ((self._module(child) or {}).get("outputs") or {}).get(segments[2][0]) or {}
                if not self._follow(_references(output.get("expression")), child, types, found, depth + 1):
                    return False
            else:
                return False
        return True


def _pick(instances: Mapping[Key, Any], index: Key) -> Any:
    """The named instance, or the only one.

    `[each.key]` does not count as naming one: a plan lists that `each.key` takes part, but
    not how, so `[each.key]` and `[each.key == "a" ? "b" : "a"]` look the same.
    """
    if index is not None:
        return instances.get(index)
    return next(iter(instances.values())) if len(instances) == 1 else None


def _references(expression: Any) -> list[str]:
    """`references` of one expression, also from nested blocks."""
    found: list[str] = []
    pending = [expression]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            own = node.get("references")
            if isinstance(own, list):
                found.extend(r for r in own if isinstance(r, str))
            pending.extend(v for k, v in node.items() if k not in ("references", "constant_value"))
        elif isinstance(node, list):
            pending.extend(node)
    return found
