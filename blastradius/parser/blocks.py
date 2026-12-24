"""Every block of an HCL input, with a fingerprint and the blocks it refers to.

Used to tell whether a coverage gap is the same gap on both sides of a change
(`blastradius/graph/inherited.py`). Nothing here evaluates an expression.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

_NAMED = re.compile(r"(?<![\w.-])(var|local|module)\s*\.\s*([A-Za-z_][\w-]*)")
_DATA = re.compile(r"(?<![\w.-])data\s*\.\s*([A-Za-z_][\w-]*)\s*\.\s*([A-Za-z_][\w-]*)")
# Any use of these words as a reference, including spellings such as `local["a"]` or `(var).a`.
_KEYWORD = re.compile(r"(?<![\w.-])(?:var|local|module|data)\s*[.\[)]")
_RESOURCE = re.compile(r"(?<![\w.\-/])([a-z][a-z0-9]*_[a-z0-9_]+)\s*\.\s*([A-Za-z_][\w-]*)")
# Values that come from outside the Terraform files: other files and the selected workspace.
_OUTSIDE = re.compile(r"(?<![\w.])(?:file\w*|templatefile)\s*\(|(?<![\w.-])terraform\s*\.\s*workspace")
_OVERRIDE = re.compile(r"(?:^|_)override\.tf(?:\.json)?$")
_EXACT_VERSION = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
_REGISTRY = re.compile(r"(?:[a-z0-9.-]+/)?[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[a-z0-9]+(?://[A-Za-z0-9_./-]+)?")
_COMMIT_REF = re.compile(r"[?&]ref=[0-9a-f]{40}(?:&|$)")


@dataclass
class Block:
    address: str
    kind: str                       # resource, data, module, local, variable, provider, terraform or other
    type: str
    source_file: str
    fingerprint: str
    references: frozenset[str]      # addresses of other blocks named in this one
    everything: bool                # holds a reference that cannot be read: it may refer to any block
    outside: bool                   # its value depends on something that is not in the Terraform files
    duplicate: bool = False
    body: Any = field(default=None, repr=False, compare=False)


def _strip(value: Any) -> Any:
    """The block without the parser's bookkeeping (line numbers, comments)."""
    if isinstance(value, dict):
        return {str(key): _strip(item) for key, item in value.items() if not str(key).startswith("__")}
    if isinstance(value, list):
        return [_strip(item) for item in value]
    return value


def _unquote(value: object) -> str:
    text = str(value)
    return text[1:-1] if len(text) >= 2 and text[0] == '"' and text[-1] == '"' else text


def pinned_module(body: Mapping[str, Any]) -> bool:
    """Whether a module call names contents that cannot change: an exact registry version or a full commit."""
    source, version = body.get("source"), body.get("version")
    if not isinstance(source, str) or "${" in source:
        return False
    source = _unquote(source)
    if source.startswith(("git::", "git@", "github.com/", "bitbucket.org/")) or "?ref=" in source:
        return bool(_COMMIT_REF.search(source))
    return bool(_REGISTRY.fullmatch(source) and isinstance(version, str)
                and "${" not in version and _EXACT_VERSION.fullmatch(_unquote(version)))


def _block(address: str, kind: str, type_: str, source_file: str, raw: Any) -> Block:
    body = _strip(raw)
    text = json.dumps(body, sort_keys=True, default=str)
    names = {f"{word}.{name}" for word, name in _NAMED.findall(text)}
    data = {f"data.{t}.{n}" for t, n in _DATA.findall(text)}
    readable = len(_KEYWORD.findall(text)) == len(_NAMED.findall(text)) + len(_DATA.findall(text))
    resources = {f"{t}.{n}" for t, n in _RESOURCE.findall(text)}
    outside = bool(_OUTSIDE.search(text)) or (kind == "module" and not (isinstance(body, dict) and pinned_module(body)))
    return Block(address, kind, type_, source_file, hashlib.sha256(text.encode()).hexdigest(),
                 frozenset(names | data | resources) - {address}, not readable, outside, body=body)


def read_blocks(documents: Iterable[tuple[str, dict]]) -> dict[str, Block]:
    """`{address: Block}` for every block in `(file name, parsed HCL)` pairs."""
    found: dict[str, Block] = {}

    def add(address: str, kind: str, type_: str, source_file: str, raw: Any) -> None:
        block = _block(address, kind, type_, source_file, raw)
        # An override file replaces parts of other blocks; that merge is not modeled.
        block.duplicate = _OVERRIDE.search(source_file) is not None
        old = found.get(address)
        if old is not None and kind == "terraform":   # settings may be split over several blocks
            both = hashlib.sha256("\n".join(sorted([old.fingerprint, block.fingerprint])).encode()).hexdigest()
            block = Block(address, kind, type_, old.source_file, both, old.references | block.references,
                          old.everything or block.everything, old.outside or block.outside,
                          old.duplicate or block.duplicate, None)
        elif old is not None:   # two blocks under one address: keep both fingerprints, in a stable order
            both = hashlib.sha256("\n".join(sorted([old.fingerprint, block.fingerprint])).encode()).hexdigest()
            block = Block(address, kind, type_, old.source_file, both, old.references | block.references,
                          old.everything or block.everything, old.outside or block.outside, True, None)
        found[address] = block

    for source_file, document in documents:
        for section, entries in document.items():
            if section.startswith("__") or not isinstance(entries, list):
                continue
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    add(f"{section}[{source_file}:{index}]", "other", section, source_file, entry)
                elif section in ("resource", "data"):
                    for raw_type, bodies in entry.items():
                        if raw_type.startswith("__") or not isinstance(bodies, dict):
                            continue
                        for name, body in bodies.items():
                            prefix = "data." if section == "data" else ""
                            add(f"{prefix}{_unquote(raw_type)}.{_unquote(name)}", section, _unquote(raw_type),
                                source_file, body)
                elif section == "locals":
                    for name, body in entry.items():
                        if not name.startswith("__"):
                            add(f"local.{_unquote(name)}", "local", "local", source_file, body)
                elif section == "terraform":
                    add("terraform", "terraform", "terraform", source_file, entry)
                elif section in ("variable", "module", "provider"):
                    for name, body in entry.items():
                        if name.startswith("__"):
                            continue
                        word = "var" if section == "variable" else section
                        alias = _unquote(body.get("alias", "")) if section == "provider" and isinstance(body, dict) else ""
                        add(f"{word}.{_unquote(name)}" + (f".{alias}" if alias else ""), section, section,
                            source_file, body)
                else:   # output, moved, import, check, removed and anything newer
                    add(f"{section}[{json.dumps(_strip(entry), sort_keys=True, default=str)}]", "other", section,
                        source_file, entry)
    return found
