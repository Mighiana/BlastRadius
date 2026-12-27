"""Puts the content of local modules (`source = "./modules/web"`) in the place of their calls.

The result reads as if everything had been written in the root folder. Every resource of a
module gets a short alias of the form `aws_type.m_<hash>`, as in plans (`plan_addresses.py`),
and the real address, `module.web.aws_type.name`, is put back when the graph is finished.

An input is put where the module uses `var.name`, and an output where `module.web.name` is
used. That is what Terraform does with them, so no value is guessed and nothing is evaluated.
A call that this cannot do exactly stays as it is, and the module is reported as not read.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import secrets
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional

from blastradius.parser.file_names import configuration_files
from blastradius.parser.limits import MAX_DEPTH, MAX_FILES, MAX_INPUT_BYTES, MAX_RESOURCES, read_bounded
from blastradius.parser.models import Diagnostic
from blastradius.parser.plan_addresses import alias
from blastradius.parser.traced import CONVERTED

Document = tuple[str, dict]                       # file name relative to the root folder, parsed HCL
Load = Callable[[str], "list[Document] | str"]    # the files of a folder, or why they cannot be read

MAX_INSTANCES = 50
MAX_MODULE_CALLS = 200
MAX_ATTEMPTS = 30              # calls that turn out not to work; after that none is put in place
# Holds the module folders above the analyzed one. The name is different in every run: with a name
# that is known, a repository could contain that folder, and its files would be read in place of the module.
ABOVE = f".blastradius-above-{secrets.token_hex(8)}"
NOT_READ = "UNEXPANDED_MODULE"
_RESOURCE_SECTIONS = ("resource", "data")
_CALL_SETTINGS = ("source", "version", "count", "for_each", "providers", "depends_on")
_LOCAL_SOURCE = re.compile(r'"(\.\.?/[^"$%\\]*)"')
_SOURCE_SETTING = re.compile(r'\bsource\s*=\s*"(\.\.?/[^"$%\\]*)"')
_NAME = re.compile(r"[A-Za-z_][\w-]*")
_STEP = re.compile(r'\s*\.\s*([A-Za-z_][\w-]*)|\[\s*(\d+)\s*\]|\[\s*"([^"\\$%]*)"\s*\]')
_ATTRIBUTE = re.compile(r"\s*\.\s*([A-Za-z_][\w-]*)")
_CALL = re.compile(r"\s*\(")
_HEREDOC = re.compile(r"<<[-~]?(\w+)\r?\n")
_PLAIN_PATH = re.compile(r'[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*|\[\d+\]|\["[^"\\$%]*"\])*')
_CHANGES_VALUE = re.compile(r"\b(?:object|optional|tuple)\s*\(")   # a type that can add or drop parts
_UNSAFE_TEXT = re.compile(r"\\")   # an escape in quotes, but not in a heredoc
_OVERRIDE = re.compile(r"(?:^|_)override\.tf$")
_MISSING = object()


class _NotExact(Exception):
    """The calls cannot be replaced without guessing."""


@dataclass
class _Module:
    """One folder of Terraform files as it is used at one place."""

    folder: str
    path: tuple[str, ...]                 # names of the calls that lead here; () is the root
    documents: list[Document]
    parent: Optional["_Module"] = None
    inputs: dict[str, Any] = field(default_factory=dict)
    call: dict[str, Any] = field(default_factory=dict)
    children: dict[str, "_Module"] = field(default_factory=dict)
    instances: dict[str, list[str]] = field(default_factory=dict)   # call name -> indexed child names, possibly empty
    bindings: dict[str, Any] = field(default_factory=dict)
    variables: dict[str, dict] = field(default_factory=dict)
    outputs: dict[str, Any] = field(default_factory=dict)
    locals: dict[str, Any] = field(default_factory=dict)   # only where they are to be replaced

    @cached_property
    def resources(self) -> frozenset[tuple[str, str]]:
        return frozenset((_unquote(kind), _unquote(name)) for _, document in self.documents
                         for block in document.get("resource", []) for kind, bodies in block.items()
                         if isinstance(bodies, dict) for name in bodies)

    def address(self, name: str) -> str:
        return "".join(f"module.{step}." for step in self.path) + name


def _unquote(text: str) -> str:
    return text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text


def _reference(value: Any) -> str:
    """`aws.other`, however the file writes it."""
    text = _unquote(str(value)).strip()
    return re.sub(r"\s", "", text[2:-1] if text.startswith("${") and text.endswith("}") else text)


def _provider_name(kind: str, body: Any) -> str:
    other = body.get("alias") if isinstance(body, dict) else None
    return _unquote(kind) + (f".{_unquote(str(other))}" if other else "")


def _entries(documents: list[Document], section: str) -> Iterator[tuple[str, str, Any]]:
    """`(file, name, body)` of the blocks with one label, and of `locals`."""
    for file, document in documents:
        for block in document.get(section, []):
            for name, body in (block.items() if isinstance(block, dict) else ()):
                if not name.startswith("__"):
                    yield file, _unquote(name), body


def local_folder(source: Any, folder: str) -> Optional[str]:
    """The folder a module call in `folder` names, relative to the root folder. None when it is not a local one."""
    found = _LOCAL_SOURCE.fullmatch(source) if isinstance(source, str) else None
    return posixpath.normpath(posixpath.join(folder, found[1])) if found else None


def called_folders(root: str, read: Callable[[str], Mapping[str, str]], only: Optional[Iterable[str]] = None) -> dict[str, dict[str, str]]:
    """`{folder: {file name: text}}` of the local modules that `root` calls, and that those call.

    `read` gives the `.tf` files of a folder, none when there is no such folder. The texts are only
    searched for `source = "./..."`, so a folder can be listed that no call uses. That does no harm.
    With `only`, the folders to start with instead of `root`.
    """
    found: dict[str, dict[str, str]] = {}
    pending = [(root, read(root))]
    if only is not None:
        found = {folder: dict(read(folder)) for folder in sorted(set(only) - {root})}
        pending = list(found.items())
    while pending:
        folder, files = pending.pop(0)
        for text in files.values():
            for source in _SOURCE_SETTING.findall(text):
                called = posixpath.normpath(posixpath.join(folder, source))
                if called == root or called in found or len(found) >= MAX_MODULE_CALLS:
                    continue
                found[called] = dict(read(called))
                pending.append((called, found[called]))
    return {folder: files for folder, files in found.items() if files}


def stored_path(name: str) -> str:
    """Where a file that is named relative to the analyzed folder lies below it; see `module_path`."""
    steps = posixpath.normpath(name).split("/")
    ups = steps.count("..")
    return "/".join([*([ABOVE, str(ups)] if ups else []), *steps[ups:]])


def module_files(root: Path, only: Optional[Iterable[str]] = None) -> dict[str, Path]:
    """The `.tf` files of the local modules that the configuration in `root` calls, by their name; see `called_folders`."""
    paths: dict[str, Path] = {}

    def read(folder: str) -> dict[str, str]:
        path = root if folder == "." else module_path(root, folder)
        files = configuration_files(path) if path is not None else []
        if folder != "." and len(paths) + len(files) > MAX_FILES:
            return {}
        if folder != ".":
            paths.update({f"{folder}/{file.name}": file for file in files})
        return {file.name: read_bounded(file).removeprefix("\ufeff") for file in files}

    called_folders(".", read, only)
    return dict(sorted(paths.items()))


def module_path(root: Path, folder: str) -> Optional[Path]:
    """Where the files of a module folder are below `root`. None when they are not there.

    Nothing outside `root` is read. A comparison of two commits puts the folders that lie
    above the analyzed one, such as `../modules/web`, below `ABOVE`.
    """
    path = root / stored_path(folder)
    here = path
    while here != root:
        if here.is_symlink():
            return None
        here = here.parent
    return path if path.is_dir() else None


def expand(documents: list[Document], load: Load) -> tuple[list[Document], dict[str, str], list[Diagnostic], set[str]]:
    """The documents with local modules put in place, `{alias: real address}`, what was not read, and the folders of that."""
    if not any(document.get("module") for _, document in documents):
        return documents, {}, [], set()
    reasons: dict[tuple[str, ...], str] = {}
    root = _Module(".", (), documents)
    calls = [0]
    _find(root, load, reasons, calls)
    attempts = 0
    while root.children or root.instances:
        attempts += 1
        try:
            writer = _Writer(root)
            flat = writer.documents()
            return flat, writer.aliases, *_not_read(root, reasons)
        except _NotExact as error:
            # Leave out the one call that does not work, or all of them when it is not known which.
            path = error.args[1] if len(error.args) > 1 and attempts < MAX_ATTEMPTS else ()
            owner = root
            for name in path[:-1]:
                owner = owner.children[name]
            if path:
                name = path[-1].partition("[")[0]
                for step in owner.instances.pop(name, [name]):
                    owner.children.pop(step, None)
                path = (*path[:-1], name)
                reasons[path] = error.args[0]
            else:
                reasons.update({(name,): error.args[0] for name in root.children.keys() | root.instances.keys() if "[" not in name})
                root.children.clear()
                root.instances.clear()
    return documents, {}, *_not_read(root, reasons)


def with_locals(documents: list[Document]) -> list[Document]:
    """The resources, data sources and providers with each `local.name` replaced by its value.

    That is what Terraform does, and nothing outside the files can change a local. The other
    blocks are left out. When locals depend on one another in a circle, nothing is replaced.
    """
    values: dict[str, Any] = {}
    twice: set[str] = set()
    for _, document in documents:
        for block in document.get("locals", []):
            for name, value in block.items():
                if not name.startswith("__"):
                    twice.update({_unquote(name)} & values.keys())
                    values[_unquote(name)] = value
    writer = _Writer(_Module(".", (), documents, locals={name: value for name, value in values.items() if name not in twice}))
    try:
        return [(file, {section: [writer.value(writer.root, block) for block in blocks]
                        for section, blocks in document.items() if section in (*_RESOURCE_SECTIONS, "provider") and isinstance(blocks, list)})
                for file, document in documents] if values else documents
    except _NotExact:
        return documents


_INDEX = re.compile(r'\[(\d+|"(?:[^"\\]|\\.)*")\]')
_DEPENDENCY = re.compile(r"\$\{\s*module\s*\.\s*([A-Za-z_][\w-]*)\s*(\[[^\]]*\])?\s*\}")
_ITERATOR = re.compile(r"\$\{\s*(each\.key|each\.value(?:\.[\w-]+)?|count\.index)\s*\}")


def _literal_key(raw: str) -> str:
    if _NAME.fullmatch(raw):
        return raw
    if raw.startswith('"') and "${" not in raw and "%{" not in raw:
        try:
            key = json.loads(raw)
            key.encode()
            if "${" not in key and "%{" not in key:
                return key
        except ValueError:
            pass
    raise _NotExact("its for_each keys are not literal strings")


def _instances(module: _Module, body: dict) -> dict[str, dict]:
    """Index suffix and iterator bindings. Only one literal local may intervene."""
    reason = "it uses count or for_each whose instances are not known"
    limit = f"it has more than {MAX_INSTANCES} instances"
    value: Any = body.get("count", body.get("for_each"))
    if isinstance(value, str) and (local := re.fullmatch(r"\$\{local\.([\w-]+)\}", value)):
        values = [item for _, key, item in _entries(module.documents, "locals") if key == local[1]]
        if len(values) != 1:
            raise _NotExact(reason)
        value = values[0]
    if "count" in body:
        if "for_each" in body or type(value) not in (int, float) or not 0 <= value or value % 1:
            raise _NotExact(reason)
        if value > MAX_INSTANCES:
            raise _NotExact(limit)
        return {f"[{i}]": {"count.index": i} for i in range(int(value))}
    items = {}
    if isinstance(value, str) and (match := re.fullmatch(r"\$\{toset\((\[.*\])\)\}", value, re.S)):
        try:
            keys = json.loads(match[1])
        except (ValueError, RecursionError):
            raise _NotExact(reason) from None
        for key in keys:
            if not isinstance(key, str):
                raise _NotExact(reason)
            raw = json.dumps(key, ensure_ascii=False)
            items[_literal_key(raw)] = raw
    elif isinstance(value, dict):
        for raw, item in value.items():
            key = _literal_key(raw)
            if key in items or "${" in str(item) or "%{" in str(item):
                raise _NotExact(reason)
            items[key] = item
    else:
        raise _NotExact(reason)
    if len(items) > MAX_INSTANCES:
        raise _NotExact(limit)
    result = {}
    for key, item in items.items():
        quoted = json.dumps(key, ensure_ascii=False)
        bindings = {"each.key": quoted, "each.value": item}
        if isinstance(item, dict):
            for field_name, field_value in item.items():
                label = "each.value." + _literal_key(field_name)
                if label in bindings:
                    raise _NotExact(reason)
                bindings[label] = field_value
        result[f"[{quoted}]"] = bindings
    return result


def _find(module: _Module, load: Load, reasons: dict[tuple[str, ...], str], calls: list[int]) -> None:
    """Attach the folders that `module` calls, and theirs."""
    names: set[str] = set()
    for _, name, body in _entries(module.documents, "module"):
        path = (*module.path, name)
        if name in names or not isinstance(body, dict):
            for step in module.instances.pop(name, [name]):
                module.children.pop(step, None)
            reasons[path] = "it is defined more than once"
            continue
        names.add(name)
        instances = None
        if ("count" in body or "for_each" in body) and local_folder(body.get("source"), module.folder):
            try:
                instances = _instances(module, body)
            except _NotExact as error:
                reasons[path] = error.args[0]
                continue
            calls[0] += max(0, len(instances) - 1)
        child = _child(module, name, body, load, calls)
        if isinstance(child, str):
            reasons[path] = child
            continue
        if instances is None:
            module.children[name] = child
            _find(child, load, reasons, calls)
            continue
        if any(document.get("module") for _, document in child.documents):
            reasons[path] = "a repeated module contains another module call"
            continue
        module.instances[name] = [name + suffix for suffix in instances]
        for suffix, bindings in instances.items():
            step = name + suffix
            module.children[step] = replace(child, path=(*module.path, step), bindings=bindings)


def _child(module: _Module, name: str, body: dict, load: Load, calls: list[int]) -> "_Module | str":
    folder = local_folder(body.get("source"), module.folder)
    if folder is None:
        return "it is a remote module, which only a Terraform plan JSON shows"
    above: Optional[_Module] = module
    while above is not None:
        if above.folder == folder:
            return "it calls itself"
        above = above.parent
    calls[0] += 1
    if calls[0] > MAX_MODULE_CALLS or len(module.path) >= MAX_DEPTH // 4:
        return "there are too many module calls"
    documents = load(folder)
    if isinstance(documents, str):
        return documents
    if any(_OVERRIDE.search(posixpath.basename(file)) for file, _ in documents):
        return "it has an override file"
    child = _Module(folder, (*module.path, name), documents, module,
                    call={key: value for key, value in body.items() if key in _CALL_SETTINGS},
                    inputs={key: value for key, value in body.items()
                            if key not in _CALL_SETTINGS and not key.startswith("__")})
    for section, found in (("variable", child.variables), ("output", child.outputs)):
        for _, key, block in _entries(documents, section):
            if key in found or not isinstance(block, dict):
                return f"its {section} {key} is defined more than once"
            found[key] = block   # type: ignore[index]
    if unknown := sorted(child.inputs.keys() - child.variables.keys()):
        return f"it has no variable {unknown[0]}"
    for key, block in child.variables.items():
        if key not in child.inputs and "default" not in block:
            return f"its variable {key} is not set"
    return child


def _not_read(root: _Module, reasons: dict[tuple[str, ...], str]) -> tuple[list[Diagnostic], set[str]]:
    files: dict[tuple[str, ...], str] = {}
    folders: set[str] = set()
    pending = [root]
    while pending:
        module = pending.pop()
        for file, name, body in _entries(module.documents, "module"):
            files[(*module.path, name)] = file
            folder = local_folder(body.get("source"), module.folder) if isinstance(body, dict) else None
            if folder and (*module.path, name) in reasons:
                folders.add(folder)
        pending.extend(module.children.values())
    return [Diagnostic(NOT_READ, f"The content of {'.'.join(f'module.{name}' for name in path)} was not read: {reason}.",
                       source_file=files[path])
            for path, reason in sorted(reasons.items()) if path in files], folders


_CONTENT = re.compile(r"The content of (module\.\S+) was not read: (.+)\.")


def modules_not_read(diagnostics: Iterable[Diagnostic]) -> dict[str, str]:
    """`{module.x: why}` of the local modules that `expand` could not put in place."""
    found = (_CONTENT.fullmatch(d.message) for d in diagnostics if d.code == NOT_READ)
    return {match[1]: match[2] for match in found if match}


def inside(address: str, modules: Iterable[str]) -> Optional[str]:
    """The module of these that holds the address, such as `module.x` for `module.x["a"].aws_vpc.v`."""
    return next((module for module in modules if address.startswith(module) and address[len(module):][:1] in (".", "[", " ")), None)


class _Writer:
    """Writes the modules below `root` as documents of one folder."""

    def __init__(self, root: _Module):
        self.root = root
        self.aliases: dict[str, str] = {}
        self._names: dict[str, str] = {}
        self._values: dict[tuple[tuple[str, ...], str, str], Any] = {}
        self._open: list[tuple[tuple[str, ...], str, str]] = []
        self._locals: dict[str, Any] = {}
        self._written = 0
        self._sizes: dict[str, int] = {}
        # Names of the root folder, which an alias must not repeat.
        self._taken = {f"{_unquote(kind)}.{_unquote(name)}" for _, document in root.documents
                       for block in document.get("resource", []) for kind, bodies in block.items()
                       if isinstance(bodies, dict) for name in bodies}

    def documents(self) -> list[Document]:
        found: list[Document] = []
        pending = [self.root]
        resources = 0
        while pending:
            module = pending.pop(0)
            if module.path:
                if module.folder not in self._sizes:
                    self._sizes[module.folder] = len(json.dumps(module.documents, default=str))
                self._count(self._sizes[module.folder])
            resources += sum(len(bodies) for _, document in module.documents for block in document.get("resource", [])
                             for bodies in block.values() if isinstance(bodies, dict))
            if module.path and resources > MAX_RESOURCES:
                raise _NotExact("the project has too many resources when its modules are put together")
            found.extend((file, self._document(module, document)) for file, document in module.documents)
            pending.extend(child for _, child in sorted(module.children.items()))
        if self._locals:
            found.append(("", {"locals": [{f'"{name}"': value for name, value in self._locals.items()}]}))
        return found

    def _count(self, size: int) -> None:
        self._written += size
        if self._written > MAX_INPUT_BYTES:
            raise _NotExact("the modules are too large when they are put together")

    # --- blocks ---------------------------------------------------------

    def _document(self, module: _Module, document: dict) -> dict:
        written: dict[str, Any] = {}
        for section, blocks in document.items():
            if not isinstance(blocks, list) or section.startswith("__"):   # comments
                written[section] = blocks
            elif section in _RESOURCE_SECTIONS:
                written[section] = [self._labelled(module, section, block) for block in blocks]
            elif section == "locals":
                written[section] = [{self._name(module, "local", name): self.value(module, body)
                                     if not name.startswith("__") else body for name, body in block.items()} for block in blocks]
            elif section == "module":
                self._calls(module, blocks, written)
            elif section == "moved":
                written[section] = [{key: self._moved(module, value) for key, value in block.items()} for block in blocks]
            elif section in ("import", "removed"):   # they hold addresses, not values
                written[f"{'module_' if module.path else ''}{section}"] = blocks
            elif section == "variable":
                if not module.path:
                    written[section] = blocks
                for block in blocks if module.path else ():
                    # Their values are in place. What is left is a trace, so that a change to them counts as one.
                    for name, body in block.items():
                        digest = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
                        self._locals[self._flat(module, "local", f"variable.{_unquote(name)}")] = f'"{digest}"'
            elif section == "provider" and module.path:
                written[section] = [{kind: {**self.value(module, body), "alias": f'"{self._own_provider(module, _provider_name(kind, body))}"'}
                                     if isinstance(body, dict) else body for kind, body in block.items()} for block in blocks]
            elif module.path:
                # Settings, outputs and checks of a module: a change to them stays visible.
                written[f"module_{section}"] = [
                    {"of": module.address(""), section: self.value(module, block)} for block in blocks]
            else:
                written[section] = [self.value(module, block) for block in blocks]
        return written

    def _labelled(self, module: _Module, section: str, block: dict) -> dict:
        prefix = "data." if section == "data" else ""
        result: dict = {}
        for raw_type, bodies in block.items():
            if not isinstance(bodies, dict):
                result[raw_type] = bodies
                continue
            result[raw_type] = {
                name if name.startswith("__") else self._name(module, prefix + _unquote(raw_type), name):
                    self._body(module, body, _unquote(raw_type)) for name, body in bodies.items()}
        return result

    def _body(self, module: _Module, body: Any, kind: str) -> Any:
        written = self.value(module, body)
        if isinstance(written, dict) and module.path:
            usual = kind.split("_")[0]
            provider = self._provider(module, _reference(written.get("provider", usual)))
            if "provider" in written or provider != usual and kind != "aws_iam_policy_document":   # it calls no account
                written["provider"] = "${" + provider + "}"
            above: list = []
            inner: Optional[_Module] = module
            while inner is not None and inner.parent is not None:
                above += self._depends(inner.parent, inner.call.get("depends_on"))
                inner = inner.parent
            if above:
                own = written.get("depends_on")
                written["depends_on"] = [*(own if isinstance(own, list) else []), *above]
        return written

    def _provider(self, module: _Module, name: str) -> str:
        """The provider of the root folder, or of a module that has its own, that `module` calls `name`."""
        if module.parent is None:
            return name
        if any(_provider_name(kind, body) == name for _, kind, body in _entries(module.documents, "provider")):
            return f"{name.split('.')[0]}.{self._own_provider(module, name)}"
        given = module.call.get("providers")
        for inner, outer in given.items() if isinstance(given, dict) else ():
            if _reference(inner) == name:
                return self._provider(module.parent, _reference(outer))
        if "." in name:
            raise _NotExact(f"its provider {name} is not set", module.path)
        return self._provider(module.parent, name)

    def _own_provider(self, module: _Module, name: str) -> str:
        address = module.address(f"provider.{name}")
        if address not in self._names:
            short = alias(address, name.split(".")[0], self._taken)
            self.aliases[short] = address
            self._names[address] = short.rpartition(".")[2]
        return self._names[address]

    def _calls(self, module: _Module, blocks: list, written: dict) -> None:
        for block in blocks:
            for name, body in block.items():
                if name.startswith("__"):
                    continue
                if _unquote(name) not in module.children and _unquote(name) not in module.instances:
                    written.setdefault("module", []).append(
                        {self._name(module, "module", name): self.value(module, body)})
                    continue
                # Record the collection once, even when it has no instances.
                call = {key: body[key] for key in _CALL_SETTINGS if key in body}
                written.setdefault("module_call", []).append(
                    {"of": module.address(f"module.{_unquote(name)}."), "call": self.value(module, call)})

    def _moved(self, module: _Module, value: Any) -> Any:
        inner = value[2:-1] if isinstance(value, str) and value.startswith("${") else ""
        return "${" + module.address(inner) + "}" if inner and module.path else value

    def _name(self, module: _Module, kind: str, raw: str) -> str:
        return raw if not module.path or raw.startswith("__") else f'"{self._flat(module, kind, _unquote(raw))}"'

    def _flat(self, module: _Module, kind: str, name: str) -> str:
        """The name in the root folder of something in a module."""
        if not module.path:
            return name
        address = module.address(f"{kind}.{name}")
        if address not in self._names:
            if module.bindings:
                self._count(len(address))
            short = alias(address, kind, self._taken)
            self.aliases[short] = address
            self._names[address] = short.rpartition(".")[2]
        return self._names[address]

    # --- expressions ----------------------------------------------------

    def value(self, module: _Module, value: Any, depth: int = 0) -> Any:
        """`value`, written in `module`, as it reads in the root folder."""
        if depth > MAX_DEPTH:
            raise _NotExact("its expressions are nested too deeply")
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                new_key = self._text(module, key, depth) if isinstance(key, str) and "${" in key else key
                if key == "depends_on":
                    result[key] = self._depends(module, item)
                    continue
                new = self.value(module, item, depth + 1)
                if new is None and item is not None and value.get("__is_block__"):
                    continue   # an argument that is null is one that is not set
                result[new_key] = new
            return result
        if isinstance(value, list):
            return [self.value(module, item, depth + 1) for item in value]
        if not isinstance(value, str):
            return value
        whole = self._whole(module, value, depth)
        return self._text(module, value, depth) if whole is _MISSING else whole

    def _depends(self, module: _Module, value: Any) -> list:
        """A dependency on a module is one on everything in it."""
        result: list = []
        for item in value if isinstance(value, list) else []:
            found = _DEPENDENCY.fullmatch(item) if isinstance(item, str) else None
            if found and found[1] in module.instances and not found[2]:
                pending = [module.children[step] for step in module.instances[found[1]]]
            else:
                child = self._instance(module, found[1], found[2] or "", 0)[0] if found else None
                if child is None or found and found[2] and found[1] not in module.instances:
                    result.append(self.value(module, item))
                    continue
                pending = [child]
            while pending:
                inner = pending.pop()
                pending.extend(inner.children.values())
                names = [f"${{{_unquote(kind)}.{self._flat(inner, _unquote(kind), _unquote(name))}}}"
                         for _, document in inner.documents for block in document.get("resource", [])
                         for kind, bodies in block.items() if isinstance(bodies, dict)
                         for name in bodies if not name.startswith("__")]
                self._count(sum(map(len, names)))
                result += names
        return result

    def _whole(self, module: _Module, text: str, depth: int) -> Any:
        """The value behind an expression that is nothing but one input or output."""
        if not (text.startswith("${") and text.endswith("}")):
            return _MISSING
        inner = text[2:-1].strip()
        found = self._source(module, inner, 0, depth)
        if found is None or found[1] != len(inner):
            return _MISSING
        value, _, rest = found
        return _step_into(value, rest) if rest else value

    def _instance(self, module: _Module, name: str, text: str, end: int) -> tuple[Optional[_Module], int]:
        if name not in module.instances:
            return module.children.get(name), end
        index = _INDEX.match(text, end)
        if index:
            raw = index[1]
            if raw.startswith('"'):
                try:
                    raw = json.dumps(_literal_key(raw), ensure_ascii=False)
                except _NotExact as error:
                    raise _NotExact("its instance key is not literal", (*module.path, name)) from error
            child = module.children.get(f"{name}[{raw}]")
            if child:
                return child, index.end()
        raise _NotExact("the module is used as a whole or its instance is unknown", (*module.path, name))

    def _source(self, module: _Module, text: str, start: int, depth: int) -> Optional[tuple[Any, int, str]]:
        """The value of the input or output that `text` names at `start`, where the name ends, and what follows it."""
        name = _NAME.match(text, start)
        if name is None or name[0] not in ("var", "module", "local") or name[0] == "var" and not module.path:
            return None
        first = _ATTRIBUTE.match(text, name.end())
        if first is None:
            return None
        end = first.end()
        if name[0] == "local":
            if first[1] not in module.locals:
                return None
            value = self._remember(module, "local", first[1], lambda: self.value(module, module.locals[first[1]], depth + 1))
        elif name[0] == "var":
            value = self._input(module, first[1], depth)
        else:
            child, end = self._instance(module, first[1], text, end)
            if child is None:
                return None
            output = _ATTRIBUTE.match(text, end)
            if output is None or output[1] not in child.outputs:
                raise _NotExact("the module is used as a whole, or an output of it is not found", child.path)
            end = output.end()
            value = self._output(child, output[1], depth)
        after = end
        while step := _STEP.match(text, after):
            after = step.end()
        return value, after, text[end:after]

    def _bind(self, value: Any, bindings: dict) -> Any:
        """Replace only whole iterator references and plain string interpolations in call inputs."""
        if isinstance(value, list):
            return [self._bind(item, bindings) for item in value]
        if isinstance(value, dict):
            return {key: self._bind(item, bindings) for key, item in value.items()}
        if not isinstance(value, str):
            return value
        if match := _ITERATOR.fullmatch(value):
            item = bindings.get(match[1], value)
            self._count(len(json.dumps(item, default=str)))
            return item
        if not value.startswith('"') or value.startswith('"<<') or "%{" in value or "$${" in value:
            return value
        parts: list[str] = []
        position = 0
        while (start := _next(value, position)) >= 0:
            match = _ITERATOR.match(value, start)
            if not match or not isinstance(item := bindings.get(match[1]), (str, int, float)):
                return value
            words = _unquote(item) if isinstance(item, str) else str(item).lower()
            self._count(len(words))
            parts.extend((value[position:start], words))
            position = match.end()
        result = "".join(parts) + value[position:]
        return value if "${" in result or "%{" in result else result

    def _input(self, module: _Module, name: str, depth: int) -> Any:
        block = module.variables.get(name)
        if block is None:
            raise _NotExact(f"it has no variable {name}", module.path)
        assert module.parent is not None
        given = name in module.inputs

        def read() -> Any:
            value = block.get("default")
            if given:
                raw = module.inputs[name]
                if module.bindings:
                    raw = self._bind(raw, module.bindings)
                value = self.value(module.parent, raw, depth + 1)   # type: ignore[arg-type]
            if value is None and block.get("nullable") is False:
                value = block.get("default")
            return value
        kind = block.get("type")
        return self._remember(module, "var", name, read, kind if _CHANGES_VALUE.search(str(kind)) else None)

    def _output(self, module: _Module, name: str, depth: int) -> Any:
        return self._remember(module, "output", name, lambda: self.value(module, module.outputs[name].get("value"), depth + 1))

    def _remember(self, module: _Module, kind: str, name: str, read: Callable[[], Any], converted: Any = None) -> Any:
        key = (module.path, kind, name)
        if key not in self._values:
            if key in self._open:
                raise _NotExact("its inputs and outputs depend on one another", module.path)
            self._open.append(key)
            value = read()
            self._open.pop()
            self._values[key] = value if converted is None or value is None else self._as_local(
                module, kind, name, {CONVERTED: converted, "value": value})   # its parts are not known exactly
        value = self._values[key]
        if isinstance(value, (str, list, dict)):
            self._count(len(value) if isinstance(value, str) else len(json.dumps(value, default=str)))
        return value

    def _as_local(self, module: _Module, kind: str, name: str, value: Any) -> str:
        """A value that is not put in place, only named."""
        flat = self._flat(module, kind, name)
        self._locals[flat] = value
        self.aliases[f"local.{flat}"] = module.address(f"{kind}.{name}")
        return f"${{local.{flat}}}"

    def _text(self, module: _Module, text: str, depth: int) -> str:
        if text.startswith('"') and text.endswith('"') and len(text) > 1:
            quoted = not text.startswith('"<<')
            return f'"{self._template(module, text[1:-1], depth, quoted=quoted)}"'
        if text.startswith("${") and text.endswith("}"):
            return "${" + self._code(module, text[2:-1], depth) + "}"
        return self._template(module, text, depth, quoted=False)

    def _template(self, module: _Module, text: str, depth: int, quoted: bool = True) -> str:
        """Text in quotes or a heredoc: only what stands in `${}` and `%{}` is an expression."""
        parts, position = [], 0
        while (start := _next(text, position)) >= 0:
            end = _closing(text, start + 2)
            inner = text[start + 2:end]
            parts.append(text[position:start])
            position = end + 1
            plain = self._whole(module, "${" + inner + "}", depth) if text[start] == "$" else _MISSING
            words = None
            if isinstance(plain, bool):
                words = str(plain).lower()
            elif isinstance(plain, (int, float)):
                words = str(plain)
            elif isinstance(plain, str) and plain.startswith('"') and not plain.startswith('"<<'):
                words = plain[1:-1]
            if words is not None and not quoted and _UNSAFE_TEXT.search(words):
                words = None
            if words is not None and "\n" not in words and "%{" not in words and not (
                    words.startswith("{") and "".join(parts[-3:]).endswith(("$", "%"))):
                parts.append(words)   # text in a text is one text, also when it holds `${}` itself
            else:
                parts.append(text[start:start + 2] + self._code(module, inner, depth + 1) + "}")
        return "".join(parts) + text[position:]

    def _code(self, module: _Module, text: str, depth: int) -> str:
        """An expression with its names replaced. Text in quotes inside it is a template again."""
        if depth > MAX_DEPTH:
            raise _NotExact("its expressions are nested too deeply")
        parts: list[str] = []
        position = 0
        while position < len(text):
            char = text[position]
            heredoc = _HEREDOC.match(text, position)
            if char == '"':
                end = _end_of_string(text, position + 1)
                parts.append(f'"{self._template(module, text[position + 1:end], depth + 1)}"')
                position = end + 1
            elif heredoc:
                close = re.compile(rf"^[ \t]*{re.escape(heredoc[1])}\b", re.MULTILINE).search(text, heredoc.end())
                end = close.end() if close else len(text)
                parts.append(heredoc[0] + self._template(module, text[heredoc.end():end], depth + 1, quoted=False))
                position = end
            elif name := _NAME.match(text, position):
                new, position = self._reference(module, text, name, "".join(parts[-1:]), depth)
                parts.append(new)
            elif char.isdigit():   # a number such as 1e5 holds no name
                end = position + len(re.match(r"[\w.]+", text[position:])[0])   # type: ignore[index]
                parts.append(text[position:end])
                position = end
            else:
                parts.append(char)
                position += 1
        return "".join(parts)

    def _reference(self, module: _Module, text: str, name: re.Match, before: str, depth: int) -> tuple[str, int]:
        first = _ATTRIBUTE.match(text, name.end())
        if before.rstrip().endswith(".") or first is None or _CALL.match(text, name.end()):
            return name[0], name.end()   # an attribute of something else, a key, a keyword or a function
        found = self._source(module, text, name.start(), depth)
        if found is not None:
            value, end, rest = found
            inside = _step_into(value, rest) if rest else value
            written = _written(inside)
            if written is None and name[0] == "local":
                return text[name.start():end], end
            if written is None:
                kind = "var" if name[0] == "var" else "output"
                owner, label = module, first[1]
                if kind == "output":
                    child, start = self._instance(module, first[1], text, first.end())
                    assert child is not None
                    owner, label = child, _ATTRIBUTE.match(text, start)[1]   # type: ignore[index]
                written = f"local.{self._as_local(owner, kind, label, value)[8:-1]}{rest}"
            self._count(len(written))
            return written, end
        if not module.path:
            return text[name.start():first.end()], first.end()
        if name[0] in ("local", "module"):
            return f"{name[0]}.{self._flat(module, name[0], first[1])}", first.end()
        if name[0] == "data":
            second = _ATTRIBUTE.match(text, first.end())
            if second is None:
                raise _NotExact("a data source in it is used in a way that is not known", module.path)
            return f"data.{first[1]}.{self._flat(module, f'data.{first[1]}', second[1])}", second.end()
        # Another name with a dot is a loop variable, such as `for sg_rule in` or the name of a dynamic block.
        if (name[0], first[1]) in module.resources or name[0].startswith("aws_") and first[1] not in ("key", "value"):
            return f"{name[0]}.{self._flat(module, name[0], first[1])}", first.end()
        return text[name.start():first.end()], first.end()


def _step_into(value: Any, rest: str) -> Any:
    """`value` followed by `.name` and `[0]`, as far as it is written out."""
    position = 0
    while position < len(rest):
        step = _STEP.match(rest, position)
        assert step is not None
        key = step[1] if step[1] is not None else step[3]
        if isinstance(value, dict) and key is not None:
            same = [item for name, item in value.items() if _unquote(name) == key]
            if len(same) != 1 or any("${" in name for name in value):
                break
            value = same[0]
        elif isinstance(value, list) and step[2] is not None and len(step[2]) < 20 and int(step[2]) < len(value):
            value = value[int(step[2])]
        else:
            break
        position = step.end()
    if position == len(rest):
        return value
    written = _written(value)
    if written is None:
        return _MISSING
    return "${" + written + rest[position:] + "}"


def _written(value: Any) -> Optional[str]:
    """A value as it is written inside an expression. None for one that cannot stand there."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        if value.startswith("${") and value.endswith("}"):
            inner = value[2:-1].strip()
            return inner if _PLAIN_PATH.fullmatch(inner) else f"({inner})"
        return value if value.startswith('"') and value.endswith('"') and not value.startswith('"<<') else None
    if isinstance(value, list):
        items = [_written(item) for item in value]
        return None if None in items else f"[{', '.join(items)}]"   # type: ignore[arg-type]
    if isinstance(value, dict):
        pairs = []
        for key, item in value.items():
            if key.startswith("__"):
                continue
            text = _written(item)
            if text is None:
                return None
            pairs.append(f"{key[2:-1] if key.startswith('${') else key} = {text}")
        return "{" + ", ".join(pairs) + "}"
    return None


def _next(text: str, position: int) -> int:
    """Where the next `${` or `%{` starts that is not written as `$${` or `%%{`."""
    while position < len(text):
        if text[position:position + 3] in ("$${", "%%{"):
            position += 3
        elif text[position:position + 2] in ("${", "%{"):
            return position
        else:
            position += 1
    return -1


def _closing(text: str, position: int) -> int:
    """The `}` that ends an expression that starts at `position`."""
    depth = 0
    while position < len(text):
        char = text[position]
        if char == '"':
            position = _end_of_string(text, position + 1)
        elif char == "{":
            depth += 1
        elif char == "}":
            if not depth:
                return position
            depth -= 1
        position += 1
    raise _NotExact("an expression in it could not be read")


def _end_of_string(text: str, position: int) -> int:
    while position < len(text):
        if text[position] == "\\":
            position += 2
        elif text[position] == '"':
            return position
        elif text[position:position + 3] in ("$${", "%%{"):
            position += 3
        elif text[position:position + 2] in ("${", "%{"):
            position = _closing(text, position + 2) + 1
        else:
            position += 1
    raise _NotExact("an expression in it could not be read")
