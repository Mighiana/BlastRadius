"""Values that `.tfvars` files beside the configuration give to variables.

Terraform loads some of these files by itself, so their values are used like defaults. Which other file
applies depends on the command line: those are only compared, and kept as hashes because they can hold secrets.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from pathlib import Path
from typing import Any, Collection, Iterable, Mapping, Optional

import hcl2

from blastradius.parser.blocks import names_a_file
from blastradius.parser.limits import MAX_FILES, MAX_INPUT_BYTES, InputLimitError, check_structure, check_text_depth
from blastradius.parser.provider_tags import marks_data
from blastradius.parser.values import unique_object

SUFFIXES = (".tfvars", ".tfvars.json")
_PARSER_KEYS = ("__comments__", "__inline_comments__", "__is_block__", "__start_line__", "__end_line__")   # not from the file
NAMES_A_FILE = "file "   # before the hash of a value such as "./policy.json", whose content is not seen
MARKS_DATA = "marks "   # before the hash of a map with a key that can mark data as sensitive
ANY_VARIABLE = "*"   # a file that cannot be read as variables may set any of them
_SKIPPED_FOLDERS = (".git", ".terraform", ".terragrunt-cache", "node_modules")   # nobody keeps their own values there
# What a file mentions that runs Terraform or gives it values, such as a workflow or a script.
# Written so that Python and `git grep -E` read it in the same way.
TERRAFORM = (".tf", ".tf.json")
# What `gives_values` looks for, for `git grep -E`: a relative path in quotes, the name of a `.tf` file, what
# `_UNSURE` finds, and a `source` that is not a plain text.
LOCAL_SOURCE = (r'"\.\.?(\\?/|")|\.tf([^[:alnum:]_]|$)|file[a-z0-9]*[[:space:]]*[(#/]|\\u|source"?[[:space:]]*=[[:space:]]*[^"[:space:]]'
                r'|(data|resource)[[:space:]]+"?(external|[a-z0-9_]+_file)|"(external|[a-z0-9_]+_file)"[[:space:]]*[:"]')
# Space, brackets and comments. The limit keeps the search fast in a text with many `/*`.
_GAP = r"(?:[\s(]|/\*(?:(?!\*/).){0,500}\*/|(?:#|//)[^\n]*\n)*+"
_LOCAL_SOURCE = re.compile(rf'\bsource"?{_GAP}[=:]{_GAP}"(\.{{1,2}}(?:/[^"]*)?)"', re.DOTALL)
# With one of these, a Terraform file can be read as a text: the name of a `.tf` file, a function that reads or lists
# files, and a data source or a resource that does, such as `archive_file`. Only `file("policy.json")`, a name written in full, is another file.
_READERS = rf'\b(?:data|resource)\b{_GAP}"?(?:external|\w+_file)\b'
_UNSURE = re.compile(
    r'"[^"\n]*\.tf(?!\w)|\bfileset\s*[(#/]|\btemplatefile\s*[(#/]|'
    r'\bfile(?:base64\w*|exists|md5|sha\w+)?\s*(?:[#/]|\((?!\s*"(?:\$\{\s*path\.\w+\s*\}/)?[^"$%\\\n]*\.\w+"\s*\)))|'
    + _READERS + r'|"(?:external|\w+_file)"\s*:')
_READS_A_NAME = re.compile(r'\bfile(?:base64\w*|exists|md5|sha\w+)?\s*\(')
_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\/")   # `"..\/app"` is `"../app"`
# What Git keeps of a link to a Terraform file: only the path.
_A_LINK = re.compile(r'[^"{}=\n]+\.tf(?:\.json)?\n?')
# These choose how Terraform runs, and do not have to mention it.
_RUNS_TERRAFORM = frozenset({"atlantis.yaml", "atlantis.yml", ".terraform-version", ".opentofu-version", ".terraformrc", "terraform.rc", ".tofurc"})
_DATA = (".yaml", ".yml", ".json", ".toml")
# A limit, because the search takes minutes in a large file that is one line.
MENTIONS_VALUES = "TF_VAR_|TF_CLI_ARGS|TF_WORKSPACE|tfvars|terraform|terragrunt|tofu|-var|init.{0,200}-upgrade"


# Files with one fixed meaning for Git, GitHub or a checking tool. They often mention Terraform and never give it a value.
# No YAML or JSON file: Terragrunt can read its inputs from any of them.
_NEVER_VALUES = frozenset((
    "codeowners", ".gitignore", ".gitattributes", ".dockerignore", ".editorconfig", ".secrets.baseline", ".trivyignore", ".tflint.hcl",
))


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def _digest(value: Any) -> str:
    return (NAMES_A_FILE if names_a_file(value) else "") + (MARKS_DATA if _marks(value) else "") + _hash(value)


def _marks(value: Any) -> bool:
    if isinstance(value, dict):
        return any(marks_data(str(key).strip('"')) or _marks(item) for key, item in value.items())
    return isinstance(value, list) and any(map(_marks, value))


def skipped_folder(name: str) -> bool:
    return name in _SKIPPED_FOLDERS


def may_set_values(path: str) -> Optional[bool]:
    """Whether a file anywhere in the repository can give variables their values; None when its content decides."""
    name = path.rsplit("/", 1)[-1].lower()
    if name in _NEVER_VALUES:
        return False
    if name in _RUNS_TERRAFORM or name.endswith((*SUFFIXES, ".env", ".vars")) or name.startswith(".env") or name.endswith(".hcl") and name != ".terraform.lock.hcl":
        return True
    return False if name.endswith((".md", ".terraform.lock.hcl")) else None


def read_by_terragrunt(changed: Iterable[str], everything: Iterable[str]) -> bool:
    """Whether a changed data file can be the inputs of a Terragrunt configuration, which often reads them from YAML."""
    return (any(path.lower().endswith(_DATA) for path in changed)
            and any(path.rsplit("/", 1)[-1] in ("terragrunt.hcl", "root.hcl") for path in everything))


# A `source` that is not a plain text: with an escape, a variable or as `<<TEXT`. Nobody here knows which folder it is.
_UNKNOWN_SOURCE = re.compile(rf'\bsource"?{_GAP}(?:/\*|={_GAP}(?!\[|"[^"\\$%\n]*"))', re.DOTALL)
_A_MODULE = re.compile(r"\bmodule\b")


def reads_files(text: str) -> bool:
    """Whether this Terraform text has a data source or a resource that reads files, such as `archive_file`."""
    return bool(re.search(_READERS, text, re.DOTALL))


def all_modules_read(files: Mapping[str, str]) -> bool:
    """Whether each folder that these Terraform files call as a local module is among them; a module can be too large to read.

    `files` holds the texts by their path in the repository. Both sides of a change are asked: then a changed `.tf` file in
    another folder is not a part of what was analyzed.
    """
    folders = {posixpath.dirname(path) or "." for path in files}
    return not any(_A_MODULE.search(text) and _UNKNOWN_SOURCE.search(text) for text in files.values()) and all(
        posixpath.normpath(posixpath.join(posixpath.dirname(path), source)) in folders
        for path, text in files.items() for source in _LOCAL_SOURCE.findall(text))


def gives_values(sides: Iterable[Mapping[str, str]], directory: str, changed: Iterable[str], links: Collection[str] = (),
                 same: Collection[str] = ()) -> str:
    """The first of the `changed` Terraform files that can give `directory` other values, or "".

    A folder that calls `directory` as a module chooses its variables. It can take them from its own
    callers and from the results of the modules that it calls. Every changed file counts when these files are not
    plain: when they can read a Terraform file as a text, or when a `source` or a link was not followed.
    `sides` holds the text of the Terraform files outside `directory` by their path, before and after the change; for
    a link, the path that it leads to. `links` holds the paths of all links in the repository, and `same` the changed files
    whose code is the same: only their text differs.
    """
    def inside_a_link(folder: str) -> bool:
        steps = folder.split("/")
        return any("/".join(steps[:n]) in links for n in range(1, len(steps) + 1))

    # A name such as `"policy.json"` can belong to a link. Links to documents are common, and nobody reads values from those.
    other_links = any(not link.endswith((*TERRAFORM, ".md")) for link in links)
    documents = any(link.endswith(".md") for link in links)

    def unsure(text: str) -> bool:
        return bool(_UNSURE.search(text) or _A_MODULE.search(text) and _UNKNOWN_SOURCE.search(text)
                    or (other_links or documents and '.md"' in text) and _READS_A_NAME.search(text))

    changed = list(changed)
    givers: set[str] = set()
    linked: set[str] = set()
    for side in sides:
        texts, followed = dict[str, str](), dict[str, set[str]]()
        side = {path: _ESCAPE.sub(lambda found: chr(int(found[1], 16)) if found[1] else "/", text) for path, text in side.items()}
        for path, text in side.items():
            seen = [path]
            while len(seen) < 9 and _A_LINK.fullmatch(text):   # Terraform reads the other file as a part of this folder
                seen.append(posixpath.normpath(posixpath.join(posixpath.dirname(seen[-1]), text.strip())))
                text = side.get(seen[-1], "")
            if _A_LINK.fullmatch(text) or seen[-1] in links:   # too many links, or one to something else
                return min(changed, default="")
            if any(inside_a_link(target.rpartition("/")[0]) for target in seen[1:]):
                return min(changed, default="")
            texts[path] = text
            followed.setdefault(posixpath.dirname(path) or ".", set()).update(seen[1:])
        calls: dict[str, set[str]] = {}
        for path, text in texts.items():
            folder = posixpath.dirname(path) or "."
            calls.setdefault(folder, set()).update(
                posixpath.normpath(posixpath.join(folder, source)) for source in _LOCAL_SOURCE.findall(text))
        if any(map(inside_a_link, set().union(*calls.values()))):
            return min(changed, default="")
        above = {directory}
        while more := {folder for folder, called in calls.items() if called & above} - above:
            above |= more
        reached = above - {directory}
        while more := {called for folder in reached for called in calls.get(folder, ())} - reached - {directory}:
            reached |= more
        givers |= reached
        linked.update(*(followed.get(folder, ()) for folder in reached))
        if any(unsure(text) for path, text in texts.items() if (posixpath.dirname(path) or ".") in reached):
            return min(changed, default="")
    return min((path for path in changed if path not in same and ((posixpath.dirname(path) or ".") in givers or path in linked)), default="")


def variable_file_paths(directory: Path) -> list[Path]:
    """Regular variable files in the folder and below it, such as `env/prod.tfvars`."""
    found: list[Path] = []
    for folder, names, files in os.walk(directory):
        names[:] = sorted(n for n in names if not skipped_folder(n))
        found.extend(Path(folder, name) for name in sorted(files) if name.endswith(SUFFIXES))
        if len(found) > MAX_FILES:
            raise InputLimitError(f"Input exceeds {MAX_FILES} variable files")
    return [path for path in found if not path.is_symlink() and path.is_file()]   # a link can lead outside


def _hcl(text: str) -> dict[str, Any]:
    # Serialization silently keeps the last duplicate attribute or object key.
    tree = hcl2.parses_to_tree(text)
    for node in tree.iter_subtrees():
        if node.data == "block":
            raise ValueError("unexpected block")
        if node.data in ("body", "object"):
            keys = (child.children[0] for child in node.children
                    if getattr(child, "data", None) in ("attribute", "object_elem"))
            names = ["".join(key.scan_values(lambda token: isinstance(token, str))).strip('"') for key in keys]
            unique_object([(name, None) for name in names])
            if node.data == "body" and not set(names).isdisjoint(_PARSER_KEYS):
                raise ValueError("a name that the parser uses itself")
    return hcl2.serialize(hcl2.transform(tree, discard_comments=True))


def _values(path: Path, raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
        check_text_depth(text)
        if path.name.endswith(".json"):
            values = json.loads(text.removeprefix("\ufeff"), object_pairs_hook=unique_object)
            if not isinstance(values, dict):
                raise ValueError("not an object")
            # The same form as an HCL literal, so that it can be compared with a default.
            values = {name: _as_hcl(value) for name, value in values.items()}
        else:
            values = {name: value for name, value in _hcl(text.removeprefix("\ufeff")).items() if name not in _PARSER_KEYS}
        check_structure(values)
        if ANY_VARIABLE in values:
            raise ValueError("not the name of a variable")
        return values
    except (Exception, RecursionError):   # not valid: any change to it counts for every variable
        return {ANY_VARIABLE: hashlib.sha256(raw).hexdigest()}


def _as_hcl(value: Any) -> Any:
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return [_as_hcl(item) for item in value]
    if isinstance(value, dict):
        return {key: _as_hcl(item) for key, item in value.items()}
    return value


def _precedence(name: str) -> int:
    if name == "terraform.tfvars":
        return 1
    if name == "terraform.tfvars.json":
        return 2
    if "/" not in name and name.endswith((".auto.tfvars", ".auto.tfvars.json")):
        return 3
    return 0


def loaded_automatically(name: str) -> bool:
    return _precedence(name) > 0


def variable_file_values(directory: Path, defaults: dict[str, Any],
                         names: dict[str, list[str]], assignments: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Compare automatic assignments in load order and explicit variable files separately.

    `names` gets the files for the message. Only automatic files populate `assignments`.
    """
    result: dict[str, dict[str, str]] = {}
    automatic: dict[str, str] = {}
    total = 0
    paths = (path.relative_to(directory).as_posix() for path in variable_file_paths(directory))
    for filename in sorted(paths, key=lambda name: (_precedence(name), name)):
        path = directory / filename
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_INPUT_BYTES - total + 1)
        except OSError:
            names.setdefault(ANY_VARIABLE, []).append(filename)
            result.setdefault(ANY_VARIABLE, {})[filename] = "unreadable"
            continue
        total += len(raw)
        if total > MAX_INPUT_BYTES:
            names.setdefault(ANY_VARIABLE, []).append(filename)
            result.setdefault(ANY_VARIABLE, {})[filename] = "too large"
            break
        for name, value in _values(path, raw).items():
            names.setdefault(name, []).append(filename)
            digest = _digest(value)
            if _precedence(filename) and name != ANY_VARIABLE:
                automatic[name] = digest
                assignments[name] = value
            else:
                result.setdefault(name, {})[filename] = digest

    for name, digest in automatic.items():
        result.setdefault(name, {})["automatic"] = digest
    if ANY_VARIABLE in result:
        return result
    # When every assignment repeats the default, the value is the default whichever file is used.
    return {name: files for name, files in result.items()
            if name not in defaults or set(files.values()) != {_digest(defaults[name])}}
