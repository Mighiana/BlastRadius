"""Every block of an HCL input, with a fingerprint and the blocks it refers to.

Used to tell whether a coverage gap is the same gap on both sides of a change
(`blastradius/graph/inherited.py`). Nothing here evaluates an expression.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping, Optional

_NAMED = re.compile(r"(?<![\w.-])(var|local|module)\s*\.\s*([A-Za-z_][\w-]*)")
_DATA = re.compile(r"(?<![\w.-])data\s*\.\s*([A-Za-z_][\w-]*)\s*\.\s*([A-Za-z_][\w-]*)")
# Any use of these words as a reference, including spellings such as `local["a"]` or `(var).a`.
_KEYWORD = re.compile(r"(?<![\w.-])(?:var|local|module|data)\s*[.\[)]")
_RESOURCE = re.compile(r"(?<![\w.\-/])([a-z][a-z0-9]*_[a-z0-9_]+)\s*\.\s*([A-Za-z_][\w-]*)")
# Values that come from outside the Terraform files: other files and the selected workspace.
_OUTSIDE = re.compile(r"(?<![\w.])(?:file\w*|templatefile)\s*\(|(?<![\w.-])terraform\s*\.\s*workspace")
# Other ways a block reads something that is not in the Terraform files: the module's folder,
# a provisioner, an attribute that names a local file, or a literal that looks like a file name.
_PATH = re.compile(r"(?<![\w.-])path\s*\.\s*(?:module|root|cwd)\b")
_FILE_KEY = re.compile(r"(?:^|_)(?:source|filename|file|path|script|template|archive|zip|package|command)(?:_|$)")
# In AWS resources these are an address on a web server, a name in a bucket, an ARN or a kind, whatever their value is.
_NOT_A_FILE = frozenset({"path", "path_part", "path_pattern", "source_arn", "source_account", "source_security_group_id",
                         "referenced_security_group_id", "package_type", "default_root_object", "index_document", "error_document",
                         "suffix", "key", "response_page_path"})
# The program that a function runs, or an uploaded file. It is not read, and it does not decide who may reach what.
_PROGRAM = {"aws_lambda_function": ("filename", "source_code_hash", "s3_key"), "aws_lambda_layer_version": ("filename", "source_code_hash"),
            # What an uploaded file holds. Who may read it is decided elsewhere.
            **dict.fromkeys(("aws_s3_object", "aws_s3_bucket_object"), ("source", "content", "content_base64", "etag", "source_hash"))}
_FILE_NAME = re.compile(r"\.(?:json|ya?ml|zip|jar|tar|t?gz|tpl|tmpl|tftpl|sh|bash|ps1|py|js|rb|txt|pem|crt|cer|key|pub|sql|xml|html?|conf|cfg|ini|toml|env|csv)$",
                        re.IGNORECASE)
_MANAGED = re.compile(r'\$\{[a-z][a-z0-9]*_[a-z0-9_]+\.[A-Za-z_][\w-]*(?:[.\[][\w\[\]*."-]+)?\}')
# Data sources of these providers read files, run programs or fetch URLs when Terraform runs.
_LOCAL_DATA = re.compile(r"(?:local|external|archive|template|http|null|terraform)(?:_|$)")
_FILE_DATA = re.compile(r"(?:local|archive|template)(?:_|$)")
_OVERRIDE = re.compile(r"(?:^|_)override\.tf(?:\.json)?$")
_EXACT_VERSION = re.compile(r"(?:=\s*)?v?\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?")   # `5.1` is 5.1.0
_LIMIT = re.compile(r"(~>|>=|<=|!=|<|>|=)?\s*v?(\d+)((?:\.\d+){0,2})")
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
    live: bool = False              # `outside`, and not only because of a file in the repository
    body: Any = field(default=None, repr=False, compare=False)
    # Hashes of what .tfvars files set a variable to; see `variable_files.py`.
    overrides: Mapping[str, str] = field(default_factory=dict, repr=False, compare=False)
    # The number or list that an automatically loaded file gives to a variable.
    automatic_number: Optional[int] = field(default=None, repr=False, compare=False)
    automatic_list: Optional[list[Any]] = field(default=None, repr=False, compare=False)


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


def command_blocks(blocks: Mapping[str, Block]) -> dict[str, str]:
    """{address: fingerprint} of blocks that make Terraform run a command: provisioners and `data "external"`."""
    found = {}
    for address, block in blocks.items():
        if isinstance(block.body, dict) and str(block.body.get("count")) == "0":
            continue   # no copies are made, so nothing runs
        if block.kind == "data" and block.type == "external":
            found[address] = block.fingerprint
        elif block.kind == "resource" and isinstance(block.body, dict) and block.body.get("provisioner"):
            text = json.dumps([block.body["provisioner"], block.body.get("triggers"),
                               block.body.get("triggers_replace")], sort_keys=True, default=str)
            found[address] = hashlib.sha256(text.encode()).hexdigest()[:12]
    return found


def values_behind(value: Any, blocks: Mapping[str, Block]) -> dict[str, Any]:
    """`{address: what it holds}` of every local, variable, module and data source behind a setting."""
    seen: dict[str, Any] = {}
    pending = [value]
    while pending:
        text = json.dumps(pending.pop(), sort_keys=True, default=str)
        for name in [f"{word}.{name}" for word, name in _NAMED.findall(text)] + [
                f"data.{t}.{n}" for t, n in _DATA.findall(text)]:
            if name in seen:
                continue
            block = blocks.get(name)
            seen[name] = None if block is None else block.fingerprint
            if block is not None and block.body is not None:
                body = block.body
                if block.kind == "variable" and isinstance(body, dict):
                    body = [body.get("default"), dict(block.overrides)]   # a new description changes nothing
                seen[name] = body
                pending.append(body)
    return seen


def value_digest(value: Any, blocks: Mapping[str, Block]) -> str:
    """Digest of a setting and of every local, variable, module and data source behind it."""
    seen = values_behind(value, blocks)
    return hashlib.sha256(json.dumps([value, seen], sort_keys=True, default=str).encode()).hexdigest()


def pinned_module(body: Mapping[str, Any]) -> bool:
    """Whether a module call names contents that cannot change: an exact registry version or a full commit."""
    source, version = body.get("source"), body.get("version")
    if not isinstance(source, str) or "${" in source:
        return False
    source = _unquote(source)
    if source.startswith(("git::", "git@", "github.com/", "bitbucket.org/")) or "?ref=" in source:
        return bool(_COMMIT_REF.search(source))
    return bool(_REGISTRY.fullmatch(source) and isinstance(version, str)
                and "${" not in version and _EXACT_VERSION.fullmatch(_unquote(version).strip(" ")))


def floating_module(body: Mapping[str, Any]) -> bool:
    """A registry module without a version: Terraform loads the newest one, with or without a change."""
    source = body.get("source")
    return (isinstance(source, str) and "version" not in body and "${" not in source
            and bool(_REGISTRY.fullmatch(_unquote(source))))


def ranged_module(body: Mapping[str, Any]) -> bool:
    """Whether a registry module may load another version, but only within one major version.

    `~> 5.0` stays below 6.0. `~> 5` does not: it allows version 6 as well.
    """
    source, version = body.get("source"), body.get("version")
    if not (isinstance(source, str) and isinstance(version, str) and _REGISTRY.fullmatch(_unquote(source))):
        return False
    lowest: Optional[int] = None
    ends_at: Optional[int] = None   # the last major version that is allowed
    for part in _unquote(version).split(","):
        found = _LIMIT.fullmatch(part.strip())
        if found is None:
            return False
        how, major, rest = found[1] or "=", int(found[2]), found[3]
        if how in ("=", "~>", ">=", ">"):
            lowest = major if lowest is None else max(lowest, major)
        if how == "=" or how == "~>" and rest:
            last = major
        elif how in ("<", "<="):
            last = major - 1 if how == "<" and not rest.strip(".0") else major
        else:
            continue
        ends_at = last if ends_at is None else min(ends_at, last)
    return lowest is not None and lowest == ends_at


def expression(value: Any) -> Block:
    """What one expression refers to."""
    return _block("", "local", "local", "", value)


def without_program(block: Block) -> Block:
    """The block of a function, looking only at what it refers to apart from its program."""
    program = _PROGRAM.get(block.type) if block.kind == "resource" else None
    if program is None or not isinstance(block.body, dict):
        return block
    rest = _block(block.address, block.kind, block.type, block.source_file,
                  {name: value for name, value in block.body.items() if name not in program})
    return replace(block, references=rest.references, everything=rest.everything, outside=rest.outside, live=rest.live)


def names_a_file(value: Any, key: str = "", aws: bool = False) -> bool:
    if isinstance(value, dict):
        # Tag keys and values are free text, not attributes.
        return any(str(k) in ("provisioner", "connection") or names_a_file(item, str(k), aws)
                   for k, item in value.items() if str(k) not in ("tags", "tags_all"))
    if isinstance(value, list):
        return any(names_a_file(item, key, aws) for item in value)
    if not isinstance(value, str):
        return False
    text = _unquote(value)
    if text.startswith(("./", "../", "~/", ".\\", "..\\")):
        return True   # a relative path under any attribute name
    if aws and _unquote(key) in _NOT_A_FILE:
        return False
    if _FILE_NAME.search(text):
        return True
    # In a file attribute only a reference to a managed resource, an ARN or an IAM-style path
    # (`/`, `/team/`) is known not to be a file: a local, a variable or a module output may hold a path.
    return bool(_FILE_KEY.search(_unquote(key).lower()) and text and not text.startswith("arn:")
                and not _MANAGED.fullmatch(text) and not (text.startswith("/") and text.endswith("/")))


def _names_a_folder(value: Any) -> bool:
    """A path of the project that a module gets, such as `"../policies"`."""
    if isinstance(value, (dict, list)):
        return any(map(_names_a_folder, value.values() if isinstance(value, dict) else value))
    return isinstance(value, str) and (_unquote(value) + "/").startswith(("./", "../", "~/"))


# Lists of which the order has no meaning: AWS reads them as sets, in a policy and in `data "aws_iam_policy_document"`.
_SETS = frozenset({"actions", "not_actions", "resources", "not_resources", "identifiers", "values",
                   "action", "notaction", "resource", "notresource"})
_HOLDS_SETS = frozenset({"principal", "notprincipal", "condition"})


def in_any_order(value: Any, inside: bool = False) -> Any:
    """A policy in which the lists that are sets are sorted. Statements keep their order."""
    if isinstance(value, dict):
        return {key: in_any_order(item, inside or str(key).strip('"').lower() in _SETS | _HOLDS_SETS) for key, item in value.items()}
    if isinstance(value, list):
        return sorted(value) if inside and all(isinstance(item, str) for item in value) else [in_any_order(item) for item in value]
    return value


def _meaning(body: Any, kind: str, type_: str) -> Any:
    """What of a block can make a difference. No expression can read the description of a variable or an output."""
    if kind == "variable" and isinstance(body, dict):
        return {key: item for key, item in body.items() if key != "description"}
    if kind == "data" and type_ == "aws_iam_policy_document":
        return in_any_order(body)
    return body


def _block(address: str, kind: str, type_: str, source_file: str, raw: Any) -> Block:
    body = _strip(raw)
    whole = json.dumps(_meaning(body, kind, type_), sort_keys=True, default=str)
    # Of a variable only the default is a value. Its description can say anything.
    value = {"default": body.get("default")} if kind == "variable" and isinstance(body, dict) else body
    text = json.dumps(value, sort_keys=True, default=str)
    names = {f"{word}.{name}" for word, name in _NAMED.findall(text)}
    data = {f"data.{t}.{n}" for t, n in _DATA.findall(text)}
    readable = len(_KEYWORD.findall(text)) == len(_NAMED.findall(text)) + len(_DATA.findall(text))
    resources = {f"{t}.{n}" for t, n in _RESOURCE.findall(text)}
    # The contents of a module, an answer from the network or from a program can differ on every run.
    live = ((kind == "module" and not (isinstance(body, dict) and (pinned_module(body) or ranged_module(body) or floating_module(body))))
            or (kind == "data" and bool(_LOCAL_DATA.match(type_)) and not _FILE_DATA.match(type_))
            or (isinstance(body, dict) and bool({"provisioner", "connection"} & body.keys())))
    outside = (live or bool(_OUTSIDE.search(text) or _PATH.search(text))
               or (kind == "data" and bool(_LOCAL_DATA.match(type_)))
               or (kind == "module" and isinstance(body, dict)
                   and _names_a_folder([item for key, item in body.items() if _unquote(key) != "source"]))
               or (kind in ("resource", "data", "local", "variable") and names_a_file(value, aws=kind == "resource" and type_.startswith("aws_"))))
    return Block(address, kind, type_, source_file, hashlib.sha256(whole.encode()).hexdigest(),
                 frozenset(names | data | resources) - {address}, not readable, outside, live=live, body=body)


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
            parts = [old.body, block.body]
            whole = {**old.body, **block.body} if all(isinstance(part, dict) for part in parts) and not old.body.keys() & block.body.keys() else None
            block = Block(address, kind, type_, old.source_file, both, old.references | block.references,
                          old.everything or block.everything, old.outside or block.outside,
                          old.duplicate or block.duplicate, old.live or block.live, whole)
        elif old is not None:   # two blocks under one address: keep both fingerprints, in a stable order
            both = hashlib.sha256("\n".join(sorted([old.fingerprint, block.fingerprint])).encode()).hexdigest()
            block = Block(address, kind, type_, old.source_file, both, old.references | block.references,
                          old.everything or block.everything, old.outside or block.outside, True, old.live or block.live, None)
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
                elif section == "module_terraform" and isinstance(entry.get("of"), str) and "terraform" in entry:
                    # Match settings by module across revisions, including split terraform blocks.
                    add(entry["of"].rstrip(".") + " terraform", "terraform", "terraform", source_file, entry["terraform"])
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
