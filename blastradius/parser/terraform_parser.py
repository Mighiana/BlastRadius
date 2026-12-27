"""Terraform (HCL) parsing and normalization.

python-hcl2 gives us a faithful but awkward representation: string literals keep
their surrounding quotes, heredocs keep their `<<MARKER` wrapper, and
interpolations arrive as `${aws_s3_bucket.data.arn}`. This module flattens all
of that into plain Python values so the rest of BlastRadius never has to think
about HCL again.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import cache
from pathlib import Path
from typing import Any, Iterable, List, Union

import hcl2
from hcl2.postlexer import PostLexer
from lark import Lark, Token
from lark.exceptions import UnexpectedInput

from blastradius.parser.models import Diagnostic, ParsedConfig, TerraformResource
from blastradius.parser.blocks import Block, command_blocks, read_blocks
from blastradius.parser.provider_tags import decisive, default_tags, marks_data, provider_name, readable, with_defaults
from blastradius.parser.coverage import ACCESS_ATTRIBUTES, INERT_TYPES, NETWORK_ATTRIBUTES, config_diagnostics
from blastradius.parser.file_names import configuration_files
from blastradius.parser.other_files import folder_lock, shown
from blastradius.parser.ingress_rules import RULE_TYPES
from blastradius.parser.code_only import code_only
from blastradius.parser.local_modules import NOT_READ, expand, module_files, module_path, with_locals
from blastradius.parser.limits import (
    MAX_FILES, MAX_INPUT_BYTES, MAX_RESOURCES, InputLimitError,
    check_structure, check_text_depth, read_bounded,
)
from blastradius.parser.values import (
    as_list as as_list, parse_policy_document as parse_policy_document,
    policy_statements as policy_statements, references as references,
)
from blastradius.parser.plan_addresses import is_module_address, parse_address, restore
from blastradius.parser.variable_files import ANY_VARIABLE, MARKS_DATA, NAMES_A_FILE, loaded_automatically, variable_file_values
from blastradius.parser.variables import apply_defaults, merged, merged_tags, variable_defaults

MODULE_FILES = "(module files)"   # in the blocks; no address looks like this

# Resource types the MVP understands. Anything else is ignored rather than
# guessed at, so the graph never contains resources we cannot reason about.
SUPPORTED_TYPES = (
    "aws_security_group",
    "aws_instance",
    "aws_iam_role",
    "aws_iam_instance_profile",
    "aws_iam_role_policy",
    "aws_iam_policy",
    "aws_iam_role_policy_attachment",
    "aws_s3_bucket",
    "aws_s3_bucket_policy",
    "aws_s3_bucket_acl",
    "aws_s3_bucket_public_access_block",
)

# Types checked on their own for direct exposure (see security/exposures.py). They
# are not graph nodes, so paths through them still count as outside coverage, except
# standalone security group rules, which are merged into the group they belong to.
EXPOSURE_TYPES = (
    *(kind for kind in NETWORK_ATTRIBUTES if kind not in SUPPORTED_TYPES),
    "aws_db_instance",
    "aws_rds_cluster_instance",
    "aws_redshift_cluster",
    "aws_lambda_function_url",
    "aws_apigatewayv2_route",
    "aws_api_gateway_method",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
    "aws_iam_user_policy_attachment",
    "aws_iam_group_policy_attachment",
    "aws_iam_policy_attachment",
    *ACCESS_ATTRIBUTES,
    "aws_kms_key",
    "aws_sns_topic",
    "aws_kms_key_policy",
    "aws_sns_topic_policy",
    "aws_s3_bucket_server_side_encryption_configuration",
)

_HEREDOC_RE = re.compile(r"^<<[-~]?(?P<marker>\w+)\r?\n(?P<body>.*?)\r?\n?(?P=marker)\s*$", re.DOTALL)
_INTERPOLATION_RE = re.compile(r"^\$\{(?P<expr>[^{}]+)\}$")

PathLike = Union[str, Path]


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _normalize_scalar(value: str) -> str:
    """Strip HCL packaging (quotes, heredoc markers, lone interpolations)."""
    value = _unquote(value)
    heredoc = _HEREDOC_RE.match(value)
    if heredoc:
        return heredoc.group("body")
    interpolation = _INTERPOLATION_RE.match(value)
    if interpolation:
        return interpolation.group("expr").strip()
    return value


def _normalize(value: Any) -> Any:
    if isinstance(value, str):
        return _normalize_scalar(value)
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, dict):
        return {
            _unquote(key): _normalize(item)
            for key, item in value.items()
            if key not in ("__is_block__", "__comments__", "__start_line__", "__end_line__")
        }
    return value


MISSING_OPENING_BRACE = "open"
UNFINISHED = "end"
SYNTAX_REASONS = {
    MISSING_OPENING_BRACE: "the block has no opening {",
    UNFINISHED: "the file ends before a closing } or quote",
}
_HEADER_WITHOUT_BRACE = re.compile(
    r'^\s*(?:(?:resource|data)\s+"[^"]*"\s+"[^"]*"|(?:variable|output|module|provider)\s+"[^"]*"|locals|terraform)\s*(?:(?:#|//).*)?$')


class TerraformSyntaxError(ValueError):
    """A file is not valid HCL; says where, without quoting its content."""

    def __init__(self, filename: str, line: int, reason: str = ""):
        where = "at" if reason == MISSING_OPENING_BRACE else "near"
        hint = f": {SYNTAX_REASONS[reason]}" if reason else ""
        super().__init__(f"{filename} has a syntax error {where} line {line}{hint}")
        self.filename = filename
        self.line = line
        self.reason = reason


def _syntax_error(filename: str, text: str, error: UnexpectedInput) -> TerraformSyntaxError:
    lines = text.splitlines() or [""]
    line = getattr(error, "line", 0)
    line = line if 0 < line <= len(lines) else len(lines)
    # The parser stops at the next word, so the unfinished header is this line or
    # the last one above it that has any content.
    above = next((n for n in range(line - 1, 0, -1) if lines[n - 1].strip()), line)
    for number in (line, above):
        if _HEADER_WITHOUT_BRACE.match(lines[number - 1]):
            return TerraformSyntaxError(filename, number, MISSING_OPENING_BRACE)
    if getattr(getattr(error, "token", None), "type", "") == "$END":
        return TerraformSyntaxError(filename, line, UNFINISHED)
    return TerraformSyntaxError(filename, line)


def parse_file(path: PathLike) -> ParsedConfig:
    """Parse a single `.tf` file."""
    return _parse_files([Path(path)], source_dir=str(Path(path).parent))


def parse_directory(path: PathLike) -> ParsedConfig:
    """Parse every `.tf` file in a directory (non-recursive, like Terraform)."""
    directory = Path(path)
    if not directory.is_dir():
        raise NotADirectoryError(f"Not a Terraform directory: {directory}")
    files = configuration_files(directory)
    if not files:
        raise FileNotFoundError(f"No .tf files found in {directory}")
    config = _parse_files(files, source_dir=str(directory), variable_files=directory)
    from blastradius.parser.program import aws_provider_major
    config.aws_provider_major = aws_provider_major(config.blocks, folder_lock(directory))
    if config.blocks is not None and any(d.code == NOT_READ for d in config.diagnostics):
        config.blocks.update(_module_file_blocks(directory, config.unread_folders))
    if json_files := [path.name for path in configuration_files(directory, ".tf.json")]:
        config.diagnostics.append(Diagnostic("UNSUPPORTED_HCL_JSON",
            f"Terraform reads {shown(json_files)}, but .tf.json files are not modeled; supply a full Terraform plan JSON.",
            source_file=json_files[0]))
    return config


def _module_file_blocks(directory: Path, folders: set[str]) -> dict[str, Block]:
    """Stand for the files of the local modules that were not put in place, so that a change in one of them shows."""
    try:
        texts = {name: read_bounded(path) for name, path in module_files(directory, folders).items()}
        unreadable = False
    except (OSError, ValueError):
        texts, unreadable = {"": ""}, True
    return {
        f"{MODULE_FILES} {name}": Block(
            f"{MODULE_FILES} {name}", "other", "module_files", name, hashlib.sha256(code_only(text).encode("utf-8", "surrogatepass")).hexdigest(),
            frozenset(), False, False, duplicate=unreadable, body="")
        for name, text in texts.items()}


@cache
def _template_parser() -> Lark:
    # python-hcl2 8.1.4 misses whitespace around the expression in ${...}.
    grammar = Path(hcl2.__file__).with_name("hcl2.lark").read_text(encoding="utf-8")
    grammar += "\n%override interpolation: INTERP_START NL_OR_COMMENT* expression NL_OR_COMMENT* RBRACE\n"
    return Lark(grammar, parser="lalr", propagate_positions=True, postlex=PostLexer())


def _load_hcl(text: str, name: str) -> dict:
    try:
        return hcl2.loads(text)
    except UnexpectedInput:
        if "${" not in text:
            raise
    tree = _template_parser().parse(text + "\n")
    for part in tree.find_data("string_part"):
        token = part.children[0]
        if isinstance(token, Token) and token.type == "STRING_CHARS" and "\n" in token:
            raise TerraformSyntaxError(name, token.line or 1)
    # The serializer expects just the opening token, expression and closing brace.
    for node in tree.find_data("interpolation"):
        node.children = [child for child in node.children if not (isinstance(child, Token) and child.type == "NL_OR_COMMENT")]
    return hcl2.serialize(hcl2.transform(tree))


class _Reader:
    """Reads the files of a configuration within one budget, and the folders of its local modules."""

    def __init__(self, root: Path | None):
        self._root = root
        self._files = 0
        self._bytes = 0
        self._folders: dict[str, list[tuple[str, dict]] | str] = {}

    def read(self, path: Path, name: str) -> dict:
        self._files += 1
        if self._files > MAX_FILES:
            raise InputLimitError(f"Input exceeds {MAX_FILES} Terraform files")
        text = read_bounded(path).removeprefix("\ufeff")   # Terraform reads a file with a byte order mark
        self._bytes += len(text.encode("utf-8"))
        if self._bytes > MAX_INPUT_BYTES:
            raise InputLimitError(f"Terraform root exceeds {MAX_INPUT_BYTES} bytes")
        check_text_depth(text)
        try:
            document = _load_hcl(text, name)
        except RecursionError as error:
            raise InputLimitError("HCL parser nesting budget exceeded") from error
        except UnexpectedInput as error:
            raise _syntax_error(name, text, error) from error
        check_structure(document)
        return document

    def folder(self, folder: str) -> list[tuple[str, dict]] | str:
        """The files of a local module, or why they are not read."""
        if folder not in self._folders:
            self._folders[folder] = self._read_folder(folder)
        return self._folders[folder]

    def _read_folder(self, folder: str) -> list[tuple[str, dict]] | str:
        path = module_path(self._root, folder) if self._root is not None else None
        if path is None:
            return "its folder is not part of this input"
        if configuration_files(path, ".tf.json"):
            return "it has .tf.json files"
        files = configuration_files(path)
        if not files:
            return "its folder has no .tf files"
        try:
            return [(file, self.read(entry, file)) for entry in files for file in [f"{folder}/{entry.name}"]]
        except InputLimitError:   # the root folder can still be analyzed
            return "it is too large, or the project has too many files"


def _parse_files(files: Iterable[Path], source_dir: str, variable_files: Path | None = None) -> ParsedConfig:
    resources: List[TerraformResource] = []
    exposure_resources: List[TerraformResource] = []
    unsupported = set()
    assumed: dict[tuple[str, str], dict[str, str]] = {}
    unmarked: dict[str, dict[str, str]] = {}   # buckets whose provider tags come from variables without a marker
    inventory: dict[str, str] = {}
    moved: dict[str, str] = {}
    definitions: dict[str, str] = {}
    resource_count = 0

    def real(address: str) -> str:
        return aliases.get(address, address)

    reader = _Reader(variable_files)
    documents = [(path.name, reader.read(path, path.name)) for path in files]
    documents, aliases, diagnostics, unread = expand(documents, reader.folder)
    roots = [document for _, document in documents]
    defaults = variable_defaults(roots)
    setting: dict[str, list[str]] = {}
    overrides = {}
    assignments: dict[str, Any] = {}
    if variable_files is not None and any(document.get("variable") for document in roots):
        overrides = variable_file_values(variable_files, defaults, setting, assignments)
        # Another file that is no valid list of values, such as env/prod.tfvars, counts only when it changes.
        failures = {name: reason for name, reason in overrides.get(ANY_VARIABLE, {}).items()
                    if loaded_automatically(name) or reason in ("unreadable", "too large")}
        if failures:
            reasons = sorted({reason if reason in ("unreadable", "too large") else "invalid or duplicate assignments"
                              for reason in failures.values()})
            diagnostics.append(Diagnostic("INVALID_VARIABLE_FILE",
                f"Check variable files ({', '.join(reasons)}): {shown(sorted(failures))}"))
        if assignments:
            defaults = variable_defaults(roots, assignments)
    with_values = with_locals(documents)
    provided = _default_tags([document for _, document in with_values], defaults)
    for (file_name, document), (_, filled_in) in zip(documents, with_values):
        _record_definitions(document, definitions)
        for block in document.get("module", []):
            inventory.update({real(f"module.{_unquote(name)}"): "module" for name in block})
        for block in document.get("moved", []):
            old, new = _address_literal(block.get("from")), _address_literal(block.get("to"))
            if old and new:
                moved[old] = new
        for block in filled_in.get("resource", []):
            for raw_type, bodies in block.items():
                resource_count += len(bodies)
                if resource_count > MAX_RESOURCES:
                    raise InputLimitError(f"Input exceeds {MAX_RESOURCES} resources")
                resource_type = _unquote(raw_type)
                inventory.update({real(f"{resource_type}.{_unquote(name)}"): resource_type for name in bodies})
                if resource_type not in SUPPORTED_TYPES:
                    if resource_type not in RULE_TYPES:
                        unsupported.add(resource_type)
                    if resource_type in INERT_TYPES or resource_type == "aws_main_route_table_association":
                        diagnostics.extend(
                            Diagnostic("UNSUPPORTED_CONTROL", f"A policy on {resource_type} is not evaluated.",
                                       resource=f"{resource_type}.{_unquote(name)}", attribute="policy",
                                       source_file=file_name)
                            for name, body in bodies.items() if isinstance(body, dict) and "policy" in body)
                    if resource_type not in EXPOSURE_TYPES:
                        continue
                target = resources if resource_type in SUPPORTED_TYPES else exposure_resources
                for raw_name, body in bodies.items():
                    filled, used = apply_defaults(body, defaults)
                    if resource_type == "aws_s3_bucket" and "tags" in filled:
                        # Of its tags only those matter that can mark the data as sensitive.
                        told = json.dumps(decisive(body.get("tags", body.get('"tags"'))), default=str)
                        if known := {name: text for name, text in used.pop("tags", {}).items() if f"var.{name}" in told}:
                            used["tags"] = known
                        filled = {**filled, "tags": merged_tags(filled["tags"])}
                    resource = TerraformResource(
                        type=resource_type,
                        name=_unquote(raw_name),
                        attributes=_normalize(filled),
                        source_file=file_name,
                    )
                    if resource_type == "aws_s3_bucket":
                        given, assumption = provided.get(provider_name(body.get("provider")), (None, {}))
                        tags = with_defaults(resource.attributes.get("tags"), given)
                        if tags != resource.attributes.get("tags"):
                            resource.attributes["tags"] = tags
                            if assumption:
                                used["tags"] = {**used.get("tags", {}), **assumption}
                        elif assumption:
                            unmarked[resource.address] = assumption
                    target.append(resource)
                    assumed.update({(resource.address, name): names for name, names in used.items()})
        for block in filled_in.get("data", []):
            for raw_type, bodies in block.items():
                if _unquote(raw_type) not in ("aws_iam_policy_document", "aws_caller_identity"):
                    continue
                for raw_name, body in bodies.items():
                    filled, used = apply_defaults(body, defaults)
                    policy_document = TerraformResource(
                        type=f"data.{_unquote(raw_type)}", name=_unquote(raw_name),
                        attributes=_normalize(filled), source_file=file_name,
                    )
                    exposure_resources.append(policy_document)
                    assumed.update({(policy_document.address, name): names for name, names in used.items()})
    blocks = read_blocks(documents)
    variable_names = {name: sorted(set(files)) for name, files in setting.items()}
    if setting:
        for block in blocks.values():
            if block.kind == "variable":
                variable = block.address.partition(".")[2]
                if type(assignments.get(variable)) is int:
                    block.automatic_number = assignments[variable]
                if variable in assignments and isinstance(defaults.get(variable), list):
                    block.automatic_list = defaults[variable]
                block.overrides = {**overrides.get(variable, {}), **overrides.get(ANY_VARIABLE, {})}
                block.outside |= any(value.startswith(NAMES_A_FILE) for value in block.overrides.values())
        for address, names in unmarked.items():   # unless a variable file gives them one
            marked = {name: text for name, text in names.items() if ANY_VARIABLE in overrides
                      or any(MARKS_DATA in value for value in overrides.get(name, {}).values())}
            if marked:
                assumed[(address, "tags")] = {**assumed.get((address, "tags"), {}), **marked}
        # What may override a default is part of the assumption: changing it is a change.
        for names in assumed.values():
            for name in names:
                found = {**overrides.get(name, {}), **overrides.get(ANY_VARIABLE, {})}
                if found:
                    names[name] += f" set by {json.dumps(found, sort_keys=True)}"
    # Deterministic ordering keeps graphs and screenshots stable across runs.
    resources.sort(key=lambda r: (SUPPORTED_TYPES.index(r.type), r.name))
    config = ParsedConfig(resources=resources, source_dir=source_dir,
                          unsupported=sorted(unsupported), diagnostics=diagnostics,
                          exposure_resources=exposure_resources, assumed_defaults=assumed,
                          inventory=inventory, moved=moved, definitions=definitions,
                          blocks=blocks, aliases=aliases, variable_files=variable_names, unread_folders=unread,
                          commands={real(address): found for address, found in command_blocks(blocks).items()})
    from blastradius.security.resource_policy import fill_in_documents   # it imports this package

    fill_in_documents(config)
    config.diagnostics = restore(config_diagnostics(config), aliases)
    return config


def _default_tags(documents: list[dict], defaults: dict) -> dict[str, tuple[object, dict[str, str]]]:
    """The default tags of each provider, and what a variable in them assumed."""
    found: dict[str, tuple[object, dict[str, str]]] = {}
    for document in documents:
        for block in document.get("provider", []):
            for kind, body in block.items():
                tags = default_tags(body)
                if tags is not None:
                    alias = _unquote(body.get("alias") or "")
                    filled, used = apply_defaults({"tags": tags}, defaults)
                    found[_unquote(kind) + (f".{alias}" if alias else "")] = (
                        readable(_normalize(merged(filled["tags"], marks_data))), used.get("tags", {}))
    return found


def _record_definitions(document: dict, definitions: dict[str, str]) -> None:
    """Raw text of each named block; a name defined twice has no single definition."""
    def record(name: str, body: object) -> None:
        text = json.dumps(body, sort_keys=True, default=str)
        definitions[name] = text if name not in definitions else definitions[name] + "\n" + text

    for block in document.get("variable", []):
        for name, body in block.items():
            record(f"var.{_unquote(name)}", body)
    for block in document.get("locals", []):
        for name, body in block.items():
            if not name.startswith("__"):
                record(f"local.{_unquote(name)}", body)
    for kind, prefix in (("data", "data."), ("resource", "")):
        for block in document.get(kind, []):
            for raw_type, bodies in block.items():
                for name, body in bodies.items():
                    record(f"{prefix}{_unquote(raw_type)}.{_unquote(name)}", body)


def _address_literal(value: object) -> str:
    """A resource or module address with literal module indices in a moved block."""
    if not isinstance(value, str) or not value.startswith("${") or not value.endswith("}"):
        return ""
    text = value[2:-1]
    resource = parse_address(text)
    if resource and resource.key is None:
        return text
    if is_module_address(text):
        return text
    return ""
