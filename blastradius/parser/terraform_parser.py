"""Terraform (HCL) parsing and normalization.

python-hcl2 gives us a faithful but awkward representation: string literals keep
their surrounding quotes, heredocs keep their `<<MARKER` wrapper, and
interpolations arrive as `${aws_s3_bucket.data.arn}`. This module flattens all
of that into plain Python values so the rest of BlastRadius never has to think
about HCL again.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, List, Union

import hcl2
from lark.exceptions import UnexpectedInput

from blastradius.parser.models import Diagnostic, ParsedConfig, TerraformResource
from blastradius.parser.blocks import command_blocks, read_blocks
from blastradius.parser.coverage import ACCESS_ATTRIBUTES, INERT_TYPES, config_diagnostics
from blastradius.parser.ingress_rules import RULE_TYPES
from blastradius.parser.limits import (
    MAX_FILES, MAX_INPUT_BYTES, MAX_RESOURCES, InputLimitError,
    check_structure, check_text_depth, read_bounded,
)
from blastradius.parser.tracked import TRACKED_TYPES, file_digest
from blastradius.parser.values import (
    as_list as as_list, parse_policy_document as parse_policy_document,
    policy_statements as policy_statements, references as references,
)
from blastradius.parser.variable_files import ANY_VARIABLE, variable_file_values
from blastradius.parser.variables import apply_defaults, variable_defaults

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
    "aws_db_instance",
    "aws_rds_cluster_instance",
    "aws_redshift_cluster",
    "aws_lambda_function_url",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
    "aws_iam_user_policy_attachment",
    "aws_iam_group_policy_attachment",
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
    files = sorted(directory.glob("*.tf"))
    if not files:
        raise FileNotFoundError(f"No .tf files found in {directory}")
    config = _parse_files(files, source_dir=str(directory), variable_files=directory)
    if next(directory.glob("*.tf.json"), None) is not None:
        config.diagnostics.append(Diagnostic("UNSUPPORTED_HCL_JSON",
            "Terraform .tf.json files are not modeled; supply a full Terraform plan JSON."))
    return config


def _parse_files(files: Iterable[Path], source_dir: str, variable_files: Path | None = None) -> ParsedConfig:
    resources: List[TerraformResource] = []
    exposure_resources: List[TerraformResource] = []
    unsupported = set()
    diagnostics = []
    assumed: dict[tuple[str, str], dict[str, str]] = {}
    documents: list[tuple[Path, dict]] = []
    inventory: dict[str, str] = {}
    moved: dict[str, str] = {}
    definitions: dict[str, str] = {}
    total_bytes = 0
    resource_count = 0
    for file_count, file_path in enumerate(files, 1):
        if file_count > MAX_FILES:
            raise InputLimitError(f"Input exceeds {MAX_FILES} Terraform files")
        text = read_bounded(file_path)
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > MAX_INPUT_BYTES:
            raise InputLimitError(f"Terraform root exceeds {MAX_INPUT_BYTES} bytes")
        check_text_depth(text)
        try:
            document = hcl2.loads(text)
        except RecursionError as error:
            raise InputLimitError("HCL parser nesting budget exceeded") from error
        except UnexpectedInput as error:
            raise _syntax_error(file_path.name, text, error) from error
        check_structure(document)
        documents.append((file_path, document))
    defaults = variable_defaults([document for _, document in documents])
    for file_path, document in documents:
        _record_definitions(document, definitions)
        if document.get("module"):
            diagnostics.append(Diagnostic("UNEXPANDED_MODULE", "HCL modules are not downloaded or expanded.",
                                          source_file=file_path.name))
        for block in document.get("module", []):
            inventory.update({f"module.{_unquote(name)}": "module" for name in block})
        for block in document.get("moved", []):
            old, new = _address_literal(block.get("from")), _address_literal(block.get("to"))
            if old and new:
                moved[old] = new
        for block in document.get("resource", []):
            for raw_type, bodies in block.items():
                resource_count += len(bodies)
                if resource_count > MAX_RESOURCES:
                    raise InputLimitError(f"Input exceeds {MAX_RESOURCES} resources")
                resource_type = _unquote(raw_type)
                inventory.update({f"{resource_type}.{_unquote(name)}": resource_type for name in bodies})
                if resource_type not in SUPPORTED_TYPES:
                    if resource_type not in RULE_TYPES:
                        unsupported.add(resource_type)
                    if resource_type in INERT_TYPES:
                        diagnostics.extend(
                            Diagnostic("UNSUPPORTED_CONTROL", f"A policy on {resource_type} is not evaluated.",
                                       resource=f"{resource_type}.{_unquote(name)}", attribute="policy",
                                       source_file=file_path.name)
                            for name, body in bodies.items() if isinstance(body, dict) and "policy" in body)
                    if resource_type not in EXPOSURE_TYPES:
                        continue
                target = resources if resource_type in SUPPORTED_TYPES else exposure_resources
                for raw_name, body in bodies.items():
                    filled, used = apply_defaults(body, defaults)
                    resource = TerraformResource(
                        type=resource_type,
                        name=_unquote(raw_name),
                        attributes=_normalize(filled),
                        source_file=file_path.name,
                    )
                    target.append(resource)
                    assumed.update({(resource.address, name): names for name, names in used.items()})
        for block in document.get("data", []):
            for raw_type, bodies in block.items():
                if _unquote(raw_type) not in ("aws_iam_policy_document", "aws_caller_identity"):
                    continue
                for raw_name, body in bodies.items():
                    filled, used = apply_defaults(body, defaults)
                    policy_document = TerraformResource(
                        type=f"data.{_unquote(raw_type)}", name=_unquote(raw_name),
                        attributes=_normalize(filled), source_file=file_path.name,
                    )
                    exposure_resources.append(policy_document)
                    assumed.update({(policy_document.address, name): names for name, names in used.items()})
    blocks = read_blocks((path.name, document) for path, document in documents)
    compared = any(_unquote(kind) in TRACKED_TYPES for _, document in documents
                   for block in document.get("resource", []) for kind in block)
    if variable_files is not None and (assumed or compared or any(b.kind == "provider" and b.references for b in blocks.values())):
        overrides = variable_file_values(variable_files, defaults)
        for block in blocks.values():
            if block.kind == "variable":
                block.overrides = {**overrides.get(block.address.partition(".")[2], {}), **overrides.get(ANY_VARIABLE, {})}
        # What may override a default is part of the assumption: changing it is a change.
        for names in assumed.values():
            for name in names:
                found = {**overrides.get(name, {}), **overrides.get(ANY_VARIABLE, {})}
                if found:
                    names[name] += f" set by {json.dumps(found, sort_keys=True)}"
    tracked = {
        f"{_unquote(kind)}.{_unquote(name)}": file_digest(_unquote(kind), _unquote(name), body, blocks, inventory)
        for _, document in documents for block in document.get("resource", []) for kind, bodies in block.items()
        if _unquote(kind) in TRACKED_TYPES for name, body in bodies.items()}
    # Deterministic ordering keeps graphs and screenshots stable across runs.
    resources.sort(key=lambda r: (SUPPORTED_TYPES.index(r.type), r.name))
    config = ParsedConfig(resources=resources, source_dir=source_dir,
                          unsupported=sorted(unsupported), diagnostics=diagnostics,
                          exposure_resources=exposure_resources, assumed_defaults=assumed,
                          inventory=inventory, moved=moved, definitions=definitions,
                          blocks=blocks, commands=command_blocks(blocks), tracked=tracked)
    config.diagnostics = config_diagnostics(config)
    return config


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


_ADDRESS = re.compile(r"^\$\{([A-Za-z_][\w-]*\.[A-Za-z_][\w-]*)\}$")


def _address_literal(value: object) -> str:
    """A plain `type.name` address from a `moved` block; anything else is ignored."""
    match = _ADDRESS.match(value) if isinstance(value, str) else None
    return match.group(1) if match else ""
