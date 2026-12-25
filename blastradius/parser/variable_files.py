"""Values that `.tfvars` files beside the configuration give to variables.

The analysis keeps using the default of a variable: which file Terraform loads can
depend on the command line. These values only tell whether a change touches what may
override a default. They are kept as hashes, because variable files can hold secrets.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import hcl2

from blastradius.parser.blocks import names_a_file
from blastradius.parser.limits import MAX_FILES, MAX_INPUT_BYTES, InputLimitError, check_structure, check_text_depth

SUFFIXES = (".tfvars", ".tfvars.json")
NAMES_A_FILE = "file "   # before the hash of a value such as "./policy.json", whose content is not seen
ANY_VARIABLE = "*"   # a file that cannot be read as variables may set any of them
_SKIPPED_FOLDERS = ("node_modules",)


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def skipped_folder(name: str) -> bool:
    return name.startswith(".") or name in _SKIPPED_FOLDERS


def variable_file_paths(directory: Path) -> list[Path]:
    """Regular variable files in the folder and below it, such as `env/prod.tfvars`."""
    found: list[Path] = []
    for folder, names, files in os.walk(directory):
        names[:] = sorted(n for n in names if not skipped_folder(n))
        found.extend(Path(folder, name) for name in sorted(files) if name.endswith(SUFFIXES))
        if len(found) > MAX_FILES:
            raise InputLimitError(f"Input exceeds {MAX_FILES} variable files")
    return [path for path in found if not path.is_symlink() and path.is_file()]   # a link can lead outside


def _values(path: Path, raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
        check_text_depth(text)
        if path.name.endswith(".json"):
            values = json.loads(text)
            if not isinstance(values, dict):
                raise ValueError("not an object")
            # The same form as an HCL literal, so that it can be compared with a default.
            values = {name: _as_hcl(value) for name, value in values.items()}
        else:
            values = {name: value for name, value in hcl2.loads(text).items() if not name.startswith("__")}
        check_structure(values)
        return values
    except (Exception, RecursionError):   # not valid: any change to it counts for every variable
        return {ANY_VARIABLE: hashlib.sha256(raw).hexdigest()}


def _as_hcl(value: Any) -> Any:
    if isinstance(value, str):
        return f'"{value}"'
    if isinstance(value, list):
        return [_as_hcl(item) for item in value]
    if isinstance(value, dict):
        return {key: _as_hcl(item) for key, item in value.items()}
    return value


def variable_file_values(directory: Path, defaults: dict[str, Any]) -> dict[str, dict[str, str]]:
    """`{variable: {file: hash of its value}}`, without values that repeat the default."""
    result: dict[str, dict[str, str]] = {}
    total = 0
    for path in variable_file_paths(directory):
        with path.open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
        total += len(raw)
        if total > MAX_INPUT_BYTES:
            raise InputLimitError(f"Variable files exceed {MAX_INPUT_BYTES} bytes")
        for name, value in _values(path, raw).items():
            if name not in defaults or value != defaults[name]:
                result.setdefault(name, {})[path.relative_to(directory).as_posix()] = (
                    NAMES_A_FILE if names_a_file(value) else "") + _hash(value)
    return result
