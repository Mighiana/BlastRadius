"""Inputs of registry modules that do the same as a harmless setting of one resource.

A registry module is not read, so a changed input asks for review. For the inputs in `TABLE` the
source of the module was read (`scripts/derive_module_inputs.py`): the input goes straight to
the setting of the same name and is used for nothing else. Only versions that were read count.
"""

from __future__ import annotations

import re
from typing import Optional

from blastradius.parser.module_inputs_table import TABLE

_SOURCE = re.compile(r"(?:registry\.terraform\.io/)?(terraform-aws-modules/[a-z0-9-]+/aws)(?://([\w./-]+?))?/*")
_VERSION = re.compile(r"\s*=?\s*v?(\d+)\.(\d+)\.(\d+)\s*")


def exact_version(version: object) -> Optional[tuple[int, int, int]]:
    """The three numbers of one released version. A range or a pre-release is not one."""
    match = _VERSION.fullmatch(version) if isinstance(version, str) else None
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def harmless_input(source: object, version: object, name: str) -> Optional[tuple[str, str]]:
    """The resource type and setting that this input of a registry module sets, or None.

    `source` and `version` are the literal values of the module call. None also means not known:
    another module, a version that was not read, a range, or an input that does more.
    """
    match = _SOURCE.fullmatch(source) if isinstance(source, str) else None
    number = exact_version(version)
    if not match or number is None:
        return None
    path = "/".join(part for part in (match[2] or "").split("/") if part not in ("", "."))
    if ".." in path.split("/"):
        return None
    for low, high, resource_type, setting in TABLE.get(f"{match[1]}//{path}" if path else match[1], {}).get(name, ()):
        if low <= number <= high:
            return resource_type, setting
    return None
