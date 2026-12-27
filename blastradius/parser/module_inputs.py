"""Inputs of registry modules that do the same as a harmless setting of one resource.

A registry module is not read, so a changed input asks for review. For the inputs in `TABLE` the
source of the module was read (`scripts/derive_module_inputs.py`): the input goes straight to
the setting of the same name and is used for nothing else. Only the versions in `READ` count:
a version between two of them that was never released, or was released later, was not read.
"""

from __future__ import annotations

import re
from typing import Optional

from blastradius.parser.module_inputs_table import READ, TABLE

_SOURCE = re.compile(r"(?:registry\.terraform\.io/)?(terraform-aws-modules/[a-z0-9-]+/aws)"
                     r"(?://([A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*))?")
_NUMBER = r"(0|[1-9][0-9]*)"
# As `pinned_module` reads an exact version (`= ` and `v` allowed), but stricter: all three numbers,
# no pre-release and no leading zero. Terraform ignores spaces around it.
_VERSION = re.compile(rf"(?:=\s*)?v?{_NUMBER}\.{_NUMBER}\.{_NUMBER}")

def exact_version(version: object) -> Optional[tuple[int, int, int]]:
    """The three numbers of one released version. A range or a pre-release is not one."""
    match = _VERSION.fullmatch(version.strip(" ")) if isinstance(version, str) else None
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
    if number not in READ.get(match[1], ()):
        return None   # between two versions that were read is not the same as read
    for low, high, resource_type, setting in TABLE.get(match[0].removeprefix("registry.terraform.io/"), {}).get(name, ()):
        if low <= number <= high:
            return resource_type, setting
    return None
