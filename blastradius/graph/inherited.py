"""Coverage gaps that a change did not touch (specification section 5, Stage A).

A blocking diagnostic is *inherited* when the same gap exists on both sides and the
change as a whole is neutral: only tags, or a description with no security meaning,
changed on resources, to literal values, and no block was added or removed.
For a plan, `parser.plan_unchanged` answers instead, from the values that Terraform resolved.
Two identical inputs are not a change, so nothing is inherited there. This is
the only place that can turn REVIEW into SAFE, so every doubt answers "not inherited".
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any, Iterable, Mapping, Optional

from blastradius.parser.blocks import Block
from blastradius.parser.models import Diagnostic
from blastradius.security.rules import SENSITIVE_TAG_KEYS

TAG_ATTRIBUTES = ("tags", "tags_all")
# `description` is free text on these types. A security group is not listed: Terraform
# replaces the group when its description changes.
DESCRIPTION_TYPES = frozenset({"aws_iam_role", "aws_kms_key", "aws_lambda_function"})
_BY_TYPE = "UNSUPPORTED_RESOURCE"
_BY_MODULE = "UNEXPANDED_MODULE"
# The only gaps that can be inherited: a whole block the model does not read. A supported
# resource with a value that could not be read (a policy, a trust, a rule) always needs review.
INHERITABLE = frozenset({_BY_TYPE, _BY_MODULE})
# In a plan also these: the setting was read in full, only what lies behind it is not modeled.
_READ_IN_PLAN = frozenset({
    "UNMODELED_SG_HOP", "EXTERNAL_POLICY", "UNRESOLVED_RELATIONSHIP", "UNSUPPORTED_CONTROL",
    "UNSUPPORTED_IAM_SEMANTICS", "IAM_DENY_NOT_EVALUATED"})
_TAG_WORD = re.compile(r"tag", re.IGNORECASE)
_DESCRIPTION_USE = re.compile(r"\.\s*description\b")
_PLAIN_KEY = re.compile(r"[A-Za-z0-9 _-]+")


def _literal(value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return value is not None
    if isinstance(value, (int, float)):
        return True
    return (isinstance(value, str) and "${" not in value and "%{" not in value
            and value.startswith('"') and value.endswith('"'))


def _key(key: str) -> str:
    return key[1:-1] if len(key) >= 2 and key[0] == '"' and key[-1] == '"' else key


def _sensitive_key(key: str) -> bool:
    name = key.strip().lower()
    return name in SENSITIVE_TAG_KEYS or name == "sensitivity" or "dataclass" in name


def _tags_neutral(old: Any, new: Any) -> bool:
    """Both maps are written out, and no changed key can carry meaning for this tool or for AWS."""
    for value in (old, new):
        if value is None:
            continue
        if not isinstance(value, dict) or not all(_literal(item) for item in value.values()):
            return False
    before = {_key(k): v for k, v in (old or {}).items()}
    after = {_key(k): v for k, v in (new or {}).items()}
    changed = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    # Keys such as `kubernetes.io/cluster/x` or `aws:...` are read by controllers and services.
    return all(_PLAIN_KEY.fullmatch(key) and not _sensitive_key(key) for key in changed)


def _mentions(blocks: Mapping[str, Block], pattern: re.Pattern, skip: tuple[str, ...]) -> bool:
    """Whether any block uses `pattern` outside its own `skip` attributes."""
    for block in blocks.values():
        body = block.body
        if block.kind == "resource" and isinstance(body, dict):
            body = {key: value for key, value in body.items() if key not in skip}
        elif block.kind == "provider" and isinstance(body, dict):
            body = {key: value for key, value in body.items() if key != "default_tags"}
        if block.duplicate or pattern.search(json.dumps(body, sort_keys=True, default=str)):
            return True
    return False


def neutral_change(before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]]) -> bool:
    """Stage A: the same blocks on both sides, differing only in allowlisted literal attributes."""
    if before is None or after is None or before.keys() != after.keys():
        return False
    if any(block.duplicate for side in (before, after) for block in side.values()):
        return False   # an address defined twice, or an override file: which definition applies is not modeled
    tags_changed = description_changed = False
    for address, new in after.items():
        old = before[address]
        if old.fingerprint == new.fingerprint:
            continue
        if new.kind != "resource" or old.kind != "resource" or old.duplicate or new.duplicate:
            return False
        if not isinstance(old.body, dict) or not isinstance(new.body, dict):
            return False
        for name in old.body.keys() | new.body.keys():
            was, now = old.body.get(name), new.body.get(name)
            if was == now:
                continue
            if name in TAG_ATTRIBUTES and _tags_neutral(was, now):
                tags_changed = True
            elif name == "description" and new.type in DESCRIPTION_TYPES and _literal(was) and _literal(now):
                description_changed = True
            else:
                return False
    if not (tags_changed or description_changed):
        return False   # nothing changed: this is an analysis of one configuration, and its gaps stand
    # A tag that anything else reads (a policy condition, a data source filter, a selector, an
    # expression) is not neutral. Any other mention of tags in the input counts as such a reader.
    if tags_changed and any(_mentions(side, _TAG_WORD, TAG_ATTRIBUTES) for side in (before, after)):
        return False
    if description_changed and any(_mentions(side, _DESCRIPTION_USE, ()) for side in (before, after)):
        return False
    return True


def _closure(blocks: Mapping[str, Block], start: Iterable[str]) -> Optional[set[str]]:
    """The blocks and everything they depend on; None when that cannot be bounded or leaves the input."""
    seen: set[str] = set()
    pending = list(start)
    while pending:
        address = pending.pop()
        if address in seen:
            continue
        block = blocks.get(address)
        if block is None:
            continue   # a name with no block: nothing here to compare
        if block.everything or block.outside or block.duplicate or block.kind == "variable":
            # A variable's value can come from a .tfvars file or a -var flag, which are not read.
            return None
        seen.add(address)
        pending.extend(block.references)
    return seen


def _owners(diagnostic: Diagnostic, blocks: Mapping[str, Block]) -> list[str]:
    if diagnostic.resource:
        return [diagnostic.resource] if diagnostic.resource in blocks else []
    if diagnostic.code == _BY_TYPE:
        kind = diagnostic.message.rsplit(": ", 1)[-1]
        return [a for a, b in blocks.items() if b.kind == "resource" and b.type == kind]
    if diagnostic.code == _BY_MODULE:
        return [a for a, b in blocks.items() if b.kind == "module"]
    return []


def _same(diagnostic: Diagnostic) -> tuple[str, str, str, str]:
    return diagnostic.code, diagnostic.resource, diagnostic.attribute, diagnostic.message


def mark_inherited(
    before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]],
    before_diagnostics: list[Diagnostic], after_diagnostics: list[Diagnostic],
    unchanged_parts: frozenset[str] = frozenset(),
) -> tuple[list[Diagnostic], list[Diagnostic]]:
    """Both diagnostic lists, with `inherited=True` on the blocking gaps this change did not touch."""
    plan = before is None and after is None and bool(unchanged_parts)
    if not plan and not neutral_change(before, after):
        return before_diagnostics, after_diagnostics

    def unchanged(diagnostic: Diagnostic) -> bool:
        if plan:
            return (diagnostic.message.rsplit(": ", 1)[-1] in unchanged_parts if diagnostic.code == _BY_TYPE
                    else diagnostic.code in _READ_IN_PLAN and diagnostic.resource in unchanged_parts)
        if diagnostic.code not in INHERITABLE or before is None or after is None:
            return False
        owners = _owners(diagnostic, after)
        if not owners or sorted(owners) != sorted(_owners(diagnostic, before)):
            return False
        old, new = _closure(before, owners), _closure(after, owners)
        return old is not None and old == new and all(
            before[address].fingerprint == after[address].fingerprint for address in new)

    shared = ({_same(d) for d in before_diagnostics if d.blocks_analysis}
              & {_same(d) for d in after_diagnostics if d.blocks_analysis})
    inherited = {_same(d) for d in after_diagnostics if _same(d) in shared and unchanged(d)}
    return tuple(  # type: ignore[return-value]
        [replace(d, inherited=True) if d.blocks_analysis and _same(d) in inherited else d for d in side]
        for side in (before_diagnostics, after_diagnostics))
