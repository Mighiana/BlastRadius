"""Coverage gaps that a change did not touch (specification section 5, Stage A).

A blocking diagnostic is *inherited* when the same gap exists on both sides and the
change as a whole is neutral: only plain tags and settings that cannot affect what is
reachable changed (`parser/harmless.py`), to literal values, and no block was added or removed.
For a plan, `harmless_change` answers instead, from the values that Terraform resolved.
Two identical inputs are not a change, so nothing is inherited there. This is
the only place that can turn REVIEW into SAFE, so every doubt answers "not inherited".
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any, Container, Iterable, Iterator, Mapping, Optional

from blastradius.parser.blocks import Block
from blastradius.parser.harmless import START_SCRIPTS, TAG_ATTRIBUTES, decoded, harmless_new, harmless_setting, neutral_tags, readable
from blastradius.parser.models import Diagnostic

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
_FROM_A_FILE = re.compile(r"file\w*\s*\(")
# What may follow a resource name in an expression: an index or a splat, then one setting.
_SETTING = re.compile(r"(?:\s*\[[^\[\]]*\]|\s*\.\s*(?:\*|\d+))*\s*\.\s*([A-Za-z_]\w*)")


def _literal(value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return value is not None
    if isinstance(value, (int, float)):
        return True
    return (isinstance(value, str) and "${" not in value and "%{" not in value
            and value.startswith('"') and value.endswith('"'))


def _key(key: str) -> str:
    return key[1:-1] if len(key) >= 2 and key[0] == '"' and key[-1] == '"' else key


def _tags_neutral(old: Any, new: Any) -> bool:
    """Both maps are written out, and no changed key can carry meaning for this tool or for AWS."""
    for value in (old, new):
        if value is None:
            continue
        if not isinstance(value, dict) or not all(_literal(item) for item in value.values()):
            return False
    return neutral_tags({_key(k): v for k, v in (old or {}).items()}, {_key(k): v for k, v in (new or {}).items()})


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


def _reads(blocks: Mapping[str, Block], changed: Mapping[str, set[str]]) -> bool:
    """Whether any expression uses a changed setting, or a changed resource in a way that does not name one setting."""
    for block in blocks.values():
        body = {k: v for k, v in block.body.items() if k != "depends_on"} if isinstance(block.body, dict) else block.body
        for text in _strings(body):
            for address, settings in changed.items():
                name = r"\s*\.\s*".join(map(re.escape, address.split(".", 1)))
                for found in re.finditer(rf"(?<![\w.-]){name}(?![\w-])", text):
                    setting = _SETTING.match(text, found.end())
                    if setting is None or setting[1] in settings:
                        return True
    return False


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value


def _harmless_block(block: Block, added: Container[str]) -> bool:
    if block.kind != "resource" or not isinstance(block.body, dict) or not all(
            _tags_neutral(None, block.body[name]) for name in TAG_ATTRIBUTES if name in block.body):
        return False
    values = {name: [item.strip('"') if isinstance(item, str) else item for item in value] if isinstance(value, list) else value
              for name, value in block.body.items()}
    bucket = re.fullmatch(r"\$\{(aws_s3_bucket\.[\w-]+)\.(?:id|bucket)\}", str(values.get("bucket")))
    return harmless_new(block.type, values.keys() - {"depends_on"}, values, bucket is not None and bucket[1] in added)


def _hidden_tag_reader(blocks: Mapping[str, Block]) -> bool:
    """Whether a start script or an encoded text reads tags, or could do so out of sight."""
    for block in blocks.values():
        for text in _strings(block.body):
            if _TAG_WORD.search(decoded(text[1:-1] if text[:1] == text[-1:] == '"' else text)):
                return True
        for name in START_SCRIPTS & (block.body.keys() if isinstance(block.body, dict) else set()):
            script = block.body[name]
            if not isinstance(script, str) or _FROM_A_FILE.search(script) or not readable(script.strip('"')):
                return True
    return False


def neutral_change(before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]]) -> bool:
    """Stage A: the same blocks, differing only in allowlisted literal attributes, and new ones that open nothing."""
    if before is None or after is None or before.keys() - after.keys():
        return False
    if any(block.duplicate for side in (before, after) for block in side.values()):
        return False   # an address defined twice, or an override file: which definition applies is not modeled
    settings: set[str] = set()
    changed: dict[str, set[str]] = {}
    added = [after[address] for address in after.keys() - before.keys()]
    if not all(_harmless_block(block, after.keys() - before.keys()) for block in added):
        return False
    tags_changed = any(set(block.body) & set(TAG_ATTRIBUTES) for block in added)
    for address, old in before.items():
        new = after[address]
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
            changed.setdefault(address, set()).add(name)
            if name in TAG_ATTRIBUTES and _tags_neutral(was, now):
                tags_changed = True
            elif harmless_setting(new.type, name, was, now) and all(v is None or _literal(v) for v in (was, now)):
                settings.add(name)
            else:
                return False
    if not (tags_changed or settings or added):
        return False   # nothing changed: this is an analysis of one configuration, and its gaps stand
    # A tag that anything else reads (a policy condition, a data source filter, a selector, an
    # expression) is not neutral. Any other mention of tags in the input counts as such a reader.
    if tags_changed and any(_mentions(side, _TAG_WORD, TAG_ATTRIBUTES) or _hidden_tag_reader(side) for side in (before, after)):
        return False
    if any(_reads(side, changed) for side in (before, after)):
        return False
    if settings:
        read = re.compile(rf"\.\s*(?:{'|'.join(sorted(settings))})\b")
        return not any(_mentions(side, read, ()) for side in (before, after))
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
    harmless_plan: bool = False,
) -> tuple[list[Diagnostic], list[Diagnostic]]:
    """Both diagnostic lists, with `inherited=True` on the blocking gaps this change did not touch."""
    plan = before is None and after is None and harmless_plan
    if not plan and not neutral_change(before, after):
        return before_diagnostics, after_diagnostics

    def unchanged(diagnostic: Diagnostic) -> bool:
        if plan:
            return diagnostic.code in INHERITABLE | _READ_IN_PLAN
        if diagnostic.code not in INHERITABLE or before is None or after is None:
            return False
        owners = _owners(diagnostic, after)
        if not owners or sorted(owners) != sorted(_owners(diagnostic, before)):
            return False
        old, new = _closure(before, owners), _closure(after, owners)
        return old is not None and old == new   # `neutral_change` compared what is in them

    shared = ({_same(d) for d in before_diagnostics if d.blocks_analysis}
              & {_same(d) for d in after_diagnostics if d.blocks_analysis})
    inherited = {_same(d) for d in after_diagnostics if _same(d) in shared and unchanged(d)}
    return tuple(  # type: ignore[return-value]
        [replace(d, inherited=True) if d.blocks_analysis and _same(d) in inherited else d for d in side]
        for side in (before_diagnostics, after_diagnostics))
