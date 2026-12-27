"""Names and texts inside a block or a policy that only people read.

The name of a policy statement (`Sid`), of a backup rule or the text of a fixed answer decides
nothing. Everything around it must be exactly the same, and the text itself must stand in the
files: a text from somewhere else could show a secret to everybody.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping, Optional

from blastradius.parser.blocks import Block
from blastradius.parser.expression import ExpressionError, evaluate_expression, jsonencode_argument

DOCUMENT = "aws_iam_policy_document"
_POLICIES = frozenset({"policy", "assume_role_policy"})
_IMAGES = "aws_ecr_lifecycle_policy"
_ANSWER = ("fixed_response", "message_body")
# The setting that holds the blocks, and where the text is inside one of them.
_TEXTS: Mapping[tuple[str, str], tuple[str, ...]] = {
    ("aws_backup_plan", "rule"): ("rule_name",),
    ("aws_lb_listener", "default_action"): _ANSWER,
    ("aws_alb_listener", "default_action"): _ANSWER,
    ("aws_lb_listener_rule", "action"): _ANSWER,
    ("aws_alb_listener_rule", "action"): _ANSWER,
}
# These put documents together by the names of their statements: the same name replaces a statement.
_MERGES = frozenset({"source_json", "override_json", "source_policy_documents", "override_policy_documents"})


def _plain(value: Any) -> bool:
    return isinstance(value, str) and "${" not in value and "%{" not in value


def _without(value: Any, path: tuple[str, ...]) -> Optional[Any]:
    """The blocks without the text at `path`; None when one of these texts is not written out."""
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        return None
    result = []
    for item in value:
        item = dict(item)
        if path[0] in item:
            if len(path) == 1:
                if not _plain(item.pop(path[0])):
                    return None
            else:
                inner = _without(item[path[0]], path[1:])
                if inner is None:
                    return None
                item[path[0]] = inner
        result.append(item)
    return result


def _same(old: Any, new: Any) -> bool:
    return old is not None and json.dumps(old, sort_keys=True, default=str) == json.dumps(new, sort_keys=True, default=str)


def _policy(value: Any, holder: str, label: str) -> Optional[Any]:
    """A `jsonencode({...})` that was read in full, without the labels of its statements or rules."""
    argument = jsonencode_argument(value) if isinstance(value, str) else None
    if argument is None or "$${" in argument or "%%{" in argument:
        return None   # after reading, the text `${aws_x.y.arn}` looks the same as the name of that resource
    try:
        policy, problems = evaluate_expression(argument)
    except ExpressionError:
        return None
    if problems or not isinstance(policy, dict) or holder not in policy:
        return None
    statements = policy[holder]
    rest = _without(statements if isinstance(statements, list) else [statements], (label,))
    return None if rest is None else {**policy, holder: rest}


def only_labels(kind: str, name: str, old: Any, new: Any) -> bool:
    """Whether the two values of this setting differ in nothing but names and texts for people."""
    path = _TEXTS.get((kind, name))
    if path is not None:
        return _same(_without(old, path), _without(new, path))
    if name not in _POLICIES or not kind.startswith("aws_"):
        return False
    words = ("rules", "description") if kind == _IMAGES else ("Statement", "Sid")
    return _same(_policy(old, *words), _policy(new, *words))


def renamed_statements(address: str, before: Mapping[str, Block], after: Mapping[str, Block]) -> Optional[set[tuple[str, str]]]:
    """Which policies use this policy document, when only the names of its statements changed. Otherwise None.

    The document may only be used as a whole policy. Anything else, such as a digest of its text or
    another document that is put together with it, can notice a new name.
    """
    old, new = before[address], after[address]
    if old.type != DOCUMENT or not isinstance(old.body, dict) or not isinstance(new.body, dict) or old.references != new.references:
        return None
    if not _same({k: v for k, v in old.body.items() if k != "statement"}, {k: v for k, v in new.body.items() if k != "statement"}):
        return None
    if (old.body.keys() | new.body.keys()) & _MERGES or not _same(
            _without(old.body.get("statement"), ("sid",)), _without(new.body.get("statement"), ("sid",))):
        return None
    whole = re.compile(rf"\$\{{\s*{re.escape(address)}\.json\s*\}}")
    named = re.compile(rf"(?<![\w.-]){re.escape(address)}(?![\w-])")
    users: set[tuple[str, str]] = set()
    for side in (before, after):
        for user in side.values():
            if not named.search(re.sub(r"\s*\.\s*", ".", json.dumps(user.body, default=str))):
                continue
            if user.kind != "resource" or not isinstance(user.body, dict):
                return None
            for name, value in user.body.items():
                if isinstance(value, str) and whole.fullmatch(value) and name in _POLICIES:
                    users.add((user.address, name))
                elif name != "depends_on" and named.search(re.sub(r"\s*\.\s*", ".", json.dumps(value, default=str))):
                    return None
    return users
