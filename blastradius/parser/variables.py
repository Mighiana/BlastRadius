"""Literal defaults of `variable` blocks, substituted into raw parsed HCL.

Only `var.name` on its own or inside a plain quoted string or heredoc is replaced.
Nothing is evaluated: a variable inside a function or operator stays unresolved.
A `.tfvars` file that Terraform loads by itself replaces a default.
Both are assumptions, since a -var flag or another file can override them, so
every use in a security-relevant setting is recorded.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Callable, Optional

from blastradius.parser.expression import ExpressionError, evaluate_expression
from blastradius.parser.limits import InputLimitError
from blastradius.parser.provider_tags import marks_data, says_sensitive
from blastradius.parser.traced import layers_of, split_arguments

_WHOLE = re.compile(r"\$\{\s*var\.([A-Za-z_][\w-]*)\s*\}")
_EMBEDDED = re.compile(r"(?<!\$)\$\{\s*var\.([A-Za-z_][\w-]*)\s*\}")
# Text that would change the structure of the string it is placed in.
_UNSAFE_TEXT = re.compile(r'[\\"\r\n]|\$\{|%\{')
_SECRET_VALUE = re.compile(r"secret|passw|pwd|token|credential|private[ _-]?key|(?:api|access)[_-]?key|connection_string|"
                           r"(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_|github_pat_|\bsk-|eyJ[\w-]+\.|://[^/\s]+:[^/\s]+@", re.I)
# These decide whether a block exists at all, so a default must not hide one.
_META_ARGUMENTS = ("count", "for_each", "dynamic")


def variable_defaults(documents: list[dict], assignments: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Raw literal defaults by variable name; ambiguous or non-literal ones are left out."""
    defaults: dict[str, Any] = {}
    seen: set[str] = set()
    for document in documents:
        for block in document.get("variable", []):
            for raw_name, body in block.items():
                name = raw_name.strip('"')
                if name in seen:
                    defaults.pop(name, None)
                elif isinstance(body, dict):
                    # Object conversion can add optional defaults and discard undeclared keys.
                    default = body.get("default")
                    if assignments and name in assignments:
                        default = assignments[name]
                        if body.get("sensitive") or _SECRET_VALUE.search(name) or _SECRET_VALUE.search(str(_without_classes(default))):
                            default = None
                    if is_literal(default) and not re.search(r"\bobject\s*\(", str(body.get("type"))):
                        defaults[name] = default
                seen.add(name)
    return defaults


def _without_classes(value: Any) -> Any:
    """A tag such as `Classification = "secret"` says what kind of data it is. It is no secret itself."""
    return {k: v for k, v in value.items() if not marks_data(k.strip('"'))} if isinstance(value, dict) else value


def is_literal(value: Any) -> bool:
    if isinstance(value, str):
        return value.startswith(('"', "<<")) and "${" not in value and "%{" not in value
    if isinstance(value, list):
        return all(map(is_literal, value))
    if isinstance(value, dict):
        return all("${" not in k and "%{" not in k and is_literal(v) for k, v in value.items())
    return isinstance(value, (bool, int)) or isinstance(value, float) and math.isfinite(value)


def apply_defaults(body: dict, defaults: dict[str, Any]) -> tuple[dict, dict[str, dict[str, str]]]:
    """`body` with defaults filled in, and per attribute what each used variable assumed."""
    if not defaults:
        return body, {}
    result: dict = {}
    used: dict[str, dict[str, str]] = {}
    for key, value in body.items():
        names: dict[str, str] = {}
        result[key] = value if key.strip('"') in _META_ARGUMENTS else _fill(value, defaults, names)
        if names:
            used[key.strip('"')] = names
    if used:
        # Fingerprint the whole block: the same variable moved to another port is a change.
        source = json.dumps(body, sort_keys=True, default=str)
        used = {key: {name: f"{default} in {source}" for name, default in names.items()} for key, names in used.items()}
    return result, used


def merged(value: Any, matters: Optional[Callable[[str], bool]] = None) -> Any:
    """`merge({...}, {...})` as one map, when every map in it is written out. Later keys win.

    With `matters`, a map may hold values that cannot be read, as long as none of its keys matters.
    """
    inner = re.fullmatch(r"\$\{\s*merge\((.*)\)\s*\}", value, re.DOTALL) if isinstance(value, str) else None
    parts = split_arguments(inner[1]) if inner else None
    if not parts:
        return value
    result: dict[str, Any] = {}
    for part in parts:
        try:
            found, problems = evaluate_expression(part)
        except (ExpressionError, InputLimitError):
            return value
        if (problems and matters and isinstance(found, dict) and not any(problem.in_key for problem in problems)
                and not any(matters(str(key)) for key in found)):
            continue
        if problems or not isinstance(found, dict) or any(isinstance(v, (dict, list)) for v in found.values()):
            return value
        result.update({str(key): f'"{item}"' if isinstance(item, str) else item for key, item in found.items()})
    return result


def merged_tags(value: Any) -> Any:
    """The tags of a bucket as one map, as far as they say whether its data is sensitive.

    `merge(var.tags, { sensitive = "true" })` marks the bucket whatever `var.tags` holds. The other
    way round `var.tags` could say something else, so the expression stays as it is.
    """
    plain = merged(value)
    if plain is not value or not isinstance(value, str):
        return plain
    result: dict[str, Any] = {}
    hidden = False
    for layer in layers_of(value, {}):
        if isinstance(layer, str) or any(not re.fullmatch(r"[\w .:/=+@-]*", key) for key in layer):
            hidden, result = True, {}
            continue
        result.update({key: text if text.startswith('"') and text.endswith('"') else {"true": True, "false": False}.get(text, "${" + text + "}")
                       for key, text in layer.items()})
    if hidden and not any("${" not in str(text) and says_sensitive(key, str(text).strip('"')) for key, text in result.items()):
        return value
    return result


def _fill(value: Any, defaults: dict[str, Any], used: dict[str, str]) -> Any:
    if isinstance(value, dict):
        return {k: _fill(v, defaults, used) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, defaults, used) for v in value]
    if not isinstance(value, str) or "var." not in value:
        return value
    whole = _WHOLE.fullmatch(value)
    if whole:
        if whole[1] not in defaults:
            return value
        used[whole[1]] = json.dumps(defaults[whole[1]], sort_keys=True)
        return defaults[whole[1]]
    if not value.startswith(('"', "<<")):
        return value

    def embed(match: re.Match) -> str:
        default = defaults.get(match[1])
        if isinstance(default, bool):
            text = str(default).lower()
        elif isinstance(default, (int, float)):
            text = str(default)
        elif isinstance(default, str) and default.startswith('"'):
            text = default[1:-1]
        else:
            return match[0]
        if _UNSAFE_TEXT.search(text):
            return match[0]
        used[match[1]] = json.dumps(default)
        return text

    return _EMBEDDED.sub(embed, value)
