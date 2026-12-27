"""Tags that a provider gives to all its resources (`default_tags`), where they mark a bucket as sensitive.

    provider "aws" {
      default_tags {
        tags = { DataClassification = "confidential" }
      }
    }

Only tags that can mark sensitive data are passed on: nothing here reads another one. A tag that
the bucket sets itself wins over a default with the same key, as in AWS.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping, Optional

# Keys are compared without case, spaces, `_`, `-` and what stands before the last `:` or `/`:
# `acme:data-classification`, `Data Classification` and `DataClassification` are the same key.
_YES_KEYS = frozenset({
    "sensitive", "blastradiussensitive", "sensitivedata", "containssensitivedata",
    "pii", "containspii", "haspii", "phi", "containsphi", "hasphi"})
_CLASS_KEYS = frozenset({"classification", "informationclassification", "infoclassification", "securityclassification",
                         "sensitivity", "datasensitivity", "confidentiality", "dataconfidentiality"})
_YES = frozenset({"true", "yes", "1"})
_CLASSES = frozenset({"pii", "phi", "pci", "hipaa", "secret", "confidential", "restricted", "sensitive"})
_LEVELS = frozenset({"high", "critical"})
_NOT = frozenset({"non", "not", "no"})


def _short(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", re.split(r"[:/]", key.strip().lower())[-1])


def marks_data(key: str) -> bool:
    """Whether a tag with this key can say that data is sensitive."""
    name = _short(key)
    return name in _YES_KEYS or name in _CLASS_KEYS or "dataclass" in name or "dataclass" in key.lower()


def says_sensitive(key: str, value: Any) -> bool:
    """Whether this tag says that data is sensitive: `Sensitive = "true"`, `Classification = "Highly Confidential"`."""
    if not marks_data(key):
        return False
    name, text = _short(key), str(value).strip().lower()
    if name in _YES_KEYS:
        return text in _YES
    meant = _CLASSES | _LEVELS if "sensitivity" in name or "confidentiality" in name else _CLASSES
    words = re.findall(r"[a-z0-9]+", text)
    # `non-sensitive` is not sensitive. `Confidential, not for partners` is.
    return any(word in meant and before not in _NOT for before, word in zip(["", *words], words))


def decisive(tags: Any) -> Any:
    """The part of a bucket's tags that decides whether its data is sensitive: the only part that has to be known."""
    if not isinstance(tags, dict):
        return tags
    if any("${" not in f"{key}{value}" and says_sensitive(str(key), str(value).strip('"')) for key, value in tags.items()):
        return {}
    return {key: value for key, value in tags.items()
            if marks_data(str(key)) or not re.fullmatch(r"[\w .:/=+@-]*", str(key).strip('"'))}


def provider_name(value: Any) -> str:
    """The provider that a resource names: `aws.other`, or `aws` when it names none."""
    return value.strip('"').removeprefix("${").removesuffix("}").strip() if isinstance(value, str) else "aws"


def default_tags(body: Any) -> Any:
    """What a provider block writes as its default tags; None when it writes none."""
    if not isinstance(body, dict):
        return None
    if "default_tags" not in body:
        dynamic = body.get("dynamic")
        written = any("default_tags" in str(name) for block in (dynamic if isinstance(dynamic, list) else [])
                      if isinstance(block, dict) for name in block)
        return str(dynamic) if written else None
    blocks = body["default_tags"]
    if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict):
        return str(blocks)
    return blocks[0].get("tags")


def readable(tags: Any) -> Any:
    """Normalized default tags, or a text that counts as a value nobody could read. Another value gives another text."""
    if isinstance(tags, dict) and all(re.fullmatch(r"[\w .:/=+@-]*", str(key)) for key in tags):
        return tags
    return f"default_tags({hashlib.sha256(repr(tags).encode()).hexdigest()[:16]})"


def with_defaults(own: Any, given: Any) -> Any:
    """The tags of a bucket with those of its provider. Both are normalized; see `readable` for text."""
    if given is None or own is not None and not isinstance(own, dict):
        return own
    tags: Mapping[str, Any] = own or {}
    if not isinstance(given, dict):
        # The unread tags could hold a marker. One that the bucket writes itself stays as it is.
        return own if any(map(marks_data, tags)) else given
    marks = {key: value for key, value in given.items() if marks_data(str(key))}
    return {**marks, **tags} if marks else own


def with_all_tags(tags: Optional[Mapping[str, Any]], every: Any) -> Optional[Mapping[str, Any]]:
    """The same for a plan, where `tags_all` already holds both."""
    found = with_defaults(tags, every if isinstance(every, dict) else None)
    return found if isinstance(found, dict) else tags
