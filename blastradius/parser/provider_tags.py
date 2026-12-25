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

from typing import Any, Mapping, Optional

SENSITIVE_TAG_KEYS = ("sensitive", "blastradius_sensitive")


def marks_data(key: str) -> bool:
    """Whether a tag with this key can say that data is sensitive."""
    name = key.strip().lower()
    return name in SENSITIVE_TAG_KEYS or name == "sensitivity" or "dataclass" in name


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
        return "${dynamic.default_tags}" if written else None
    blocks = body["default_tags"]
    if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict):
        return "${default_tags}"
    return blocks[0].get("tags")


def with_defaults(own: Any, given: Any) -> Any:
    """The tags of a bucket with those of its provider. Both are normalized; text is a value nobody could read."""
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
