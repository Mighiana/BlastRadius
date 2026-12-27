"""New versions of a program and of the AWS provider: everyday changes that open nothing themselves.

The network and the permissions stay as they are. What the new program does with them is not
checked, and the report says so.
"""

from __future__ import annotations

import json
import re
from typing import Any, Collection, Mapping, Optional

from blastradius.parser.blocks import Block
from blastradius.parser.traced import from_inputs, reached

_FUNCTION = "aws_lambda_function"
_CODE = frozenset({"runtime", "filename", "source_code_hash", "s3_key", "s3_object_version"})
_IMAGE = re.compile(r'(?<![\w.\\-])("?image"?\s*[=:]\s*)"((?:[^"\\$]|\$\{[^{}"]*\})*)"')
# What new servers start with. Not the image of an `aws_instance`: Terraform deletes the server and its disk.
_IMAGES = {("aws_launch_template", "image_id"), ("aws_launch_configuration", "image_id")}
_AMI = re.compile(r'"ami-[0-9a-f]+"')
_TAG = re.compile(r"(?:\$\{\s*((?:var|local)\s*\.\s*[A-Za-z_][\w-]*)\s*\}|[\w.-]{1,128})")
_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\Z")
# A name that says that the value opens something.
SECRET = re.compile(r"secret|passw|pwd|token|credential|private|api_?key|access_?key|auth|connection_?string|dsn|nonsensitive", re.IGNORECASE)
# Not `$${` and `%%{`, which stand for the characters themselves.
_EXPRESSION = re.compile(r"(?<!\$)(?:\$\$)*\$\{|(?<!%)(?:%%)*%\{")
_AWS = '"hashicorp/aws"'
_LIMIT = re.compile(r"(~>|>=|<=|!=|<|>|=)?\s*(\d+)((?:\.\d+)*)")

_LOCKED = re.compile(r'^provider "([^"\n]+)" \{\n(.*?)^\}', re.DOTALL | re.MULTILINE)
_LOCKED_VERSION = re.compile(r'^\s*version\s*=\s*"(\d+\.\d+\.\d+)"\s*$', re.MULTILINE)


def _repository(image: str) -> str:
    """The image without its version."""
    image = _DIGEST.sub("", image)
    name, colon, tag = image.rpartition(":")
    return name if colon and name and "/" not in tag and _TAG.fullmatch(tag) else image


def _images(value: Any) -> Optional[str]:
    """A text with every `image` in it cut down to its repository."""
    return _IMAGE.sub(lambda found: f'{found[1]}"{_repository(found[2])}"', value) if isinstance(value, str) else None


def _environment(value: Any) -> Optional[dict[str, Any]]:
    if value is None:
        return {}
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict) or value[0].keys() - {"variables", "__is_block__"}:
        return None
    found = value[0].get("variables", {})
    return {str(name).strip('"'): item for name, item in found.items()} if isinstance(found, dict) else None


def _literal(value: Any) -> bool:
    return value is None or isinstance(value, (int, float)) or isinstance(value, str) and value[:1] == '"' and not re.search(r"[$%]\{", value)


def new_program(kind: str, name: str, was: Any, now: Any, before: Mapping[str, Block], after: Mapping[str, Block],
                sources: Collection[str]) -> bool:
    """Whether this setting only says which version of a program runs, or gives it an ordinary value."""
    if kind == "aws_ecs_task_definition" and name == "container_definitions" or kind == _FUNCTION and name == "image_uri":
        old, new = (_images(value if name != "image_uri" else f"image = {value}") for value in (was, now))
        return old is not None and old == new and not reached(new, sources)
    if (kind, name) in _IMAGES:
        return all(isinstance(value, str) and (_AMI.fullmatch(value) or from_inputs(value, side))
                   for value, side in ((was, before), (now, after)))
    if kind != _FUNCTION:
        return False
    if name == "environment":
        sides = _environment(was), _environment(now)
        if sides[0] is None or sides[1] is None:
            return False
        for key in sides[0].keys() | sides[1].keys():
            old, new = sides[0].get(key), sides[1].get(key)
            if old == new and not reached(new, sources):
                continue
            if SECRET.search(key) or not (_literal(old) and _literal(new)):
                return False
        return True
    # A runtime can come from a variable. What the others name is the program, wherever it lies.
    return name in _CODE and (name != "runtime" or from_inputs(was, before) and from_inputs(now, after))


def _limits(version: Any) -> Optional[list[tuple[str, ...]]]:
    """What a version constraint says, without the minor version. None when it cannot be read."""
    if not isinstance(version, str) or version[:1] != '"':
        return None
    limits: list[tuple[str, ...]] = []
    for part in version.strip('"').split(","):
        found = _LIMIT.fullmatch(part.strip())
        if found is None:
            return None
        how = found[1] or "="
        # `~> 5` allows version 6, and `~> 5.0` does not. An upper limit has to stay as it is.
        limits.append((how, found[2], str(bool(found[3]))) if how in ("~>", ">=", ">", "=") else (how, found[2], found[3]))
    return limits


def newer_provider(was: Any, now: Any) -> bool:
    """Whether the `terraform` settings differ only in versions: of the AWS provider within one major version, and
    of Terraform itself and the providers of other services."""
    sides = []
    for body in (was, now):
        listed = body.get("required_providers", [{}]) if isinstance(body, dict) else None
        if not isinstance(listed, list) or len(listed) != 1 or not isinstance(listed[0], dict):
            return False
        limits, providers = None, {}
        for name, provider in listed[0].items():
            if not isinstance(provider, dict):
                return False
            source = str(provider.get("source", f'"hashicorp/{name.strip(chr(34))}"'))
            if name.strip('"') == "aws" or source.strip('"').endswith("/aws"):
                limits = _limits(provider.get("version")) if source == _AWS else None
                if limits is None:
                    limits = [(str(provider.get("version")),)]   # not a version that is understood: it has to stay
            elif re.fullmatch(r'"[\w./-]+"', source) is None or not isinstance(provider.get("version"), (str, type(None))):
                providers[name] = provider
                continue
            providers[name] = {**provider, "version": None}
        sides.append((limits, {**body, "required_version": None, "required_providers": [providers]}))
    return sides[0] == sides[1]


def locked_versions(text: str) -> Optional[str]:
    """The providers in `.terraform.lock.hcl`, with the major version of the AWS provider. None when it cannot be read."""
    found = []
    for name, body in _LOCKED.findall(text):
        version = _LOCKED_VERSION.search(body)
        if version is None:
            return None
        found.append(f"{name} {version[1].split('.')[0]}" if name.endswith("/hashicorp/aws")
                     else f"{name} {body}" if name.endswith("/aws") else name)
    return "\n".join(sorted(found)) if found and len(found) == text.count("provider ") else None


def same_providers(old: Optional[str], new: Optional[str]) -> bool:
    """Whether two lock files name the same providers. `other_files.lock_diagnostics` judges their checksums."""
    was, now = (locked_versions(text) if text else None for text in (old, new))
    return was is not None and was == now


def aws_provider_major(blocks: Optional[Mapping[str, Block]], lock_text: Optional[str] = None) -> Optional[int]:
    """Major version of `hashicorp/aws` when proven by `.terraform.lock.hcl` or `required_providers`."""
    if lock_text:
        for name, body in _LOCKED.findall(lock_text):
            if name.endswith("/hashicorp/aws"):
                version = _LOCKED_VERSION.search(body)
                if version:
                    return int(version[1].split(".")[0])
    for block in (blocks or {}).values():
        if block.type != "terraform" or not isinstance(block.body, dict):
            continue
        listed = block.body.get("required_providers")
        if not isinstance(listed, list):
            continue
        for entry in listed:
            aws = entry.get("aws") if isinstance(entry, dict) else None
            if not isinstance(aws, dict):
                continue
            source = str(aws.get("source") or "").strip('"')
            if source not in ("hashicorp/aws", "registry.terraform.io/hashicorp/aws"):
                continue
            limits = _limits(aws.get("version"))
            if not limits:
                continue
            if any(how in ("~>", ">=", "=") and int(major) >= 6 for how, major, _ in limits):
                return 6
            if any((how == "~>" and int(major) == 5 and minor == "True")
                   or (how == "<" and int(major) <= 6)
                   or (how in ("=", "<=") and int(major) < 6) for how, major, minor in limits):
                return 5
    return None


def output_name(block: Block) -> str:
    """The name of an output of the root folder, or nothing."""
    if block.kind != "other" or block.type != "output" or not isinstance(block.body, dict) or len(block.body) != 1:
        return ""
    [(name, body)] = block.body.items()
    return name if isinstance(body, dict) else ""


def described_output(old: Block, new: Block) -> bool:
    """The same output with another description, which only people read."""
    if not output_name(old) or output_name(old) != output_name(new):
        return False
    was, now = (block.body[output_name(block)] for block in (old, new))
    texts = [side.get("description", '""') for side in (was, now)]
    rest = [json.dumps({key: value for key, value in side.items() if key != "description"}, sort_keys=True, default=str)
            for side in (was, now)]
    return rest[0] == rest[1] and all(isinstance(text, str) and not _EXPRESSION.search(text) for text in texts)


def harmless_output(block: Block) -> bool:
    """A new output of the root folder: nobody reads it yet. Not one that shows a secret.

    What uses an output of a local module holds its value here, so a change of the output shows there."""
    if block.kind != "other" or block.type not in ("output", "module_output"):
        return False
    return not SECRET.search(str(block.body)) or block.type == "module_output" and '"sensitive": true' in json.dumps(block.body)
