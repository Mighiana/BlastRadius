"""Coverage gaps that a change did not touch (specification section 5, Stage A).

A blocking diagnostic is *inherited* when the same gap exists on both sides and the
change as a whole is neutral: only plain tags and settings that cannot affect what is
reachable changed (`parser/harmless.py`), to literal values, variables or locals, and no block
was added or removed, except new resources that open nothing. A variable or local that changed
is followed to every setting that uses it (`parser/traced.py`).
For a plan, `harmless_change` answers instead, from the values that Terraform resolved.
Two identical inputs are the smallest change of all, and follow the same rules. This is
the only place that can turn REVIEW into SAFE, so every doubt answers "not inherited".

A policy or rule that could not be read counts too. What it allows is not known, but it allows
the same before and after, and nothing it refers to has changed. The exception is a change of tags:
a policy can give access to everything with a certain tag, so beside such a change a policy that
nobody can see is not inherited.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import replace
from typing import Any, Container, Iterable, Iterator, Mapping, Optional

from blastradius.parser.blocks import Block, floating_module, in_any_order, pinned_module, ranged_module, without_program
from blastradius.parser.coverage import VARIABLE_DEFAULT
from blastradius.parser.expression import ExpressionError, evaluate_expression, jsonencode_argument
from blastradius.parser.harmless import (
    COUNTS, DESCRIPTION_TYPES, HARMLESS_SETTINGS, LB_ALIASES, ONLY_COPIES, OUTGOING, START_SCRIPTS, TAG_ATTRIBUTES,
    SCHEDULES, decoded, harmless_new, harmless_setting, not_less_often, only_described, readable)
from blastradius.parser.labels import DOCUMENT, only_labels, renamed_statements
from blastradius.parser.models import Diagnostic
from blastradius.parser.module_inputs import harmless_input
from blastradius.parser.no_access import gives_no_access, value_matters
from blastradius.parser.plan_addresses import without_keys
from blastradius.parser.program import described_output, harmless_output, new_program, newer_provider, output_name
from blastradius.parser.protection import equal_setting, renamed_rules
from blastradius.parser.traced import SOURCES, changed_sources, from_inputs, reached, retagged, same_value, without_names
from blastradius.parser.variable_files import _digest as _var_digest

_BY_TYPE = "UNSUPPORTED_RESOURCE"
_BY_MODULE = "UNEXPANDED_MODULE"
UNSEEN_VALUES = "VARIABLE_VALUES_TAKEN_AS_UNCHANGED"
PROGRAM = "PROGRAM_NOT_CHECKED"
MODULE_VERSION = "MODULE_VERSION_NOT_FIXED"
# A whole block that the model does not read.
INHERITABLE = frozenset({_BY_TYPE, _BY_MODULE})
# In Terraform files also a value of one resource that could not be read. Not in this list: whatever
# concerns the analysis as a whole, such as a limit that was reached.
_ONE_RESOURCE = frozenset({
    "UNRESOLVED_EXPRESSION", "INVALID_INGRESS", "UNRESOLVED_RELATIONSHIP", "UNRESOLVED_REFERENCE", "EXTERNAL_POLICY",
    "UNMODELED_SG_HOP", "UNEXPANDED_RESOURCE", "INVALID_POLICY", "IAM_POLICY_EXPRESSION_UNRESOLVED",
    "RESOURCE_POLICY_UNRESOLVED", "TRUST_POLICY_UNRESOLVED", "UNSUPPORTED_CONTROL", "UNSUPPORTED_IAM_SEMANTICS",
    "IAM_DENY_NOT_EVALUATED", "INVALID_ACL"})
# What such a gap can hide: a policy whose content nobody sees, or a link to one.
_HIDDEN_POLICY = frozenset({
    "EXTERNAL_POLICY", "INVALID_POLICY", "IAM_POLICY_EXPRESSION_UNRESOLVED", "RESOURCE_POLICY_UNRESOLVED", "TRUST_POLICY_UNRESOLVED"})
_MAY_HIDE_A_POLICY = frozenset({
    "UNRESOLVED_EXPRESSION", "UNRESOLVED_RELATIONSHIP", "UNRESOLVED_REFERENCE", "UNEXPANDED_RESOURCE", "UNSUPPORTED_CONTROL"})
# In a plan also these: the setting was read in full, only what lies behind it is not modeled.
# A plan lists every instance of a module or of `count`/`for_each` with its values.
_READ_IN_PLAN = frozenset({
    "UNEXPANDED_RESOURCE", "UNMODELED_SG_HOP", "EXTERNAL_POLICY", "UNRESOLVED_RELATIONSHIP", "UNSUPPORTED_CONTROL",
    "UNSUPPORTED_IAM_SEMANTICS", "IAM_DENY_NOT_EVALUATED"})
# A gap at a policy whose text can still be read as a whole, with every tag in it.
_READ_ELSEWHERE = frozenset({"UNEXPANDED_RESOURCE", "UNRESOLVED_REFERENCE", "UNRESOLVED_EXPRESSION", "RESOURCE_POLICY_UNRESOLVED"})
_TAG_WORD = re.compile(r"(?<!\be)tag", re.IGNORECASE)   # an `etag` is the digest of a file
_FROM_A_FILE = re.compile(r"file\w*\s*\(")
_RESOURCE_NAME = re.compile(r"\$\{aws_\w+\.[\w-]+(?:\[\d+\])?\.(?:arn|id|name|bucket)\}")
_WHOLE_RESOURCE = re.compile(r"\$\{\s*(aws_\w+\.[\w-]+)\s*\}")
# A setting that is nothing but one variable or local, and a map key that is one.
_WHOLE = re.compile(r"\$\{\s*(?:base64encode\(\s*)?(var|local)\s*\.\s*([A-Za-z_][\w-]*)([^{}(),?+]*?)\s*\)?\s*\}")
_VARIABLE_KEY = re.compile(r"\(\s*(?:var|local)\s*\.[^()]*\)\s*[=:]")
_VIEWER_BLOCKS = ("default_cache_behavior", "ordered_cache_behavior", "viewer_certificate", "restrictions")
# Types that are not read, but whose new resources are judged in full by `harmless_new`.
JUDGED_WHEN_NEW = frozenset({"aws_s3_bucket_versioning", "aws_s3_account_public_access_block", "aws_cloudfront_origin_access_control",
                             "aws_dynamodb_table", "aws_shield_protection", "aws_route53_zone", "aws_iam_group"})
# What may follow a resource name in an expression: an index or a splat, then one setting.
_SETTING = re.compile(r"(?:\s*\[[^\[\]]*\]|\s*\.\s*(?:\*|\d+))*\s*\.\s*([A-Za-z_]\w*)")


# The edited parts that need a person, with the settings that changed. No setting: the part is new or gone.
Places = dict[str, set[str]]
TAGS_READ = "tags"   # a changed tag that something in the project reads


def _literal(value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return value is not None
    if isinstance(value, (int, float)):
        return True
    return (isinstance(value, str) and "${" not in value and "%{" not in value
            and value.startswith('"') and value.endswith('"'))


def _mentions(blocks: Mapping[str, Block], pattern: re.Pattern, skip: tuple[str, ...]) -> bool:
    """Whether any block uses `pattern` outside its own `skip` attributes, other than in the name of a variable or local."""
    for block in blocks.values():
        body = block.body
        if block.kind == "resource" and isinstance(body, dict):
            body = {key: value for key, value in body.items() if key not in skip}
        elif block.kind == "provider" and isinstance(body, dict):
            body = {key: value for key, value in body.items() if key != "default_tags"}
        elif block.kind == "variable" and isinstance(body, dict):
            body = body.get("default")   # its description reads nothing
        if block.duplicate or pattern.search(without_names([json.dumps(body, sort_keys=True, default=str)])):
            return True
    return False


# Its rules choose images by the tags of the images, never by the tags of a resource.
_IMAGE_RULES = "aws_ecr_lifecycle_policy"


# `Action = ["s3:Get*", "s3:Put*"]` in the text of a policy, with only written actions in the list.
_WRITTEN_ACTIONS = re.compile(r"""(?<![\w.$-])"?((?:Not)?Action)"?\s*[=:]\s*\[((?:\s*"[\w:*?-]+"\s*,)*\s*"[\w:*?-]+"\s*,?)\s*\]""")
_LISTED, _OTHER = "\x00", "\x01"   # these stand for such a list and for brackets without one
_WITHOUT_A_LIST = re.compile(r'(?P<text>"(?:[^"\\$%\x00]|\\.)*"|\$\{[^{}"\x00]*\}|\b[A-Za-z_][\w:]*\s*\([^()\x00]*\))'
                             r"|\[[^\[\]\x00]*\]|\{[^{}\x00]*\}|\([^()\x00]*\)")
# Code that can look into an object or list, or compare it. Functions that pass objects on as they are do not.
_LOOKS_INTO = re.compile(r"""\bfor\b|[\]})\x00]\s*(?:[\[.?\x01]|[!=]=)|[!=]=\s*[\[{(]"""
                         r"""|\b(?!(?:jsonencode|merge|concat|flatten|tolist|toset)\s*\()[A-Za-z_][\w:]*\s*\(""")


def _sorted_actions(policy: str) -> str:
    """The text with each list of actions in order, when nothing in the text can tell the difference."""
    rest = _WRITTEN_ACTIONS.sub(_LISTED, policy.replace(_LISTED, " ").replace(_OTHER, " "))
    for _ in range(40):   # brackets inside others
        rest, found = _WITHOUT_A_LIST.subn(lambda part: "x" if part["text"] else _OTHER, rest)
        if not found:
            break
    if _LOOKS_INTO.search(rest) or rest.count("jsonencode") > 1:
        return policy
    return _WRITTEN_ACTIONS.sub(lambda found: found[1] + ": " + " ".join(sorted(found[2].replace(",", " ").split())), policy)


def _same_policy(name: str, was: Any, now: Any) -> bool:
    """Two policies in which only the order of actions differs, or of any set when they are written out as a whole."""
    if name not in ("policy", "assume_role_policy"):
        return False
    if isinstance(was, str) and isinstance(now, str) and _sorted_actions(was) == _sorted_actions(now):
        return True   # all other text is the same, also where it is computed
    old, new = _written_policy({"policy": was}), _written_policy({"policy": now})
    return old is not None and new is not None and in_any_order(old) == in_any_order(new)


# What other code usually takes from a resource with a policy.
_NOT_THE_POLICY = r"(?:arn|id|name|name_prefix|path|unique_id|policy_id|key_id|bucket|url|queue_url|repository_url|endpoint|domain_name)"


def _read_elsewhere(address: str, name: str, blocks: Mapping[str, Block]) -> bool:
    """Whether other code can read the setting `name` of this resource, as in `jsondecode(aws_iam_policy.p.policy).Statement[0]`."""
    short = ".".join(address.rsplit(".", 2)[-2:])
    body = blocks[address].body if address in blocks else None
    several = isinstance(body, dict) and ("for_each" in body or "count" in body)   # then `p.name` can be the resource with the key `name`
    index = r"(?:\s*\[(?:[^\[\]]|\[(?:[^\[\]]|\[[^\[\]]*\])*\])*\]|\s*\.\s*\*)" + ("" if several else "?")
    other = re.compile(rf"(?<![\w-]){re.escape(short)}(?![\w-])(?!{index}\s*\.\s*{_NOT_THE_POLICY}(?![\w-]|\s*[.\[]))")
    for user, block in blocks.items():
        if user == address:
            continue
        settings = {key: value for key, value in block.body.items() if key != "depends_on"} if isinstance(block.body, dict) else block.body
        text = json.dumps(settings, default=str)
        # A data source can read it back: by its name here, or by one that comes from elsewhere (`arn = local.arn`).
        back = block.kind == "data" and (short in text or block.type == short.split(".")[0] and re.search(r"(?<![\w.-])(?:var|local|module|each)\.", text))
        if back or other.search(text):
            return True
    return False


def _written_policy(body: Mapping[str, Any]) -> Any:
    """A `jsonencode({...})` policy that is written out: names of other resources only fill in what they are."""
    argument = jsonencode_argument(body["policy"]) if isinstance(body.get("policy"), str) else None
    if argument is None or any(not _RESOURCE_NAME.fullmatch(found) for found in re.findall(r"\$\{[^{}]*\}", argument)):
        return None
    try:
        policy, problems = evaluate_expression(argument)
    except ExpressionError:
        return None
    if problems or not isinstance(policy, dict) or any(
            not _RESOURCE_NAME.fullmatch(found) for text in _strings(policy) for found in re.findall(r"\$\{[^{}]*\}", text)):
        return None
    return policy


# Places that read one tag key: a condition key in a policy, the name of a filter, the tags of a resource.
_TAG_CONDITION = re.compile(r"(?i)\b[\w-]+:(?:resource|request|principal|existingobject|requestobject)tag/([^\"\\\],}]*)")
_TAG_FILTER = re.compile(r'"?tag:([^"]*)"?')
_TAG_OF = re.compile(r"(?<![\w.-])([A-Za-z_][\w-]*\s*\.\s*[A-Za-z_][\w-]*)((?:\s*\[[^\[\]]*\])*)\s*\.\s*(?:tags|tags_all)\b"
                     r"(?:\s*\[\s*\"([^\"]*)\"\s*\]|\s*\.\s*([A-Za-z_][\w-]*))?")
_TAG_KEY = re.compile(r"[\w .:/=+@-]{1,128}")
# Permissions to write tags: they choose nothing by tag. Reading tags, such as `tag:GetResources`, may do so.
_TAG_WRITE = re.compile(r"(?i)\b(?!aws:)[\w-]+:(?:(?:Un)?Tag(?!Keys\b)\w*|(?:Create|Delete)Tags|(?:Put|Delete)\w*Tagging)\b")
# Words that hold the letters but have nothing to do with tags.
_NOT_TAGS = frozenset({"stage", "stages", "staged", "staging", "outage", "outages", "vintage", "postage", "hostage", "cottage",
                       "heritage", "advantage", "percentage", "voltage", "mortgage", "shortage", "footage", "wattage"})


def _about_tags(name: str) -> bool:
    """Whether the name of a setting or map key speaks of tags. `Stage` only holds the letters."""
    return bool(_TAG_WORD.search(re.sub(
        r"[A-Za-z]+", lambda word: " " if word[0].lower() in _NOT_TAGS and word[0][1:].islower() else word[0], name)))


def _tag_readers(blocks: Mapping[str, Block], keys: Optional[set[str]], retagged_at: Container[str], everywhere: bool) -> bool:
    """Whether anything could see a changed tag key. `keys` None: which keys change is not known.

    `retagged_at` holds the resources whose own tags change, `everywhere` says that the provider's default tags do.
    """
    wanted = None if keys is None else {key.casefold() for key in keys}
    for block in blocks.values():
        body = block.body
        if block.kind == "resource" and isinstance(body, dict):
            body = {key: value for key, value in body.items() if key not in TAG_ATTRIBUTES}
            if block.type == _IMAGE_RULES and _written_policy(body) is not None:
                body = {key: value for key, value in body.items() if key != "policy"}
        elif block.kind == "provider" and isinstance(body, dict):
            body = {key: value for key, value in body.items() if key != "default_tags"}
        elif block.kind == "variable" and isinstance(body, dict):
            body = body.get("default")   # its description reads nothing
        if block.duplicate:
            return True
        # Tags that copy the tags of another resource: `Team = aws_instance.web.tags["Name"]`.
        copied = [block.body.get(name) for name in (*TAG_ATTRIBUTES, "default_tags") if isinstance(block.body, dict)
                  and block.kind in ("resource", "provider")]
        for text in _strings(copied):
            for key in _tags_of(without_names([text]), retagged_at, everywhere):
                if key is None or wanted is None or key.casefold() in wanted:
                    return True
        for key in _tag_keys_read(body, "", retagged_at, everywhere, block.kind == "module"):
            if key is None or wanted is None or key.casefold() in wanted:
                return True
    return False


def _tag_keys_read(value: Any, name: str, retagged_at: Container[str], everywhere: bool, module: bool) -> Iterator[Optional[str]]:
    """The tag keys that this value can see. None: a key that is not known, or a reader of all of them."""
    if isinstance(value, dict):
        for key, item in value.items():
            key = _spelled(str(key))
            if name == "filter" and key == "name" and isinstance(item, str):
                found = _TAG_FILTER.fullmatch(item)
                if found and _TAG_KEY.fullmatch(found[1]) and "${" not in item:
                    yield found[1]
                    continue
            if key == "selection_tag" and isinstance(item, list) and all(   # AWS Backup chooses by exactly this key
                    isinstance(part, dict) and part.keys() <= {"type", "key", "value", "__is_block__"}
                    and _TAG_KEY.fullmatch(str(part.get("key")).strip('"')) and _literal(part.get("key"))
                    and _literal(part.get("value")) for part in item):
                yield from (part["key"].strip('"') for part in item)
                continue
            if key in ONLY_COPIES or not _about_tags(without_names([key])):
                yield from _tag_keys_read(item, key, retagged_at, everywhere, module)
            elif not module and re.search(r"(?:^|_)tags$", key) and isinstance(item, dict) and all(
                    _TAG_KEY.fullmatch(str(k).strip('"')) for k in item):
                yield from (str(k).strip('"') for k in item)   # such as `instance_tags` of a data source
                yield from _tag_keys_read(list(item.values()), key, retagged_at, everywhere, module)
            else:
                yield None
    elif isinstance(value, list):
        for item in value:
            yield from _tag_keys_read(item, name, retagged_at, everywhere, module)
    elif isinstance(value, str):
        yield from _tag_keys_in(value, name, retagged_at, everywhere, module)


_CODED = re.compile(r"\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})")


def _spelled(text: str) -> str:
    """The text with `\\u0061` as the letter it stands for: `aws:ResourceT\\u0061g/Team` reads a tag."""
    return _CODED.sub(lambda found: chr(min(int(found[1] or found[2], 16), 0x10FFFF)), text)


def _tag_keys_in(text: str, name: str, retagged_at: Container[str], everywhere: bool, module: bool) -> Iterator[Optional[str]]:
    text = without_names([_spelled(text)])
    mentions = [found.start() for found in _TAG_WORD.finditer(text)]
    if not mentions:
        return
    if module or name in START_SCRIPTS:
        yield None
        return
    covered: list[tuple[int, int]] = []
    for found in _TAG_CONDITION.finditer(text):
        covered.append(found.span())
        end = text[found.end():found.end() + 1]
        yield found[1] if _TAG_KEY.fullmatch(found[1]) and end in ('"', "'", "") else None
    covered.extend(found.span() for found in _TAG_OF.finditer(text))
    yield from _tags_of(text, retagged_at, everywhere)
    covered.extend(found.span() for found in _TAG_WRITE.finditer(text))
    covered.extend(found.span() for found in re.finditer(r"[A-Za-z]+", text)
                   if found[0].lower() in _NOT_TAGS and found[0][1:].islower())
    if any(not any(start <= at < end for start, end in covered) for at in mentions):
        yield None


def _tags_of(text: str, retagged_at: Container[str], everywhere: bool) -> Iterator[Optional[str]]:
    """The keys of changed tags that `aws_x.y.tags["Key"]` reads in this text. None: every key."""
    for found in _TAG_OF.finditer(text):
        address = re.sub(r"\s+", "", found[1])
        if address.split(".")[0] in ("var", "local", "data", "module", "each", "self", "count", "path", "terraform"):
            yield None
        elif address in retagged_at or everywhere:
            key = found[3] if found[3] is not None else found[4]
            yield key if key is not None and _TAG_KEY.fullmatch(key) and "${" not in key else None


def _is_moved(block: Block) -> bool:
    """A `moved { from = ...; to = ... }` block renames state addresses and reads no resource settings."""
    return (block.kind == "other" and block.address.startswith("moved[")
            and isinstance(block.body, dict) and block.body.keys() <= {"from", "to"})


def _reads(blocks: Mapping[str, Block], changed: Mapping[str, set[str]]) -> bool:
    """Whether any expression uses a changed setting, or a changed resource in a way that does not name one setting."""
    for block in blocks.values():
        if _is_moved(block):
            continue
        body = {k: v for k, v in block.body.items() if k != "depends_on"} if isinstance(block.body, dict) else block.body
        source = _WHOLE_RESOURCE.fullmatch(str(body.get("for_each"))) if isinstance(body, dict) else None
        if source and source[1] in changed:
            # One for each instance of that resource: what is read of it stands behind `each.value`.
            body = {k: v for k, v in body.items() if k != "for_each"}
            if any((setting := _SETTING.match(text, found.end())) is None or setting[1] in changed[source[1]]
                   for text in _strings(body) for found in re.finditer(r"(?<![\w.-])each\s*\.\s*value(?![\w-])", text)):
                return True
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


def _harmless_block(block: Block, blocks: Mapping[str, Block], added: Container[str]) -> bool:
    if block.kind == "variable":
        return True   # it matters where it is used
    if block.kind == "local":
        return from_inputs(block.body, blocks)
    if harmless_output(block) or block.type == "module_call":   # what the call creates stands beside it
        return True
    if block.kind != "resource" or not isinstance(block.body, dict) or any(
            retagged(None, block.body[name], blocks, blocks, ()) is None for name in TAG_ATTRIBUTES if name in block.body):
        return False
    if gives_no_access(block):
        return True
    values = {name: [item.strip('"') if isinstance(item, str) else item for item in value] if isinstance(value, list) else value
              for name, value in block.body.items()}
    bucket = re.fullmatch(r"\$\{(aws_s3_bucket\.[\w-]+)\.(?:id|bucket)\}", str(values.get("bucket")))
    return harmless_new(block.type, values.keys() - {"depends_on"}, values, bucket is not None and bucket[1] in added)


def _nothing_left(block: Block, edited_outputs: Container[str]) -> bool:
    """A removed output, which gives nobody anything, or what is left of a local module that was put in place."""
    return block.type in ("module_output", "module_call") or bool(output_name(block)) and output_name(block) not in edited_outputs


def _hidden_tag_reader(blocks: Mapping[str, Block]) -> bool:
    """Whether a start script or an encoded text reads tags, or could do so out of sight."""
    for block in blocks.values():
        for text in _strings(block.body):
            if _TAG_WORD.search(_spelled(decoded(text[1:-1] if text[:1] == text[-1:] == '"' else text))):
                return True
        for name in START_SCRIPTS & (block.body.keys() if isinstance(block.body, dict) else set()):
            script = block.body[name]
            if not isinstance(script, str) or _FROM_A_FILE.search(script) or not readable(script.strip('"')):
                return True
        if any(_from_a_variable(value, blocks) for value in _selectors(block.body)):
            return True
    return False


def _selectors(value: Any, key: str = "", inside: str = "") -> Iterator[Any]:
    """Scripts, policies, and the names in filters and conditions: the places that can choose by tag."""
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _selectors(item, name, key)
    elif isinstance(value, list):
        for item in value:
            yield from _selectors(item, key, inside)
    elif (key in START_SCRIPTS or "policy" in key or "script" in key or key == "variable" or key == "tag_key"
          or key == "name" and inside == "filter"):
        yield value


def _from_a_variable(value: Any, blocks: Mapping[str, Block]) -> bool:
    """Whether the whole text comes from a variable, whose value is not in the files."""
    for _ in range(len(blocks) + 1):
        whole = _WHOLE.fullmatch(value) if isinstance(value, str) else None
        if whole is None:
            return isinstance(value, str) and _VARIABLE_KEY.search(value) is not None
        block = blocks.get(f"{whole[1]}.{whole[2]}")
        if whole[1] == "var" or block is None or whole[3]:
            return True
        value = block.body
    return True


def _known_text(value: Any, blocks: Mapping[str, Block]) -> tuple[Any, str]:
    """A text that is written out here or in a local, or the default behind `var.name` and the address of that variable."""
    whole = re.fullmatch(r"\$\{\s*((?:var|local)\.[\w-]+)\s*\}", value) if isinstance(value, str) else None
    if whole is None:
        return _text(value), ""
    block = blocks.get(whole[1])
    if block is None or block.duplicate:
        return None, whole[1]
    if block.kind == "local":
        return _text(block.body), ""
    return _text(block.body.get("default")) if isinstance(block.body, dict) else None, whole[1]


def _above_zero(value: Any, blocks: Mapping[str, Block]) -> Optional[int]:
    """The default behind `var.name`, when it is a whole number above zero."""
    whole = _WHOLE.fullmatch(value) if isinstance(value, str) else None
    block = blocks.get(f"var.{whole[2]}") if whole and whole[1] == "var" and not whole[3] else None
    default = block.body.get("default") if block and isinstance(block.body, dict) else None
    return default if isinstance(default, int) and not isinstance(default, bool) and default > 0 else None


# Resource/data types that are two names for the same AWS object in Terraform.
_TYPE_ALIASES: Mapping[str, str] = {
    **LB_ALIASES,
    "aws_s3_bucket_object": "aws_s3_object",
    "aws_s3_bucket_objects": "aws_s3_objects",
    "aws_elasticsearch_domain": "aws_opensearch_domain",
}


def _plain_description(value: Any) -> bool:
    """Whether a description is absent or plain text with no `${` or `%{` (after removing `$${`/`%%{`)."""
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    unescaped = value.replace("$${", "").replace("%%{", "")
    return "${" not in unescaped and "%{" not in unescaped


def _changed_parts(was: Any, now: Any, sources: set[str]) -> Optional[list[Any]]:
    """Values that actually changed between `was` and `now` (inside a single block, only differing keys)."""
    if (isinstance(was, list) and len(was) == 1 and isinstance(was[0], dict)
            and isinstance(now, list) and len(now) == 1 and isinstance(now[0], dict)):
        left, right = was[0], now[0]
        changed: list[Any] = []
        for key in left.keys() | right.keys():
            lv, rv = left.get(key), right.get(key)
            if same_value(lv, rv) and not reached(rv, sources):
                continue
            changed.extend((lv, rv))
        if changed:
            return changed
    return [*_parts(was), *_parts(now)]


def _same_variable_overrides(old: Block, new: Block) -> bool:
    """Whether `.tfvars` overrides for a variable are effectively unchanged across a default edit.

    `variable_file_values` omits overrides that equal the variable's default; when the default
    changes and the `.tfvars` file stays the same, one side can be empty while the other holds
    the hash of the other side's default.
    """
    if old.overrides == new.overrides:
        return True
    if not old.overrides and new.overrides and isinstance(old.body, dict) and "default" in old.body:
        return set(new.overrides.values()) == {_var_digest(old.body["default"])}
    if not new.overrides and old.overrides and isinstance(new.body, dict) and "default" in new.body:
        return set(old.overrides.values()) == {_var_digest(new.body["default"])}
    return False


def _narrower_list(value: Any, sources: set[str], before: Mapping[str, Block], after: Mapping[str, Block]) -> bool:
    """A direct CIDR list input can only remove access when every new range was already allowed."""
    match = re.fullmatch(r"\$\{(var\.[\w-]+)\}", value) if isinstance(value, str) else None
    if not match or match[1] not in sources or match[1] not in before or match[1] not in after:
        return False
    old, new = before[match[1]], after[match[1]]
    if old.fingerprint != new.fingerprint or any(set(b.overrides) - {"automatic"} for b in (old, new)):
        return False
    if not old.automatic_list or not new.automatic_list:
        return False
    try:
        prior, current = ([ipaddress.ip_network(item.strip('"')) for item in items]
                          for items in (old.automatic_list, new.automatic_list))
        return all(any(item.version == wider.version and item.subnet_of(wider) for wider in prior)   # type: ignore[arg-type]
                   for item in current)
    except (AttributeError, TypeError, ValueError):
        return False


def _queue_limits(value: Any) -> bool:
    """Only cancellation of pending jobs that cannot run with the configured resources."""
    if value is None:
        return True
    if not isinstance(value, list) or not value:
        return False
    reasons = {'"MISCONFIGURATION:COMPUTE_ENVIRONMENT_MAX_RESOURCE"', '"MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT"'}
    for rule in value:
        if not isinstance(rule, dict) or rule.keys() != {"state", "reason", "action", "max_time_seconds"}:
            return False
        seconds = rule["max_time_seconds"]
        reason = rule["reason"]
        if (rule["state"] != '"RUNNABLE"' or rule["action"] != '"CANCEL"'
                or not isinstance(reason, str) or reason not in reasons
                or type(seconds) is not int or not 600 <= seconds <= 86400):
            return False
        reasons.remove(reason)
    return True


def _batch_capacity(was: Any, now: Any) -> bool:
    """Change only the desired size of the same EC2 pool, keeping it above zero."""
    if not all(isinstance(side, list) and len(side) == 1 and isinstance(side[0], dict)
               and side[0].get("type") == '"EC2"' for side in (was, now)):
        return False
    old, new = (side[0].copy() for side in (was, now))
    counts = [pool.pop("desired_vcpus", None) for pool in (old, new)]
    return all(type(n) is int and n > 0 for n in counts) and same_value(old, new)


def _harmless_value(kind: str, name: str, was: Any, now: Any, sources: set[str],
                    before: Mapping[str, Block], after: Mapping[str, Block],
                    assumed_vars: Optional[set[str]] = None) -> bool:
    if (kind, name) == ("aws_batch_job_queue", "job_state_time_limit_action"):
        return _queue_limits(was) and _queue_limits(now)
    if (kind, name) == ("aws_batch_compute_environment", "compute_resources"):
        return _batch_capacity(was, now) and not any(reached(side, sources) for side in (was, now))
    if (kind, name) == ("aws_rds_cluster", "skip_final_snapshot"):
        return was is None and now is False
    if kind == "aws_cloudfront_distribution" and name in _VIEWER_BLOCKS:
        return harmless_setting(kind, name, was, now) and not any(
            reached(value, sources) for value in (was, now))
    if renamed_rules(kind, name, was, now):   # what reads an ID is looked for afterwards, as for every setting
        return not any(reached(value, sources) for value in (was, now))
    if name in OUTGOING.get(kind, ()):   # whatever the value is
        return True
    if was == now and (kind, name) == ("aws_security_group", "ingress") and isinstance(now, list):
        return all(isinstance(rule, dict) and all(
            not reached(value, sources) or key in ("cidr_blocks", "ipv6_cidr_blocks")
            and _narrower_list(value, sources, before, after)
            for key, value in rule.items()) for rule in now)
    if (kind, name) in SCHEDULES:
        (old, var_before), (new, var_after) = _known_text(was, before), _known_text(now, after)
        if var_before != var_after or not not_less_often(kind, old, new) or var_after and not _same_variable_overrides(before[var_after], after[var_after]):
            return False
        if assumed_vars is not None and var_after:
            assumed_vars.add(var_after)
        return True
    if only_described(kind, name, was, now):
        return not any(reached({key: value for key, value in rule.items() if key != "description"}, sources)
                       for side in (was, now) for rule in side)
    if only_labels(kind, name, was, now):
        return not any(reached(value, sources) for value in (was, now))
    if kind == "aws_dynamodb_table" and name == "billing_mode" and _literal(was) and _literal(now):
        return harmless_setting(kind, name, str(was)[1:-1], str(now)[1:-1])
    if harmless_setting(kind, name, was, now) and all(
            v is None or _literal(v) for v in (_changed_parts(was, now, sources) or ())):
        return True
    if name == "description" and kind in DESCRIPTION_TYPES:
        return _plain_description(was) and _plain_description(now)
    if was == now:
        numbers = [_above_zero(value, side) for value, side in ((was, before), (now, after))]
        if None not in numbers:
            address = f"var.{_WHOLE.fullmatch(now)[2]}"   # type: ignore[index]
            if _same_variable_overrides(before[address], after[address]) and (
                    name in COUNTS.get(kind, ()) or harmless_setting(kind, name, numbers[0], numbers[1])):
                if assumed_vars is not None and address in sources:
                    assumed_vars.add(address)
                return True
    if name in HARMLESS_SETTINGS.get(kind, ()) and all(
            v is None or (from_inputs(v, side) and "provider::" not in str(v) and "%{" not in str(v))
            for part, side in ((was, before), (now, after)) for v in _parts(part)):
        if assumed_vars is not None:
            for address in sources:
                if address.startswith("var.") and (reached(was, {address}) or reached(now, {address})):
                    assumed_vars.add(address)
        return True
    return False


def _text(value: Any) -> Any:
    """A literal without its quotes; None for a value that is not in sight."""
    return value.strip('"') if isinstance(value, str) and _literal(value) else None


def _parts(value: Any) -> list[Any]:
    """The settings inside a block such as `health_check`, or the value itself."""
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        return list(value[0].values())
    return [value]


def _default_tags(block: Block) -> tuple[Any, Any]:
    """The tags that a provider gives to every resource, and the rest of its settings."""
    if not isinstance(block.body, dict) or "default_tags" not in block.body:
        return None, block.body
    found = block.body["default_tags"]
    if not isinstance(found, list) or len(found) != 1 or not isinstance(found[0], dict) or found[0].keys() - {"tags"}:
        return None, block.body
    return found[0].get("tags"), {key: value for key, value in block.body.items() if key != "default_tags"}


def neutral_change(before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]]) -> bool:
    """Stage A: the same blocks, differing only in allowlisted attributes, and new ones that open nothing."""
    return _tags_of_a_neutral_change(before, after) is not None


def _tags_of_a_neutral_change(before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]],
                              programs: Optional[set[str]] = None,
                              assumed_vars: Optional[set[str]] = None,
                              places: Optional[Places] = None) -> Optional[bool]:
    """Whether a neutral change touches tags. None when the change is not neutral.

    `programs` receives the resources that run a new version of their program. `places` receives every
    edited part that is not neutral; without it the first one ends the work.
    """
    if before is None or after is None:
        return None

    def stop(address: str, *names: str) -> bool:
        """Notes a part that is not neutral, and whether to end here."""
        if places is None:
            return True
        places.setdefault(address, set()).update(names)
        return False

    twice = [address for side in (before, after) for address, block in side.items() if block.duplicate]
    if twice:   # an address defined twice, or an override file: which definition applies is not modeled
        if places is None:
            return None
        for address in twice:
            if before.get(address) != after.get(address):
                stop(address)
        before, after = ({address: block for address, block in side.items() if address not in twice} for side in (before, after))
    # A block without an address of its own is known by its content, so an edited output is one gone and one new.
    gone = {output_name(before[address]): address for address in before.keys() - after.keys()}
    described = {address: gone[name] for address in after.keys() - before.keys()
                 if (name := output_name(after[address])) and name in gone
                 and described_output(before[gone[name]], after[address])}
    edited_outputs = {output_name(after[address]) for address in after.keys() - before.keys()}
    for address in before.keys() - after.keys() - set(described.values()):
        if before[address].kind in SOURCES or gives_no_access(before[address], before[address]) or _nothing_left(before[address], edited_outputs):
            continue
        if stop(address):
            return None
    settings: set[str] = set()
    changed: dict[str, set[str]] = {}
    sources = changed_sources(before, after)
    created = after.keys() - before.keys()
    for address in created:
        if address not in described and not _harmless_block(after[address], after, created) and stop(address):
            return None
    added = [after[address] for address in created if after[address].kind == "resource"]
    edited = bool(before.keys() - after.keys() or created - {block.address for block in added})
    tags_changed = any(set(block.body) & set(TAG_ATTRIBUTES) for block in added)
    keys: Optional[set[str]] = set()
    retagged_at = {block.address for block in added if set(block.body) & set(TAG_ATTRIBUTES)}
    everywhere = False
    for block in added:
        for name in set(block.body) & set(TAG_ATTRIBUTES):
            retagged(None, block.body[name], after, after, (), keys)
    for address, old in before.items():
        new = after.get(address)
        if new is None:
            continue
        same = old.fingerprint == new.fingerprint and old.overrides == new.overrides
        if old.kind in SOURCES:
            # Where it is used is looked at below. Here only what it is made of.
            if not same and old.kind == "local" and not (from_inputs(old.body, before) and from_inputs(new.body, after)) and stop(address):
                return None
            edited = edited or not same
            continue
        if same and not new.everything and sources.isdisjoint(new.references) or same and not sources:
            continue
        if new.kind == old.kind == "provider":
            (was, rest_before), (now, rest_after) = _default_tags(old), _default_tags(new)
            moved = retagged(was, now, before, after, sources, keys)
            if rest_before != rest_after or reached(rest_after, sources) or moved is None:
                if stop(address):
                    return None
                moved = True
            tags_changed |= moved
            everywhere |= moved
            continue
        if new.kind == old.kind == "terraform" and newer_provider(old.body, new.body):
            edited = True
            continue
        if new.kind == old.kind == "data" and new.type == DOCUMENT and not reached(new.body, sources):
            users = renamed_statements(address, before, after)
            if users is None:
                if stop(address, *edited_settings(old, new)):
                    return None
                continue
            for user, name in users:   # who reads these policies is looked for below
                settings.add(name)
                changed.setdefault(user, set()).add(name)
            continue
        if new.kind != old.kind or new.kind not in ("resource", "module") or not isinstance(old.body, dict) or not isinstance(new.body, dict):
            if stop(address, *edited_settings(old, new)):
                return None
            continue
        for name in old.body.keys() | new.body.keys():
            was, now = old.body.get(name), new.body.get(name)
            if (same_value(was, now) or equal_setting(new.type, name, was, now)
                    or _same_policy(name, was, now) and not _read_elsewhere(address, name, after)) and not reached(now, sources):
                continue
            changed.setdefault(address, set()).add(name)
            if new.kind == "module":
                # What the input does is known only for this exact version of this module.
                sets = harmless_input(_text(new.body.get("source")), _text(new.body.get("version")), name)
                if sets is None or not _harmless_value(*sets, was, now, sources, before, after, assumed_vars):
                    if stop(address, name):
                        return None
                    continue
                settings.add(name)
                continue
            if name in TAG_ATTRIBUTES:
                moved = retagged(was, now, before, after, sources, keys)
                if moved is None:
                    if stop(address, name):
                        return None
                    moved = True
                tags_changed |= moved
                if moved:
                    retagged_at.add(address)
            elif _harmless_value(new.type, name, was, now, sources, before, after, assumed_vars):
                settings.add(name)
            elif new_program(new.type, name, was, now, before, after, sources):
                settings.add(name)
                if programs is not None:
                    programs.add(address)
            elif gives_no_access(new, old) and gives_no_access(old, old) and not (value_matters(new, name) and reached(now, sources)):
                settings.add(name)
            elif stop(address, name):
                return None
    # A tag that anything else reads (a policy condition, a data source filter, a selector, an
    # expression) is not neutral. Any mention of tags that does not name one other key counts as such a reader.
    if tags_changed and any(_tag_readers(side, keys, retagged_at, everywhere) or _hidden_tag_reader(side)
                            for side in (before, after)) and stop(TAGS_READ):
        return None
    # Who sees which tag key was looked at above. A whole resource still counts as read.
    untagged = {address: names - set(TAG_ATTRIBUTES) for address, names in changed.items()}
    for address, names in untagged.items():
        if any(_reads(side, {address: names}) for side in (before, after)) and stop(address, *names):
            return None
    if settings:
        joined = "|".join(sorted(settings))
        read = re.compile(rf"\.\s*(?:{joined})\b")
        var_read = re.compile(rf"(?<![\w.-])var\s*\.\s*(?:{joined})\b")
        changed_types = {_TYPE_ALIASES.get(address.split(".", 1)[0], address.split(".", 1)[0]) for address in changed}
        other_res = re.compile(
            rf"(?<![\w.-])(data\s*\.\s*)?((aws_[a-z0-9_]+)\s*\.\s*[\w-]+)"
            rf"(?:\s*\[[^\[\]]*\]|\s*\.\s*(?:\*|\d+))*\s*\.\s*(?:{joined})\b"
        )
        def _strip_unrelated(text: str) -> str:
            text = var_read.sub("", text)
            return other_res.sub(
                lambda m: m[0] if (m[1] and _TYPE_ALIASES.get(m[3], m[3]) in changed_types)
                or re.sub(r"\s+", "", m[2]) in changed else "",
                text,
            )
        for side in (before, after):
            for block in side.values():
                body = block.body
                if block.kind == "variable" and isinstance(body, dict):
                    body = body.get("default")
                if (block.duplicate or read.search(_strip_unrelated(without_names([json.dumps(body, sort_keys=True, default=str)])))) \
                        and stop(block.address):
                    return None
    return None if places else tags_changed


def edited_settings(old: Block, new: Block) -> list[str]:
    if not isinstance(old.body, dict) or not isinstance(new.body, dict):
        return []
    return [name for name in old.body.keys() | new.body.keys() if old.body.get(name) != new.body.get(name)]


def places_to_look(before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]]) -> Places:
    """`{address: settings}` of every edited part that the list of harmless edits does not settle.

    The same rules decide what is inherited, so this is empty exactly for a neutral change.
    """
    places: Places = {}
    _tags_of_a_neutral_change(before, after, places=places)
    if not places and before is not None and after is not None:
        # Written twice, so that the files decide which one counts.
        places.update({address: set() for side in (before, after) for address, block in side.items() if block.duplicate})
    return places


def _identical(before: Mapping[str, Block], after: Mapping[str, Block]) -> bool:
    """Whether both sides hold the same blocks. Of two blocks for one thing the files decide which one wins."""
    return before.keys() == after.keys() and all(
        not old.duplicate and not after[address].duplicate and old.fingerprint == after[address].fingerprint and old.overrides == after[address].overrides
        for address, old in before.items())


def _closure(blocks: Mapping[str, Block], start: Iterable[str], same_files: Optional[bool], same_answers: bool) -> Optional[set[str]]:
    """The blocks and everything they depend on; None when that cannot be bounded or leaves the input.

    `same_files` says that no file changed that a block can read, so what it reads from a file is the same.
    `same_answers` says that nothing changed that a program, a service or a remote module is asked with: its
    answer can be another one tomorrow, but not because of this change.
    """
    seen: set[str] = set()
    pending = list(start)
    while pending:
        address = pending.pop()
        if address in seen:
            continue
        block = blocks.get(address)
        if block is None:
            continue   # a name with no block: nothing here to compare
        block = without_program(block)
        if block.everything or not same_files and block.outside or not same_answers and block.live or block.duplicate:
            return None
        seen.add(address)
        pending.extend(block.references)
    return seen


def _without_unused(before: Mapping[str, Block], after: Mapping[str, Block]) -> tuple[dict[str, Block], dict[str, Block]]:
    """Both sides without the variables that only one of them has, and whose name is nowhere in the code."""
    odd = [address for address in before.keys() ^ after.keys() if address.startswith("var.")]
    if not odd or len(odd) > 50:
        return dict(before), dict(after)
    texts = [json.dumps([block.address if block.kind != "variable" else "", block.body], default=str)
             for side in (before, after) for address, block in side.items() if address not in odd]
    unused = {address for address in odd if not any(
        re.search(rf"(?<![\w-]){re.escape(address[4:])}(?![\w-])", text) for text in texts) and not any(
        side[address].duplicate or side[address].overrides or _reads_itself(side[address]) for side in (before, after) if address in side)}
    return tuple({address: block for address, block in side.items() if address not in unused} for side in (before, after))  # type: ignore[return-value]


def _reads_itself(block: Block) -> bool:
    """Its own rules (`validation`) can read files and other blocks, and stop Terraform."""
    return not isinstance(block.body, dict) or bool(block.body.keys() - {"type", "default", "description", "sensitive", "nullable", "ephemeral"})


def _owners(diagnostic: Diagnostic, blocks: Mapping[str, Block], short: Mapping[str, str]) -> list[str]:
    if diagnostic.resource:
        address = short.get(diagnostic.resource, diagnostic.resource)
        return [address] if address in blocks else []
    if diagnostic.code == _BY_TYPE:
        kind = diagnostic.message.rsplit(": ", 1)[-1]
        return [a for a, b in blocks.items() if b.kind == "resource" and b.type == kind]
    if diagnostic.code == _BY_MODULE:
        return [a for a, b in blocks.items() if b.kind == "module"]
    return []


def _source_arn_policy(address: str, blocks: Mapping[str, Block]) -> bool:
    """An unresolved distribution ARN is a condition value, never a tag selector."""
    policy = blocks.get(address)
    if not policy or policy.type != "aws_s3_bucket_policy" or not isinstance(policy.body, dict):
        return False
    ref = re.fullmatch(r"\$\{(data\.aws_iam_policy_document\.[\w-]+)\.json\}", str(policy.body.get("policy")))
    document = blocks.get(ref[1]) if ref else None
    if not document or not isinstance(document.body, dict) or document.body.keys() != {"statement"}:
        return False
    statements = document.body["statement"]
    if not isinstance(statements, list) or not statements:
        return False
    for statement in statements:
        if not isinstance(statement, dict) or statement.keys() - {"actions", "resources", "principals", "condition", "effect", "sid"}:
            return False
        conditions = statement.get("condition")
        if not isinstance(conditions, list) or not conditions:
            return False
        for condition in conditions:
            if not isinstance(condition, dict) or condition.keys() != {"test", "variable", "values"}:
                return False
            # AWS reads the names of condition keys in any case.
            if str(condition["variable"]).lower() != '"aws:sourcearn"' or condition["test"] not in ('"StringEquals"', '"ArnEquals"'):
                return False
            values = condition["values"]
            if not isinstance(values, list) or not values or not all(
                    re.fullmatch(r"\$\{aws_cloudfront_distribution\.[\w-]+\.arn\}", str(v)) for v in values):
                return False
    return True


def _may_choose_by_tag(diagnostic: Diagnostic, no_tags: Container[str], conditions: Container[str]) -> bool:
    """Whether the gap hides a policy, which could give access to everything with a certain tag.

    `conditions` holds the resources with a policy that has a condition.
    """
    if diagnostic.code in _HIDDEN_POLICY:
        return diagnostic.resource not in no_tags
    if diagnostic.code == _BY_TYPE:   # such as a policy that is attached to a user or a group
        kind = diagnostic.message.rsplit(": ", 1)[-1]
        return kind.startswith("aws_iam_") and "policy" in kind
    names = without_keys(diagnostic.resource).split(".")
    kind = names[-2] if len(names) > 1 else ""
    return (diagnostic.code in _MAY_HIDE_A_POLICY and diagnostic.resource not in no_tags
            # A name in a policy that was read. One that was not read has a code of its own.
            and not (diagnostic.code == "UNRESOLVED_REFERENCE" and diagnostic.attribute == "policy"
                     and diagnostic.resource not in conditions)
            and (kind.startswith("aws_iam_") or any(word in name for word in ("policy", "profile", "boundary")
                                                    for name in (kind, diagnostic.attribute))))


def _judged(diagnostic: Diagnostic, before: Mapping[str, Block], after: Mapping[str, Block], gone: bool = False) -> bool:
    """A type that is not read, of which only new resources exist. A neutral change has judged each of them.

    With `gone` the two sides are swapped: they are resources that are removed.
    """
    kind = diagnostic.message.rsplit(": ", 1)[-1]
    owners = _owners(diagnostic, after, {})
    return (diagnostic.code == _BY_TYPE and not diagnostic.resource and bool(owners)
            and not _owners(diagnostic, before, {})
            and all(not after[a].duplicate and (kind in JUDGED_WHEN_NEW or gives_no_access(after[a], after[a] if gone else None)) for a in owners))


def _same(diagnostic: Diagnostic) -> tuple[str, str, str, str]:
    return diagnostic.code, diagnostic.resource, diagnostic.attribute, diagnostic.message


def _policy_in_sight(address: str, blocks: Mapping[str, Block]) -> bool:
    """Whether a policy is written out in the files, so that a tag in it would have been found there."""
    holder = blocks.get(address)
    if not holder or not holder.type.endswith("_policy") or not isinstance(holder.body, dict) or holder.duplicate:
        return False
    if _written_policy(holder.body) is not None:
        return True
    ref = re.fullmatch(r"\$\{(data\.aws_iam_policy_document\.[\w-]+)\.json\}", str(holder.body.get("policy")))
    document = blocks.get(ref[1]) if ref else None
    if not document or document.duplicate or not isinstance(document.body, dict) or document.body.keys() - {"statement", "version", "policy_id"}:
        return False
    statements = document.body.get("statement")
    if not isinstance(statements, list) or not all(isinstance(statement, dict) and "dynamic" not in statement for statement in statements):
        return False
    conditions = [condition for statement in statements for condition in statement.get("condition") or []]
    # Names of other resources only fill in what they are; a variable or a function could add a condition.
    return all(isinstance(condition, dict) and _literal(condition.get("variable")) for condition in conditions) and all(
        _RESOURCE_NAME.fullmatch(found) for text in _strings(document.body) for found in re.findall(r"\$\{[^{}]*\}", text)
    ) and "%{" not in json.dumps(document.body)


def _reverse_refs(blocks: Mapping[str, Block]) -> dict[str, set[str]]:
    """`{target: {blocks that reference target}}` for every block in `blocks`."""
    rev: dict[str, set[str]] = {}
    for address, block in blocks.items():
        for ref in without_program(block).references:
            rev.setdefault(ref, set()).add(address)
    return rev


def _reach_forward(blocks: Mapping[str, Block], start: Iterable[str]) -> set[str]:
    """`start` and every block it directly or transitively depends on."""
    seen: set[str] = set()
    pending = list(start)
    while pending:
        address = pending.pop()
        if address in seen:
            continue
        seen.add(address)
        block = blocks.get(address)
        if block is not None:
            pending.extend(without_program(block).references)
    return seen


def _reach_reverse(start: Iterable[str], rev: Mapping[str, set[str]]) -> set[str]:
    """`start` and every block that directly or transitively depends on it."""
    seen: set[str] = set()
    pending = list(start)
    while pending:
        address = pending.pop()
        if address in seen:
            continue
        seen.add(address)
        pending.extend(rev.get(address, ()))
    return seen


def mark_inherited(
    before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]],
    before_diagnostics: list[Diagnostic], after_diagnostics: list[Diagnostic],
    harmless_plan: bool = False, short: Mapping[str, str] = {}, plan_tags: bool = True, no_tags: Container[str] = (),
    same_files: Optional[bool] = None, same_commands: bool = True,
) -> tuple[list[Diagnostic], list[Diagnostic]]:
    """Both diagnostic lists, with `inherited=True` on the blocking gaps this change did not touch.

    `short` gives the name that a resource of a local module has in the blocks. `plan_tags` says whether
    a plan changes tags, and `no_tags` which attached policies are known to choose nothing by tag.
    `same_files` says that the change touches no file that Terraform reads as data; None: not known.
    `same_commands=False` says that it touches a file, such as a workflow, that can run Terraform differently.
    """
    plan = before is None and after is None and harmless_plan
    if before is not None and after is not None:
        before, after = _without_unused(before, after)
    # The files are the same and nothing else changed: Terraform gets exactly what it got before.
    identical = bool(before) and before is not None and after is not None and _identical(before, after)
    nothing = bool(same_files) and identical
    programs: set[str] = set()
    assumed_vars: set[str] = set()
    tags = plan_tags if plan else False if nothing else _tags_of_a_neutral_change(before, after, programs, assumed_vars)
    if tags is None:
        return before_diagnostics, after_diagnostics

    behind: set[str] = set()
    modules = {name: block.body for name, block in (after or {}).items() if block.kind == "module" and isinstance(block.body, dict)}
    ranged = {name for name, body in modules.items()
              if (ranged_module(body) or floating_module(body)) and not pinned_module(body)}
    # Without a version, also a new major version: only a change that cannot reach the module leaves it as it was.
    floating = {name for name, body in modules.items() if floating_module(body)}
    # A branch or a tag of a Git repository.
    loose = {name for name, body in modules.items() if name not in ranged and not pinned_module(body)
             and not str(body.get("source")).strip('"').startswith(".")}
    used = set(ranged) if nothing else set()
    conditions = {d.resource for d in after_diagnostics if d.code == "UNSUPPORTED_IAM_SEMANTICS"}

    # Precompute bidirectional edit connectivity for disconnected-gap inheritance.
    can_disconnect = False
    edited = {a for a in before.keys() | after.keys()
              if a not in before or a not in after or before[a].fingerprint != after[a].fingerprint
              or before[a].overrides != after[a].overrides} if before is not None and after is not None else set()
    edit_deps: set[str] = set()
    edit_users: set[str] = set()
    rev_before: dict[str, set[str]] = {}
    rev_after: dict[str, set[str]] = {}
    all_new_isolated_resources = False
    if (not plan and not nothing and not tags and same_files is True and same_commands
            and before is not None and after is not None):
        if edited and all(
            (b := side.get(a)) is None or (
                b.kind in ("resource", "variable", "local")
                and not (wb := without_program(b)).everything
                and not wb.live
                and not b.duplicate
            )
            for a in edited for side in (before, after)
        ):
            rev_before, rev_after = _reverse_refs(before), _reverse_refs(after)
            edit_deps = _reach_forward(before, edited) | _reach_forward(after, edited)
            edit_users = _reach_reverse(edited, rev_before) | _reach_reverse(edited, rev_after)
            if not any(
                (b := side.get(a)) is not None and (
                    b.kind in ("provider", "terraform", "other")
                    or without_program(b).everything
                    or b.duplicate
                )
                for a in edit_users for side in (before, after)
            ):
                can_disconnect = True
                all_new_isolated_resources = (
                    edit_users == edited
                    and all(a not in before and a in after and after[a].kind == "resource" for a in edited)
                )

    def _disconnected(owners: list[str]) -> bool:
        if not can_disconnect or before is None or after is None:
            return False
        if not all(
            o in before and o in after
            and before[o].fingerprint == after[o].fingerprint
            and before[o].overrides == after[o].overrides
            and not before[o].duplicate and not after[o].duplicate
            for o in owners
        ):
            return False
        gap_deps = _reach_forward(before, owners) | _reach_forward(after, owners)
        gap_users = _reach_reverse(owners, rev_before) | _reach_reverse(owners, rev_after)
        if not floating.isdisjoint(gap_deps):
            return False
        if not edit_users.isdisjoint(gap_deps) or not gap_users.isdisjoint(edit_deps):
            return False
        has_everything = False
        for a in gap_deps:
            for side in (before, after):
                b = side.get(a)
                if b is None:
                    continue
                if b.duplicate:
                    return False
                wb = without_program(b)
                if wb.live and b.kind != "module":
                    return False
                if wb.everything:
                    has_everything = True
        if has_everything and not all_new_isolated_resources:
            return False
        used.update(ranged & gap_deps)
        behind.update(name for name in gap_deps if name.startswith("var."))
        return True

    def unchanged(diagnostic: Diagnostic) -> bool:
        if nothing:
            return True
        if tags and _may_choose_by_tag(diagnostic, no_tags, conditions) and not (
                diagnostic.code == "UNRESOLVED_REFERENCE" and diagnostic.attribute == "policy"
                and before and after and _source_arn_policy(diagnostic.resource, before)
                and _source_arn_policy(diagnostic.resource, after)) and not (
                diagnostic.code in _READ_ELSEWHERE and before and after
                and _policy_in_sight(diagnostic.resource, before) and _policy_in_sight(diagnostic.resource, after)):
            return False
        if plan:
            return diagnostic.code in INHERITABLE | _READ_IN_PLAN
        if diagnostic.code == "INVALID_VARIABLE_FILE":
            # The file is the same: a change of it shows at every variable. Nothing that was edited uses a variable.
            return (same_files is True and same_commands and before is not None and after is not None
                    and not any(name.startswith("var.") for side in (before, after) for name in _reach_forward(side, edited)))
        if diagnostic.code not in INHERITABLE | _ONE_RESOURCE or before is None or after is None:
            return False
        owners, earlier = _owners(diagnostic, after, short), _owners(diagnostic, before, short)
        if diagnostic.code == _BY_TYPE and not diagnostic.resource and owners and earlier:
            # One more or one less of a type that gives no access. It says nothing about the others.
            owners = [a for a in owners if a in before or not gives_no_access(after[a])]
            earlier = [a for a in earlier if a in after or not gives_no_access(before[a], before[a])]
            if not owners and not earlier:
                return True
        if not owners or sorted(owners) != sorted(earlier):
            return False
        same_answers = same_files is True and same_commands and not tags
        old, new = (_closure(side, owners, same_files, same_answers) for side in (before, after))
        if identical and same_files is False and any(
                name in modules and (name in ranged or pinned_module(modules[name])) for name in new or ()):
            return False   # what changed is a file, and this module can be the reason to have it
        if new and not floating.isdisjoint(new) and (tags or same_files is not True or identical):
            return False   # it can read tags, or files that are not known
        if not same_commands and new and not ranged.isdisjoint(new):
            return False   # `terraform init -upgrade` loads a newer version
        if same_answers and before and after and old and new and not edited.isdisjoint(old | new) and any(
                without_program(side[name]).live for side, names in ((before, old), (after, new)) for name in names if name in side):
            old = None   # it is asked with something that this change edits
        if old is None or new is None:
            return _disconnected(owners)
        used.update((ranged | loose) & new)
        behind.update(name for name in new or () if name.startswith("var."))
        # `neutral_change` compared what is in them. A harmless setting can have moved to another variable.
        return all(name.startswith(("var.", "local.")) for name in old ^ new)

    shared = ({_same(d) for d in before_diagnostics if d.blocks_analysis}
              & {_same(d) for d in after_diagnostics if d.blocks_analysis})
    inherited = {_same(d) for d in after_diagnostics if _same(d) in shared and unchanged(d)}
    # The setting that uses the default is the same on both sides, and so is whatever overrides it.
    assumed = set() if plan else {same for same in shared if same[0] == VARIABLE_DEFAULT}
    if not plan and not nothing and before is not None and after is not None:
        # Every resource of the type is new, and was found to be empty and to give nobody access.
        assumed |= {_same(d) for d in after_diagnostics if d.blocks_analysis and _same(d) not in shared and _judged(d, before, after)}
        # Or every resource of the type is gone, and none of them gave anybody access.
        assumed |= {_same(d) for d in before_diagnostics if d.blocks_analysis and _same(d) not in shared and _judged(d, after, before, gone=True)}
    if inherited and programs:
        names = sorted(programs)
        after_diagnostics = [*after_diagnostics, Diagnostic(
            PROGRAM, "A new program version or a new setting of a program is not checked: " + ", ".join(names[:5])
            + (" and more" if len(names) > 5 else "") + ". It can use every right that is already there.", blocks_analysis=False)]
    if inherited and used:
        full = {inner: name for name, inner in short.items()}
        names = sorted(full.get(name, name) for name in used)
        after_diagnostics = [*after_diagnostics, Diagnostic(
            MODULE_VERSION, "Terraform may load a newer version of " + ", ".join(names[:5]) + (" and more" if len(names) > 5 else "")
            + ", with or without this change, because the version is a range or not given. An exact version prevents this.", blocks_analysis=False)]
    if assumed_vars:
        names = sorted(assumed_vars)
        after_diagnostics = [*after_diagnostics, Diagnostic(
            UNSEEN_VALUES, "The default of " + ", ".join(names[:5]) + (" and more" if len(names) > 5 else "")
            + " was used. A -var flag, TF_VAR_ environment variable or .tfvars file can override it.",
            blocks_analysis=False)]
    if inherited and behind:
        names = sorted(behind)
        after_diagnostics = [*after_diagnostics, Diagnostic(
            UNSEEN_VALUES, "Parts that were not analyzed use " + ", ".join(names[:5]) + (" and more" if len(names) > 5 else "")
            + ". Values set outside these files (-var, TF_VAR_ or a workspace) were taken to be the same before and after.",
            blocks_analysis=False)]
    return tuple(  # type: ignore[return-value]
        [replace(d, inherited=True) if d.blocks_analysis and _same(d) in inherited
         else replace(d, blocks_analysis=False) if _same(d) in assumed else d for d in side]
        for side in (before_diagnostics, after_diagnostics))


def _runs_command(value: Any) -> bool:
    if isinstance(value, list):
        return any(map(_runs_command, value))
    return isinstance(value, dict) and any(
        key.strip('"') in {"command", "commands", "provisioner", "local-exec", "remote-exec"}
        or _runs_command(item) for key, item in value.items())


def inherited_without_services(
    before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]],
    before_notes: list[Diagnostic], after_notes: list[Diagnostic], short: Mapping[str, str],
    services: tuple[str, ...], same_files: Optional[bool],
) -> Optional[list[Diagnostic]]:
    """Return the inherited gaps after removing service edits, or None if review is still needed."""
    if before is None or after is None:
        return None
    edits = set(places_to_look(before, after))
    if not edits:
        return None
    prefixes = tuple(name + "_" for name in services)
    for address in edits:
        old, new = before.get(address), after.get(address)
        block = new or old
        if (block is None or block.kind not in ("resource", "data")
                or not block.type.startswith(prefixes)):
            return None

    # Follow affected values through unchanged locals and same-service readers.
    # Keep those readers in the inheritance check, including their file dependencies.
    sources = changed_sources(before, after)
    remaining = []
    diagnostics = []
    for blocks, notes in ((before, before_notes), (after, after_notes)):
        reverse: dict[str, set[str]] = {}
        for address, block in blocks.items():
            if (address in edits or before.get(address) != after.get(address)) and _runs_command(block.body):
                return None
            if block.duplicate or (block.everything and address not in edits):
                return None
            for ref in block.references:
                reverse.setdefault(ref, set()).add(address)

        for prefix in prefixes:
            roots = {a for a in edits if a in blocks and blocks[a].type.startswith(prefix)}
            if not roots:
                continue
            inputs = sources & _reach_forward(blocks, roots) & blocks.keys()
            for address in _reach_reverse(roots | inputs, reverse):
                block = blocks[address]
                if address in edits or block.kind == "local" or (block.kind == "variable" and address in inputs):
                    continue
                if (block.kind not in ("resource", "data") or not block.type.startswith(prefix)
                        or _runs_command(block.body)):
                    return None

        remaining.append({a: b for a, b in blocks.items() if a not in edits})
        keep = []
        for note in notes:
            if not note.blocks_analysis:
                continue
            owners = _owners(note, blocks, short)
            if not owners:
                return None
            # A type-wide gap still belongs to every unedited instance of that type.
            if note.code != _BY_TYPE or not edits.issuperset(owners):
                keep.append(note)
        diagnostics.append(keep)

    if not neutral_change(*remaining):
        return None
    sides = mark_inherited(remaining[0], remaining[1], diagnostics[0], diagnostics[1],
                           short=short, same_files=same_files)
    if any(d.blocks_analysis and not d.inherited for side in sides for d in side):
        return None
    return [d for d in sides[1] if d.inherited]
