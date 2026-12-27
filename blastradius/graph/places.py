"""Where to look: the edited parts of a change that this tool did not settle by itself.

A project has many parts that cannot be read, and naming all of them helps nobody. The places come
from the rules that decide whether a change is neutral (`graph/inherited.py`), so the list and the
decision cannot disagree. A place is not a danger: it says what a person still has to look at.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from dataclasses import asdict, dataclass, replace
from typing import Any, Iterable, Iterator, Mapping, Optional

from blastradius.brand import NAME
from blastradius.graph.inherited import TAGS_READ, edited_settings, places_to_look
from blastradius.graph.topics import FILES, ORDER, SETUP, topic_of
from blastradius.parser.blocks import Block
from blastradius.parser.local_modules import inside
from blastradius.parser.program import SECRET
from blastradius.parser.traced import changed_sources, reached

NEW, REMOVED, CHANGED, READ, FILE, VALUES, TWICE, USED, UNREAD, HIDDEN = (
    "new", "removed", "changed", "reads", "file", "values", "twice", "used", "unread", "hidden")
MAX_PLACES = 200
IN_HEADLINE = 3
# Settings whose old and new value may be shown: they name a version or a number of copies, never a secret.
_SHOWN = frozenset({"version", "source", "engine_version", "count", "instance_count"})
_PLAIN = re.compile(r'"?([\w.:/=?<>~, -]{1,80})"?')
# The settings of a local module get a name with a number that nobody has written.
_INSIDE = re.compile(r"\b(local|var|output|data\.\w+|\w+)\.m_[0-9a-f]{32}\b")
_AWS = re.compile(r"aws_|awscc_")
_MODULE_STEP = re.compile(r"\bmodule\.[\w-]+(?:\[[^\]]*\])?\.")
_NO_PROVIDER = re.compile(r"(?:random|time|null|terraform|local|tls|archive|template|external|http)_")


@dataclass(frozen=True)
class Place:
    address: str
    change: str                      # new, removed, changed, reads (it uses a setting that changed), file, values, twice, used, unread or hidden
    settings: tuple[str, ...] = ()
    detail: str = ""                 # `5.1.0 -> 5.2.0`, only for one setting or for a value without a name
    through: tuple[str, ...] = ()    # the variables and locals that changed
    provider: str = ""               # the service when it is not AWS
    source_file: str = ""
    copies: int = 1                  # in how many copies of a local module it changed the same way
    topic: str = FILES               # what it is about; see `topics.py`

    @property
    def text(self) -> str:
        """What changed there, in a few words."""
        if self.address == TAGS_READ:
            return "a changed tag is read somewhere in the project"
        if self.change == FILE:
            return "changed, and the Terraform code may use this file"
        if self.change == UNREAD:
            return "changed, in a module that is not read"
        if self.change == HIDDEN:
            return f"what is in this module can no longer be compared: {self.detail}"
        if self.change == VALUES and posixpath.basename(self.address) == ".terraform-version":
            return "changed, and chooses the Terraform version"
        if self.change == VALUES:
            return "changed, and can give the variables other values"
        settings = ", ".join(self.settings[:4]) + (f" and {len(self.settings) - 4} more" if len(self.settings) > 4 else "")
        words = {NEW: "is new", REMOVED: "was removed", READ: "uses something that changed",
                 TWICE: "is defined more than once"}.get(self.change) or (
            f"{settings} {self.detail}".strip() if self.detail and len(self.settings) < 2 else f"{settings} changed" if settings else "changed")
        if self.change == USED:
            words += ", and something that is not read may use it"
        if self.through:
            words += " through " + ", ".join(self.through[:2])
        return words + (f", also in {self.copies - 1} more cop{'y' if self.copies == 2 else 'ies'} of the module" if self.copies > 1 else "")

    @property
    def rank(self) -> int:
        """What decides about access in AWS comes first."""
        return ORDER.index(self.topic)

    def __str__(self) -> str:
        return f"{self.address}: {self.text}"


def _name(block: Block) -> str:
    """The address, or a short name for a block that has none."""
    if block.kind != "other":
        return _INSIDE.sub(lambda m: "a value inside a module" if m[1] in ("local", "var") else m[1] + " in a module", block.address)
    body = block.body
    if block.type == "module_files":
        return re.sub(r"\A(?:\.\./)+", "", posixpath.normpath(block.source_file)) if block.source_file else "the files of the local modules"
    if isinstance(body, dict):
        if block.type.startswith("module_") and isinstance(body.get("of"), str):
            section = block.type.removeprefix("module_")
            inner = body.get(section)
            name = str(next(iter(inner))).strip('"') if section == "output" and isinstance(inner, dict) and len(inner) == 1 else ""
            return f"{body['of'].strip('.')} {section} {name}".strip()
        if block.type == "import" and body.get("to"):
            return "import of " + re.sub(r"[${}\"]", "", str(body["to"]))[:120]
        if len(body) == 1:
            return f"{block.type}.{str(next(iter(body)))}".replace('"', "")
    return block.type


def _other_settings(old: Block, new: Block) -> set[str]:
    """What differs in an output, by the names of its settings."""
    sides = []
    for block in (old, new):
        body = block.body.get("output", block.body) if isinstance(block.body, dict) else {}
        inner = next(iter(body.values()), None) if isinstance(body, dict) and len(body) == 1 else None
        sides.append(inner if isinstance(inner, dict) else {})
    return {name for name in sides[0].keys() | sides[1].keys() if sides[0].get(name) != sides[1].get(name)}


def _provider(kind: str) -> str:
    return "" if "_" not in kind or _AWS.match(kind) or _NO_PROVIDER.match(kind) else kind.split("_", 1)[0]


def _about(block: Block, settings: Iterable[str], old: Optional[Block], new: Optional[Block]) -> Iterable[str]:
    """The settings that say what a place is about. Of a new or removed module these are all that it is given."""
    if old is not None and new is not None:
        return settings
    return block.body.keys() if block.kind == "module" and isinstance(block.body, dict) else ()


def _value(value: Any) -> Optional[str]:
    found = _PLAIN.fullmatch(str(value)) if isinstance(value, (str, int, float)) and not isinstance(value, bool) else None
    return found[1] if found else None


def _holding(value: Any, text: str, inside: Mapping[Any, Any] = {}) -> Iterator[Mapping[Any, Any]]:
    """For each time that `text` is in the value: the object that it is a setting of."""
    if isinstance(value, dict):
        for item in value.values():
            yield from _holding(item, text, value)
    elif isinstance(value, list):
        for item in value:
            yield from _holding(item, text, inside)
    elif isinstance(value, str):
        yield from (inside for _ in re.finditer(rf"(?<![\w.:]){re.escape(text)}(?![\w.])", value))


def _opened(was: Any, now: Any) -> str:
    """Says that the whole internet is in a value now, and with which ports, when they stand beside it."""
    for cidr in ("0.0.0.0/0", "::/0"):
        old, new = ([_ports(rule) for rule in _holding(value, cidr)] for value in (was, now))
        if len(new) > len(old):
            ports = sorted((Counter(new) - Counter(old)).keys() - {""}, key=lambda text: int(text.split("-")[0]))
            count = "one more place" if len(new) == len(old) + 1 else f"{len(new) - len(old)} more places"
            return (f"now holds {cidr}, the whole internet" if not old else f"holds {cidr}, the whole internet, in {count}") + (
                f" (port{'s' if len(ports) > 1 else ''} {', '.join(ports[:4])}{' and more' if len(ports) > 4 else ''})" if ports else "")
    return ""


def _ports(rule: Mapping[Any, Any]) -> str:
    first, last = (str(rule.get(name, rule.get("port", ""))).strip('"') for name in ("from_port", "to_port"))
    if not all(re.fullmatch(r"[0-9]{1,5}", port) for port in (first, last)):
        return ""
    return first if first == last else f"{first}-{last}"


def _detail(old: Optional[Block], new: Optional[Block], settings: tuple[str, ...]) -> str:
    if old is None or new is None or not isinstance(old.body, dict) or not isinstance(new.body, dict):
        return ""
    if len(settings) == 1:
        name = settings[0]
        was, now = _value(old.body.get(name)), _value(new.body.get(name))
        if name in _SHOWN and was and now and was != now and not SECRET.search(was + now):
            return f"{was} -> {now}"
        return _opened(old.body.get(name), new.body.get(name))
    return "" if settings else _opened(old.body, new.body)


def find_places(before: Optional[Mapping[str, Block]], after: Optional[Mapping[str, Block]],
                names: Mapping[str, str] = {}) -> list[Place]:
    """The places of a change of Terraform files. `names` gives the full address of a resource in a local module."""
    if before is None or after is None:
        return []
    found = places_to_look(before, after)
    sources = changed_sources(before, after)
    places: dict[tuple[str, str], Place] = {}
    # An output has no address of its own here: a new text of it is another block with the same name.
    replaced = {_name(block): block for address, block in before.items() if address not in after and block.kind == "other"}
    rewritten = {_name(block): block for address, block in after.items() if address not in before and block.kind == "other"}
    for address in sorted(found):
        old, new = before.get(address), after.get(address)
        if old is not None and new is None and old.kind == "other" and (now := rewritten.get(_name(old))) is not None:
            if now.address not in found:
                settings = tuple(sorted(_other_settings(old, now)))
                places[(_name(now), CHANGED)] = Place(_name(now), CHANGED, settings, source_file=now.source_file, topic=topic_of(now, settings, ""))
            continue
        block = new or old
        if block is None:
            places[(address, "")] = Place(address, CHANGED, topic=SETUP)
            continue
        earlier = replaced.get(_name(block)) if old is None and block.kind == "other" else None
        settings = tuple(sorted(_other_settings(earlier, block) if earlier else found[address]))
        same = old is not None and new is not None and old.fingerprint == new.fingerprint and old.overrides == new.overrides
        through = tuple(sorted({_INSIDE.sub("a value inside a module", s) for s in sources if reached(block.body, {s})})) if new is not None and old is not None and same else ()
        change = CHANGED if earlier else NEW if old is None else REMOVED if new is None else READ if same and not through else CHANGED
        name = names.get(address, _name(block))
        if block.type == "module_files" and block.source_file:
            change = UNREAD
        elif old is not None and new is not None and old.duplicate and new.duplicate and not found[address]:
            change = TWICE
        provider = _provider(block.type) if block.kind in ("resource", "data") else ""
        places[(name, change)] = Place(
            name, change, settings if change == CHANGED else (), _detail(old, new, settings), through,
            provider, block.source_file, topic=topic_of(block, _about(block, settings, old, new), provider))
    return sorted(_once(_without_echoes(places.values(), after)), key=lambda place: (place.rank, place.address))


def _without_echoes(places: Iterable[Place], after: Mapping[str, Block]) -> list[Place]:
    """Without what another place says already: an import of a listed resource, and a new local that a listed part uses."""
    listed = list(places)
    names = {place.address for place in listed}
    used = {name for place in listed for name in (after[place.address].references if place.address in after else ())}
    return [place for place in listed if not (
        place.change == NEW and (place.address.removeprefix("import of ") in names - {place.address}
                                 or place.address.startswith("local.") and place.address in used))]


def _once(places: Iterable[Place]) -> list[Place]:
    """One place for the same edit in every copy of a local module."""
    found: dict[tuple, Place] = {}
    for place in places:
        inner = _MODULE_STEP.sub("", place.address)
        copied = inner != place.address and bool(place.source_file) and "/" in place.source_file
        key = (inner if copied else place.address, replace(place, address="", copies=1))
        found[key] = replace(found[key], copies=found[key].copies + 1) if key in found else place
    return list(found.values())


def edited_places(before: Mapping[str, Block], after: Mapping[str, Block], names: Mapping[str, str] = {}) -> list[Place]:
    """Every edited part, for a change that is harmless by itself but beside something that is not read."""
    found = []
    for address in sorted(before.keys() | after.keys()):
        old, new = before.get(address), after.get(address)
        block = new or old
        if block is None or old is not None and new is not None and old.fingerprint == new.fingerprint and old.overrides == new.overrides:
            continue
        settings = tuple(sorted(edited_settings(old, new))) if old and new else ()
        provider = _provider(block.type) if block.kind in ("resource", "data") else ""
        found.append(Place(names.get(address, _name(block)), USED if old and new else NEW if new else REMOVED, settings,
                           _detail(old, new, settings), (), provider, block.source_file, topic=topic_of(block, _about(block, settings, old, new), provider)))
    return sorted(_once(_without_echoes(found, after)), key=lambda place: (place.rank, place.address))


_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')


def without_unread(places: Iterable[Place], unread: Mapping[str, str], after: Mapping[str, Block] = {}) -> list[Place]:
    """One place for a module that only the old files let us read, instead of one for each part that seems to be gone.

    An output with a value from such a module reads differently for that reason alone.
    """
    listed = list(places)
    gone = {module for place in listed if place.change == REMOVED and (module := inside(place.address, unread))}
    follows = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(gone))) + r")(?![\w-])") if gone else None
    outputs = {_name(block) for block in after.values() if follows and block.type == "output" and isinstance(block.body, dict)
               and any(isinstance(item, dict) and follows.search(_QUOTED.sub(  # `"module.sg label"` is only a text
                   lambda text: text[0] if "${" in text[0] else '""', str(item.get("value")))) for item in block.body.values())}
    return [place for place in listed if place.address not in gone and inside(place.address, gone) is None
            and not (place.address in outputs and place.settings == ("value",))] + [
        Place(module, HIDDEN, detail=unread[module], topic=SETUP) for module in sorted(gone)]


def file_places(changed: Iterable[str], change: str = FILE) -> list[Place]:
    """Files that are not read here and that the code may use."""
    return [Place(path, change, source_file=path,
                  topic=SETUP if change == VALUES and posixpath.basename(path) == ".terraform-version" else FILES)
            for path in sorted(changed)[:MAX_PLACES]]


def place_payloads(places: list[Place]) -> list[dict]:
    """For JSON output."""
    return [{**asdict(place), "settings": list(place.settings), "through": list(place.through), "text": place.text}
            for place in places[:MAX_PLACES]]


def summary(places: list[Place], limit: int = IN_HEADLINE) -> str:
    """One or two sentences for the headline."""
    others = list(dict.fromkeys(place.provider for place in places if place.provider))
    shown = "; ".join(map(str, places[:limit])) + (f"; and {len(places) - limit} more" if len(places) > limit else "")
    if others and all(place.provider for place in places):
        return (f"Nothing that {NAME} checks in AWS changes here. It does not check {', '.join(others)}, "
                f"so look at {'this place' if len(places) == 1 else 'these places'} yourself: {shown}.")
    topics = ", ".join(topics_of(places))
    return f"Look at {'one place' if len(places) == 1 else f'{len(places)} places'} before merging ({topics}): {shown}."


def topics_of(places: Iterable[Place]) -> list[str]:
    """What the places are about, the most important first."""
    return sorted({place.topic for place in places}, key=ORDER.index)
