"""The part of the GitHub comment that shows what the analysis found.

Names, file names and changed lines come from the pull request, so they are untrusted text: they
are cleaned, shortened and shown in code spans, a fenced block or escaped Markdown.
"""

from __future__ import annotations

import posixpath
import re
import unicodedata
from typing import Any

from blastradius.graph.places import IN_HEADLINE
from blastradius.parser.local_modules import NOT_READ
from blastradius.report import _safe_markdown
from blastradius.security.decision import Decision

MAX_PATHS = 3
MAX_STEPS = 10
MAX_ITEMS = 3
MAX_PLACES = 10
MAX_HEADLINE = 700
MAX_CHANGED_LINES = 6
MAX_LINE = 200
SECRET = re.compile(
    r"passw|passphrase|\bpwd\b|secret|token|(?:api|access|private)[-_]?key|\bkey\"?\s*[=:]"
    r"|credential|\bauth\b|bearer|BEGIN ",
    re.IGNORECASE,
)
# The number is a setting of the workspace, and readers of the pull request may be strangers to it.
MINIMUM = re.compile(r"is below minimum \d+")
HUNK = re.compile(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _plain(value: object, limit: int = 120) -> str:
    text = "".join(c for c in str(value) if not unicodedata.category(c).startswith("C")).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _code(value: object) -> str:
    return f"`{_plain(value).replace('`', 'ˋ') or '?'}`"


def _sentence(value: object, limit: int = 300) -> str:
    text = _safe_markdown(_plain(value, limit)).replace("~", "\\~")
    return text.replace("://", ":\u200b//").replace("www.", "www\u200b.")


def _rows(result: dict[str, Any], field: str) -> list[dict[str, Any]]:
    values = result.get(field)
    return [item for item in values if isinstance(item, dict)] if isinstance(values, list) else []


def _more(total: int, shown: int) -> list[str]:
    return [f"- {total - shown} more in the full report"] if total > shown else []


def _route(path: dict[str, Any]) -> str:
    steps = []
    nodes = path.get("nodes")
    for node in nodes if isinstance(nodes, list) else []:
        name = str(node)
        steps.append(
            "Internet" if name == "INTERNET"
            else "**data marked sensitive**" if name.startswith("sensitive_data.")
            else _code(name)
        )
    if len(steps) > MAX_STEPS:
        steps = [*steps[:4], f"{len(steps) - 8} more steps", *steps[-4:]]
    return " → ".join(steps)


def _changed_lines(result: dict[str, Any], root: str) -> list[str]:
    """The edited lines with their place, for a small edit. Larger edits are only counted."""
    rows: list[tuple[str, int, str]] = []
    files = _rows(result, "responsible_changes")
    for change in files:
        old = new = 0
        for line in str(change.get("diff") or "").split("\n")[2:]:
            if match := HUNK.match(line):
                old, new = int(match[1]), int(match[2])
            elif line.startswith("-"):
                rows.append((str(change.get("file")), old, line))
                old += 1
            elif line.startswith("+"):
                rows.append((str(change.get("file")), new, line))
                new += 1
            else:
                old, new = old + 1, new + 1
    if not rows:
        return []
    folder = root.strip("/") or "."
    names = [posixpath.normpath(posixpath.join(folder, name)) for name in dict.fromkeys(name for name, _, _ in rows)]
    if len(names) > 1 or len(rows) > MAX_CHANGED_LINES or any(SECRET.search(line) for _, _, line in rows):
        shown = ", ".join(_code(name) for name in names[:MAX_ITEMS])
        extra = f" and {len(names) - MAX_ITEMS} more files" if len(names) > MAX_ITEMS else ""
        return [f"**Changed:** {len(rows)} line{'' if len(rows) == 1 else 's'} in {shown}{extra}"]
    place = next((number for _, number, line in rows if line.startswith("+")), rows[0][1])
    lines = [line[0] + " " + _plain(line[1:], MAX_LINE) for _, _, line in rows]
    fence = "`" * max(3, 1 + max((len(run) for line in lines for run in re.findall("`+", line)), default=0))
    return [f"**Changed:** {_code(f'{names[0]}:{place}')}", "", f"{fence}diff", *lines, fence]


def _same_gap(item: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(item.get(key) for key in ("code", "message", "resource", "attribute"))


def evidence(result: dict[str, Any], title: str, root: str = ".") -> str:
    """Path, reason and changed lines in Markdown; empty when the stored result has none."""
    blocks: list[list[str]] = []
    if result.get("decision") == title and result.get("headline"):
        blocks.append([_sentence(MINIMUM.sub("is below the minimum of this workspace", str(result["headline"])), MAX_HEADLINE)])
    if title == Decision.SAFE.value:
        return "\n\n".join("\n".join(block) for block in blocks)
    critical = _rows(result, "new_critical_paths")
    paths = critical or _rows(result, "new_attack_paths")
    if paths:
        name = "New path to sensitive data" if critical else "New path from the internet"
        blocks.append([f"**{name}**", "", *(f"- {_route(path)}" for path in paths[:MAX_PATHS]),
                       *_more(len(paths), MAX_PATHS)])
    # The headline can already be the sentence of one finding.
    headline = str(result.get("headline") or "") if blocks else ""
    findings = [item for item in _rows(result, "new_findings") if str(item.get("title")) not in headline]
    if findings:
        blocks.append(["**New exposures**", "", *(f"- {_sentence(item.get('title'))}" for item in findings[:MAX_ITEMS]),
                       *_more(len(findings), MAX_ITEMS)])
    places = _rows(result, "places_to_look")
    if rest := places[IN_HEADLINE:]:   # the headline names the first ones
        blocks.append(["**Also look at**", "", *(f"- {_code(item.get('address'))}: {_sentence(item.get('text'))}" for item in rest[:MAX_PLACES]),
                       *_more(len(rest), MAX_PLACES)])
    gaps = [item for item in _rows(result, "diagnostics")
            if item.get("blocks_analysis") is True and item.get("inherited") is not True]
    if places:   # what was not read before the change either says nothing about it
        earlier = {_same_gap(item) for item in gaps if item.get("phase") == "before"}
        edited = {item.get("address") for item in places}
        gaps = [item for item in gaps if _same_gap(item) not in earlier or item.get("resource") in edited
                or not item.get("resource") and item.get("source_file") and item.get("code") != NOT_READ]   # a whole file: it can hold anything
    reasons = list(dict.fromkeys(
        f"- {_code(item['resource']) + ': ' if item.get('resource') else ''}{_sentence(item.get('message'))}"
        for item in gaps
    ))
    if reasons:
        blocks.append(["**Could not be checked**", "", *reasons[:MAX_ITEMS], *_more(len(reasons), MAX_ITEMS)])
    if changed := _changed_lines(result, root):
        blocks.append(changed)
    return "\n\n".join("\n".join(block) for block in blocks)
