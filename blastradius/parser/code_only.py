"""The code of a Terraform file without its comments and its layout.

Two versions of a file that was not parsed are the same code when this is the same. Only what is certain is left out: lines
that are a comment as a whole, empty lines, the description of a variable, and the spaces at the ends of a line and around the
first `=`. A heredoc stays as it is, and so does all that follows one with another heredoc in it.
"""

from __future__ import annotations

import re

_HEREDOC = re.compile(r"<<[-~]?[ \t]*([^\s\"'(){}\[\],]+)$")
_SETTING = re.compile(r'^([\w.-]+|"[\w.-]+")[ \t]*=[ \t]*(?![=>~])')   # and not `"a = b",`, a text in a list

_VARIABLE = re.compile(r'variable[ \t]+"?[\w-]+"?[ \t]*\{')
_DESCRIPTION = re.compile(r'description="(?:[^"\\$%]|\\.)*"')
_TEXT = re.compile(r'"(?:[^"\\]|\\.)*"')


def code_only(text: str) -> str:
    lines: list[str] = []
    depth = 0          # open brackets of the variable we are in; 0: in none, or it is not certain
    marker = ""        # the word that ends the heredoc we are in
    as_it_is = False
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if as_it_is or marker:
            lines.append(raw)
            as_it_is |= "<<" in raw
            marker = "" if line == marker else marker
        elif line and (not line.startswith(("#", "//")) or "*/" in line):
            line = _SETTING.sub(r"\1=", line)
            if depth == 1 and _DESCRIPTION.fullmatch(line):
                continue   # nothing can read it
            lines.append(line)
            code = _TEXT.sub("", line)
            if _VARIABLE.fullmatch(line) and raw == raw.lstrip():
                depth = 1
            elif depth:
                depth = 0 if re.search(r"[\"#]|//|/\*|\*/|<<", code) else depth + len(re.findall(r"[\[({]", code)) - len(re.findall(r"[\])}]", code))
            if start := _HEREDOC.search(line):
                marker = start[1]
    return "\n".join(lines)


def same_code(old: str, new: str) -> bool:
    return old == new or code_only(old) == code_only(new)
