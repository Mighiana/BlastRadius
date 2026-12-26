"""Newer ast parsers accept PEP 701 f-strings even with feature_version=3.11."""

import ast
import io
import tokenize
from pathlib import Path


def test_package_python311_syntax():
    conflicts = []
    for path in (Path(__file__).resolve().parents[1] / "blastradius").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        ast.parse(source, filename=str(path), feature_version=(3, 11))
        quotes = []
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            kind = tokenize.tok_name[token.type]
            if kind == "FSTRING_END":
                quotes.pop()
            elif kind in ("STRING", "FSTRING_START"):
                literal = token.string.lstrip("rRbBuUfF")
                if any(quote in literal for quote in quotes):
                    conflicts.append((path.name, token.start[0]))
                if kind == "FSTRING_START":
                    quotes.append(literal[:3] if literal.startswith(("'''", '"""')) else literal[0])
    assert not conflicts
