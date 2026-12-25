"""Every message code of the engine needs a readable name on the website."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CODE = re.compile(r'[Dd]iagnostic\([^"]{0,120}?"([A-Z][A-Z_]{5,})"')


def test_every_engine_code_has_a_readable_name():
    codes = {
        code
        for path in (ROOT / "blastradius").rglob("*.py")
        for code in CODE.findall(path.read_text(encoding="utf-8"))
    }
    text = (ROOT / "web/src/components/diagnostics.ts").read_text(encoding="utf-8")
    labels = text.split("CODE_LABEL", 1)[1].split("};", 1)[0]
    named = set(re.findall(r"^  ([A-Z_]+): '[^']+'", labels, re.MULTILINE))
    assert "INVALID_INGRESS" in codes and len(codes) > 20
    assert codes - named == set()
