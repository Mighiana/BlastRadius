import io
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from blastradius.cli import json_payload
from blastradius.evidence_text import Statement, explain as render, main, markdown
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.security.decision import decide


def resolve(payload: dict[str, Any], pointer: str) -> Any:
    assert pointer.startswith("/")
    value: Any = payload
    for part in pointer.split("/")[1:]:
        key = part.replace("~1", "/").replace("~0", "~")
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def explain(payload: dict[str, Any], style: str = "technical") -> list[Statement]:
    statements = render(payload, style)
    for row in statements:
        assert row["role"] in {"changed", "reason", "evidence", "uncertain", "action", "result"}
        assert row["pointers"]
        for pointer in row["pointers"]:
            resolve(payload, pointer)
        if "finding" in row:
            assert 0 <= row["finding"] < len(payload["new_findings"])
            assert any(ref.startswith(f"/new_findings/{row['finding']}") for ref in row["pointers"])
    return statements


def report(before: str, after: str) -> dict[str, Any]:
    first, second = (
        analyze(build_graph(parse_directory(Path("examples") / folder)), folder)
        for folder in (before, after)
    )
    diff = compare(first, second)
    return json_payload(diff, decide(diff))


def test_block() -> None:
    payload = report("safe", "vulnerable")
    statements = explain(payload)
    assert statements == explain(json.loads(json.dumps(payload)))
    assert "BLOCK CHANGE" in statements[1]["sentence"]
    assert {s["kind"] for s in statements} == {
        "coverage",
        "decision",
        "new path",
        "exposure",
        "policy",
    }
    assert any(
        "0.0.0.0/0 (any address on the internet) on port 22" in s["sentence"] for s in statements
    )


def test_review_incomplete() -> None:
    statements = explain(report("customer/before", "customer/review"))
    assert statements[0]["kind"] == "coverage"
    assert "incomplete" in statements[0]["sentence"]
    assert "REVIEW REQUIRED" in statements[1]["sentence"]
    assert "SAFE TO MERGE" not in markdown(statements)


def test_safe() -> None:
    statements = explain(report("vulnerable", "safe"))
    assert "SAFE TO MERGE applies only within the documented coverage" in statements[1]["sentence"]
    assert any(s["kind"] == "removed path" for s in statements)


@pytest.mark.parametrize(
    "before,after",
    [("safe", "vulnerable"), ("vulnerable", "safe"), ("customer/before", "customer/review")],
)
def test_evidence(before: str, after: str) -> None:
    payload = report(before, after)
    for statement in explain(payload):
        fields = [resolve(payload, pointer) for pointer in statement["pointers"]]
        evidence = json.dumps(fields)
        sentence = statement["sentence"]
        for token in re.findall(r"aws_\w+\.\w+|[0-9.]+/\d+|(?<!\w)-?\d+", sentence):
            assert re.search(r"(?<!\w)" + re.escape(token) + r"(?!\w)", evidence)
        if statement["kind"] in ("new path", "removed path"):
            for name in sentence.split(" through ")[1].removesuffix(".").split(" → "):
                assert name in evidence


def test_hostile_markdown() -> None:
    name = "\n\x00\u202e`[click](https://example.org)<b>@person\r" + "x" * 500
    statements = explain(
        dict(decision="REVIEW REQUIRED", analysis_complete=True, newly_exposed=[name])
    )
    sentence = statements[-1]["sentence"]
    assert len(sentence) < 160
    assert not any(c in sentence for c in "\n\x00\u202e\r")
    line = markdown(statements).splitlines()[-1]
    assert re.fullmatch(r"- `[^`@<>]+`", line)


def test_optional_and_unknown() -> None:
    minimal = dict(decision="SAFE TO MERGE", analysis_complete=True)
    assert explain(minimal) == explain(dict(minimal, unknown={"port": 999}))
    assert len(explain(minimal)) == 2


def test_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    payload = report("safe", "vulnerable")
    source = tmp_path / "result.json"
    source.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["explain", str(source), "--format", "json"])
    assert main() == 0
    assert json.loads(capsys.readouterr().out) == explain(payload)
    monkeypatch.setattr(sys, "argv", ["explain", "-", "--format", "markdown"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert main() == 0
    assert capsys.readouterr().out.strip() == markdown(explain(payload))
    for bad in ("{", "[]", "{}", '{"decision":"BLOCK CHANGE","analysis_complete":1}'):
        monkeypatch.setattr(sys, "stdin", io.StringIO(bad))
        assert main() == 2
        captured = capsys.readouterr()
        assert not captured.out
        assert len(captured.err.splitlines()) == 1


@pytest.mark.parametrize(
    "protocol,low,high,suffix",
    [
        ("-1", 0, 0, " on all ports"),
        ("all", 22, 22, " on all ports"),
        ("tcp", 0, 65535, " on all ports"),
        ("6", 0, 100, " on ports 0 to 100"),
        ("udp", 53, 53, " on port 53"),
        ("17", 10, 20, " on ports 10 to 20"),
        ("icmp", 8, 8, ""),
        ("icmpv6", 1, 4, ""),
        ("1", 3, 4, ""),
        ("58", 1, 2, ""),
        ("tcp", None, None, ""),
        ("tcp", True, 22, ""),
        ("udp", 20, 10, ""),
    ],
)
def test_ingress(protocol: str, low: object, high: object, suffix: str) -> None:
    meta = dict(cidr="::/0", protocol=protocol, from_port=low, to_port=high)
    edge = dict(relationship="INGRESS_ALLOWS", target="sg", metadata=meta)
    payload = dict(decision="BLOCK CHANGE", analysis_complete=True, edge_evidence=[edge])
    statement = explain(payload)[-1]
    assert statement["sentence"] == (
        f"sg allows connections from ::/0 (any address on the internet){suffix}."
    )
    assert "/edge_evidence/0/metadata/protocol" in statement["pointers"]
    edge["metadata"] = {"cidr": "192.0.2.0/24"}
    fallback = explain(payload)[-1]
    assert fallback["sentence"] == "sg allows connections from 192.0.2.0/24."
    assert all("port" not in p for p in fallback["pointers"])


def test_inherited_gaps() -> None:
    gap = dict(resource="aws_instance.web", message="Unknown profile.", blocks_analysis=True)
    entries = [
        dict(gap, phase="before"),
        dict(gap, phase="after", inherited=True),
        dict(message="Outside modeled coverage: aws_example", blocks_analysis=True),
        dict(message="Ignored", blocks_analysis=False),
    ]
    payload = dict(decision="SAFE TO MERGE", analysis_complete=False, coverage_diagnostics=entries)
    statements = explain(payload)
    assert statements[1]["sentence"] == (
        "SAFE TO MERGE applies to this change only. Other parts were not analyzed."
    )
    assert len(statements) == 4
    assert "aws_instance.web" in statements[2]["sentence"]
    assert "Unknown profile." in statements[2]["sentence"]
    assert statements[2]["pointers"] == ["/coverage_diagnostics/0", "/coverage_diagnostics/1"]
    assert "Outside modeled coverage: aws_example" in statements[3]["sentence"]


def test_gap_limit() -> None:
    gaps = [dict(resource=f"sg.{i}", message="Unknown", blocks_analysis=True) for i in range(13)]
    payload = dict(
        decision="REVIEW REQUIRED", analysis_complete=False, coverage_diagnostics=gaps * 2
    )
    details = explain(payload)[2:]
    assert len(details) == 11
    assert "sg.9" in details[9]["sentence"]
    assert details[-1]["sentence"] == "This list omits 3 more coverage gaps."


def test_note_limit() -> None:
    note = "a" * 499 + "."
    payload = dict(decision="BLOCK CHANGE", analysis_complete=True, policy_notes=[note, note + "x"])
    statements = explain(payload)
    assert note in statements[-2]["sentence"]
    assert "a" * 499 + "…" in statements[-1]["sentence"]
