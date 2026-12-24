"""Removing a sensitive tag must not quietly weaken the decision."""

from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.diff_engine import Verdict
from blastradius.parser import parse_directory
from blastradius.security.decision import Decision, decide

SAFE = Path("examples/safe/main.tf").read_text(encoding="utf-8")
RISKY = Path("examples/vulnerable/main.tf").read_text(encoding="utf-8")
BUCKET = "aws_s3_bucket.customer_data"


def _untag(text):
    lines = [line for line in text.splitlines() if "Sensitive = " not in line and "DataClass = " not in line]
    assert len(lines) == len(text.splitlines()) - 2
    return "\n".join(lines) + "\n"


def _judge(tmp_path, before, after):
    results = []
    for name, text in (("before", before), ("after", after)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(tmp_path / name))))
    diff = compare(*results)
    return diff, decide(diff)


@pytest.mark.parametrize("before", [SAFE, RISKY], ids=["private", "already-exposed"])
def test_removing_the_tag_needs_review(tmp_path, before):
    diff, decision = _judge(tmp_path, before, _untag(before))
    assert decision.decision is Decision.REVIEW
    assert diff.verdict is Verdict.REGRESSION
    assert f"{BUCKET} is no longer marked as sensitive" in decision.headline


def test_removing_the_tag_does_not_unblock_a_new_path(tmp_path):
    diff, decision = _judge(tmp_path, SAFE, _untag(RISKY))
    assert decision.decision is Decision.BLOCK
    assert BUCKET in diff.newly_reachable_sensitive


def test_changing_one_sensitive_value_for_another_is_not_flagged(tmp_path):
    changed = SAFE.replace('DataClass = "pii"', 'DataClass = "phi"')
    assert changed != SAFE
    assert _judge(tmp_path, SAFE, changed)[1].decision is Decision.SAFE


def test_adding_a_tag_is_not_flagged(tmp_path):
    assert not _judge(tmp_path, _untag(SAFE), SAFE)[0].new_findings
