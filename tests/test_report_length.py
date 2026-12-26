"""The report says every thing once: first what matters for the decision, then the rest, folded."""

from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.policy import load_policy_data
from blastradius.report import build_pr_comment, build_report
from blastradius.security.decision import Decision, decide

PROJECT = (Path(__file__).parent / "data" / "projects" / "containers" / "main.tf").read_text(encoding="utf-8")


def _reports(tmp_path, old, new, policy=None):
    sides = []
    for name, text in (("before", PROJECT), ("after", PROJECT.replace(old, new) if old else PROJECT + new)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(tmp_path / name)), name))
    diff = compare(*sides)
    decision = decide(diff, policy)
    return decision, build_pr_comment(diff, decision), build_report(diff, decision)


def test_a_safe_change_beside_old_gaps(tmp_path):
    decision, comment, text = _reports(tmp_path, "app:1.4.2", "app:1.5.0")
    seen, folded = comment.split("<details>")
    assert decision.headline in seen.replace("\\_", "_") and "What the new program does is not checked." in seen
    assert "[" not in seen.replace("[" + "]", "") and "0" not in seen.replace("100", "").replace("1.5.0", "")   # no code, no zero
    assert folded.count("</details>") == 1 and comment.count("untouched") == 0
    for report in (comment, text):
        assert report.count("Not analyzed, and not touched by this change") == 1
        listed = next(line for line in report.splitlines() if "(inherited)" in line)
        assert all(listed.count(name) == 1 for name in ("aws\\_security\\_group.db", "aws\\_ecs\\_cluster"))
        assert "In Before files" not in report and "[PROGRAM_NOT_CHECKED]" in report
        assert len(report.splitlines()) < 40


def test_a_gap_that_matters_is_not_folded(tmp_path):
    _, comment, _ = _reports(tmp_path, "", 'module "x" {\n  source = "acme/x/aws"\n}\n')
    assert "- In After files, main.tf: The content of module.x was not read" in comment.split("<details>")[0]
    assert "[UNEXPANDED_MODULE]" in comment.split("<details>")[0]   # to search for it


def test_a_strict_policy_says_why_unchanged_parts_need_a_review(tmp_path):
    policy = load_policy_data({"version": 1, "gate": {"strict_coverage": True}})
    decision, comment, text = _reports(tmp_path, "app:1.4.2", "app:1.5.0", policy)
    assert decision.decision is Decision.REVIEW
    for seen in (comment.split("<details>")[0], text):
        assert seen.count("Unchanged parts were not analyzed.") == 1
        assert seen.replace("\\_", "_").count("The policy sets strict_coverage, so this still needs review.") == 1


@pytest.mark.parametrize("length", [3000, 30000])
def test_a_report_that_is_cut_closes_its_fold(tmp_path, monkeypatch, length):
    from blastradius import report
    monkeypatch.setattr(report, "_coverage", lambda diff: ("state", [], ["- " + "x" * length] * 25))
    _, comment, _ = _reports(tmp_path, "app:1.4.2", "app:1.5.0")
    assert len(comment) <= 60000 and comment.count("<details>") == comment.count("</details>") == 1
    assert comment.endswith("See artifacts.")
