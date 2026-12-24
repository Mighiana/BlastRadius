import io
import json
import re
import sys

import pytest

from blastradius.evidence_text import main, markdown
from test_evidence_text import explain, report

BASE = dict(decision="BLOCK CHANGE", analysis_complete=True)
KINDS = [
    "public_role_trust",
    "external_role_trust",
    "restricted_role_trust",
    "public_admin_port",
    "public_database",
    "public_function",
    "admin_permissions",
    "protected_resource_removed",
    "sensitive_marker_removed",
    "all_resources_removed",
] + [
    f"{audience}_{service}_policy"
    for audience in ("public", "open", "external", "restricted")
    for service in ("kms", "sns", "secret", "sqs", "ecr")
]


@pytest.mark.parametrize("kind", KINDS)
def test_findings(kind: str) -> None:
    finding = dict(kind=kind, resource="aws_instance.web", title="Recorded title")
    payload = dict(BASE, new_findings=[{}, finding])
    rows = [s for s in explain(payload) if s.get("finding") == 1]
    assert {s["role"] for s in rows} == {"reason", "evidence", "action"}
    assert "aws_instance.web" in markdown(rows)
    assert "Recorded title" in markdown(rows)
    summary = explain(payload, "summary")
    assert summary[-1]["finding"] == 1
    assert rows[0]["sentence"] == summary[-2]["sentence"]
    assert rows[-1] == summary[-1]
    assert not re.search(r"aws_|\b(KMS|SNS|ECR|SQS|SSH|RDP)\b", markdown(summary))


def test_unknown_and_cleaning() -> None:
    text = "Title\n\u202e`<@someone>"
    finding = dict(kind="future", title=text, detail="x" * 600)
    for style in ("technical", "summary"):
        rows = explain(dict(BASE, new_findings=[finding]), style)
        assert [s["sentence"] for s in rows if "finding" in s] == [
            "Title`<@someone> " + "x" * 499 + "…"
        ]
        assert re.fullmatch(r"- `[^`@<>]+`", markdown(rows[-1:]))


@pytest.mark.parametrize("status", ["verified", "partial", "unresolved"])
@pytest.mark.parametrize("style", ["technical", "summary"])
def test_fix(status: str, style: str) -> None:
    fix = dict(status=status, summary="Checked a copy. SAFE TO MERGE.")
    for payload in (dict(BASE, fix=fix), dict(BASE, remediation=dict(verification=fix))):
        rows = explain(payload, style)
        sentence = next(s["sentence"] for s in rows if s["kind"] == "fix")
        assert status in sentence and fix["summary"] in sentence
        assert "only" in sentence
        assert ("verified" in markdown(rows)) == (status == "verified")
        assert any(s["role"] == "action" for s in rows)


@pytest.mark.parametrize("field", ["coverage_diagnostics", "diagnostics"])
def test_inputs(field: str) -> None:
    entries = [
        dict(code="VARIABLE_DEFAULT_ASSUMED", message="Default of var.foo", blocks_analysis=False),
        dict(code="UNRESOLVED_EXPRESSION", message="Unknown var.bar", blocks_analysis=True),
        dict(code="UNKNOWN_VALUE"),
    ]
    payload = dict(BASE, **{field: entries})
    assert "var.foo" in markdown(explain(payload))
    for style in ("technical", "summary"):
        text = markdown(explain(payload, style))
        assert "default" in text and "could not determine" in text and "unknown" in text


def test_summary() -> None:
    for before, after in [
        ("safe", "vulnerable"),
        ("vulnerable", "safe"),
        ("customer/before", "customer/review"),
    ]:
        payload = report(before, after)
        rows = explain(payload, "summary")
        assert rows == explain(payload, "summary")
        assert len(rows) <= 8
        assert "aws_" not in markdown(rows[:3])
        assert any(s["role"] == "action" for s in rows)
    finding = dict(kind="future", title="aws_instance.web")
    rows = explain(dict(BASE, new_findings=[finding] * 20), "summary")
    assert rows[-1]["sentence"] == "The report lists 20 new findings in all."
    assert "aws_" not in markdown(rows[:3])


def test_style_command(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError):
        explain(BASE, "other")
    monkeypatch.setattr(sys, "argv", ["explain", "-", "--style", "summary", "--format", "json"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(BASE)))
    assert main() == 0
    assert json.loads(capsys.readouterr().out) == explain(BASE, "summary")


def test_dashboard_and_legacy() -> None:
    payload = dict(
        BASE,
        limitations=["Recorded coverage limit"],
        new_critical_paths=[dict(labels=["Internet", "aws_instance.web"])],
    )
    rows = explain(payload)
    assert "Recorded coverage limit" in markdown(rows)
    assert "Internet → aws_instance.web" in markdown(rows)
    assert "aws_instance.web" not in markdown(explain(payload, "summary"))
    for status in (None, "VERIFIED", "other"):
        assert explain(dict(payload, fix=dict(status=status))) == rows


def test_a_short_explanation_keeps_the_most_serious_points() -> None:
    payload = report("safe", "vulnerable")
    payload["new_findings"] = [
        {"kind": kind, "severity": severity, "resource": f"aws_x.r{i}", "title": "t", "detail": "d"}
        for i, (kind, severity) in enumerate(
            [("external_sns_policy", "MEDIUM")] * 6
            + [("public_database", "HIGH"), ("public_function", "HIGH"), ("admin_permissions", "HIGH")]
            + [("public_secret_policy", "CRITICAL")]
        )
    ]
    rows = explain(payload, "summary")
    sentences = [row["sentence"] for row in rows]
    assert len(rows) == 8
    assert "The analysis found a new critical route." in sentences
    assert "The secret policy grants public access." in sentences
    assert "The report lists 10 new findings in all." in sentences


def test_a_short_explanation_never_leaves_out_findings_silently() -> None:
    kinds = ["public_database", "public_function", "admin_permissions", "public_kms_policy", "public_sns_policy", "public_role_trust"]
    for count in range(1, len(kinds) + 1):
        payload = report("safe", "vulnerable")
        payload["new_findings"] = [{"kind": k, "severity": "HIGH", "title": "t"} for k in kinds[:count]]
        rows = explain(payload, "summary")
        named = {row["finding"] for row in rows if "finding" in row}
        total = f"The report lists {count} new findings in all."
        assert len(rows) <= 8 and (len(named) == count or total in [row["sentence"] for row in rows])


def test_a_short_explanation_names_a_public_opening_that_has_no_finding() -> None:
    def opening(outcome: str, port: int) -> dict[str, object]:
        return {"group": "aws_security_group.web", "outcome": outcome,
                "summary": f"aws_security_group.web opens port {port}/tcp to 65,536 new public addresses"}

    report = {"decision": "REVIEW REQUIRED", "analysis_complete": True, "new_findings": [],
              "new_public_ingress": [opening("note", 80), opening("review", 22), opening("review", 443)]}
    rows = [row for row in explain(report, "summary") if row["kind"] == "network"]
    assert [(row["sentence"], row["pointers"]) for row in rows] == [(
        "aws_security_group.web opens port 22/tcp to 65,536 new public addresses. "
        "The report lists 2 such openings.", ["/new_public_ingress/1"])]
    # Already explained by its own finding, or not relevant for the decision.
    report["new_findings"] = [{"kind": "public_admin_port", "resource": "aws_security_group.web", "severity": "CRITICAL"}]
    assert not [row for row in explain(report, "summary") if row["kind"] == "network"]
    report |= {"new_findings": [], "new_public_ingress": [opening("note", 80)]}
    assert not [row for row in explain(report, "summary") if row["kind"] == "network"]
