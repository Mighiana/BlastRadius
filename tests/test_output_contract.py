"""Only assert the fields promised to consumers. Extra keys are welcome."""

import json
from io import StringIO

import pytest

from blastradius.cli import run


def fields(row, **types):
    assert isinstance(row, dict)
    for name, expected in types.items():
        assert type(row[name]) in (expected if isinstance(expected, tuple) else (expected,)), name


@pytest.mark.parametrize("after,blocked,complete", [
    ("safe", False, True), ("vulnerable", True, True), ("customer/review", False, False),
    ("restored", False, True)
])
def test_output_contract(after, blocked, complete):
    before = {"restored": "vulnerable", "customer/review": "customer/before"}.get(after, "safe")
    candidate = "safe" if after == "restored" else after

    def output(fmt):
        stream = StringIO()
        assert run(["--before", "examples/" + before, "--after", "examples/" + candidate,
                    "--format", fmt], stream) == int(blocked)
        return json.loads(stream.getvalue())

    report = output("json")
    fields(report, decision=str, passed=bool, verdict=str, analysis_complete=bool,
           change_analysis_complete=bool, analysis=dict, score=dict, risk_level=dict,
           coverage_diagnostics=list, new_findings=list, new_public_ingress=list,
           new_critical_paths=list, removed_critical_paths=list,
           new_critical_path_details=list, removed_critical_path_details=list)
    assert report["analysis_complete"] is complete
    fields(report["score"], before=int, after=int, delta=int)
    fields(report["risk_level"], before=str, after=str)
    for phase in ("before", "after"):
        fields(report["analysis"][phase], complete=bool, paths_truncated=bool, path_work=int)
    assert bool(report["new_findings"]) is blocked
    for item in report["new_findings"]:
        nullable = (str, type(None))
        fields(item, kind=str, title=str, severity=str, resource=str, id=str,
               scope=nullable, subject=nullable, parties=list, grants=list)
        assert all(isinstance(v, str) for v in item["parties"] + item["grants"])
        assert item["id"].startswith("br1-")
    assert bool(report["new_critical_paths"]) is blocked
    assert bool(report["removed_critical_paths"]) is (after == "restored")
    for prefix in ("new", "removed"):
        labels = report[prefix + "_critical_paths"]
        details = report[prefix + "_critical_path_details"]
        for display, detail in zip(labels, details, strict=True):
            fields(detail, nodes=list, id=str)
            assert isinstance(display, list) and display and detail["nodes"]
            assert all(isinstance(v, str) for v in display + detail["nodes"])
            assert detail["id"].startswith("br1-")
    assert bool(report["coverage_diagnostics"]) is not complete
    for gap in report["coverage_diagnostics"]:
        fields(gap, phase=str, code=str, resource=str, attribute=str, message=str,
               severity=str, source_file=str, blocks_analysis=bool, inherited=bool)

    sarif = output("sarif")
    fields(sarif, version=str, runs=list)
    assert sarif["version"] == "2.1.0"
    run_data, = sarif["runs"]
    fields(run_data, tool=dict, results=list, properties=dict)
    fields(run_data["tool"]["driver"], name=str, version=str, rules=list)
    fields(run_data["properties"], decision=str, analysisComplete=bool,
           changeAnalysisComplete=bool, pathsTruncated=bool, verdict=str)
    assert run_data["properties"]["decision"] == report["decision"]
    assert run_data["properties"]["analysisComplete"] is complete
    assert bool(run_data["results"]) is (blocked or not complete)
    for result in run_data["results"]:
        fields(result, ruleId=str, ruleIndex=int, level=str, properties=dict, message=dict)
        fields(result["message"], text=str)
