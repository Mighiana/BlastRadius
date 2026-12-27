"""Checked patches are evidence only. The original gate still decides."""
import io
import json
from pathlib import Path

import pytest

from blastradius import cli, gitsource, report as reports
from blastradius.parser.limits import InputLimitError
from blastradius.policy import Policy
from blastradius.security.remediation import RemediationPlan

DEMO = ["--before", "examples/safe", "--after", "examples/vulnerable"]
SAFE = Path(DEMO[1], "main.tf").read_text(encoding="utf-8")
OPEN = Path(DEMO[3], "main.tf").read_text(encoding="utf-8")
GAP = '\nresource "aws_lb" "front" { internal = true }\n'


def run(*args, fmt="json", expected=1):
    stream = io.StringIO()
    assert cli.run([*args, "--format", fmt], stream) == expected
    return json.loads(stream.getvalue()) if fmt in ("json", "sarif") else stream.getvalue()


def pair(root, extra=""):
    before, after = root / "before", root / "after"
    for folder, text in [(before, SAFE), (after, OPEN)]:
        folder.mkdir()
        (folder / "main.tf").write_text(text + extra, encoding="utf-8")
    return ["--before", str(before), "--after", str(after)]


def test_checked_reports(tmp_path, monkeypatch):
    args = pair(tmp_path)
    comment = tmp_path / "comment.md"
    outputs = tmp_path / "outputs"
    result = run(*args, "--report-dir", str(tmp_path), "--comment-file", str(comment),
                 "--github-output", str(outputs))
    assert result == json.loads((tmp_path / "result.json").read_text())
    fix = result.pop("fix")
    assert fix["status"] == "verified" and fix["decision"] == "SAFE TO MERGE"
    assert fix["analysis_complete"] and fix["summary"]
    assert (fix["critical_paths_before"], fix["critical_paths_after"]) == (1, 0)
    assert fix["diff"].startswith("--- a/main.tf")
    assert result["decision"] == "BLOCK CHANGE"
    assert "fix" not in outputs.read_text()
    assert Path(args[3], "main.tf").read_text() == OPEN
    report = comment.read_text(encoding="utf-8")
    assert report == (tmp_path / "report.md").read_text(encoding="utf-8")
    for text in [report, run(*args, fmt="pr")]:
        assert "Tested patch passed. Review it before applying." in text and "--- a/main.tf" in text
    for text in [run(*args, fmt="summary"), (tmp_path / "summary.md").read_text(encoding="utf-8")]:
        assert "Tested patch passed." in text and "--- a/" not in text
    sarif = run(*args, fmt="sarif")
    assert sarif == json.loads((tmp_path / "results.sarif").read_text())
    monkeypatch.setattr(cli, "generate_safer_config", lambda *_, **__: RemediationPlan())
    assert run(*args) == {**result, "fix": None}
    assert run(*args, fmt="sarif") == sarif


def test_safe_and_plan_skip_generation(monkeypatch):
    monkeypatch.setattr(cli, "generate_safer_config", lambda *_, **__: pytest.fail("unexpected patch"))
    assert run("--before", DEMO[1], "--after", DEMO[1], expected=0)["fix"] is None
    assert run("--plan", "examples/plans/ssh_open_plan.json")["fix"] is None


@pytest.mark.parametrize("name,value", [
    ("terraform.tfvars", 'cidr = "0.0.0.0/0"'),
    ("env/prod.tfvars.json", '{"cidr": "0.0.0.0/0"}'),
])
def test_variable_override_prevents_false_verification(tmp_path, name, value):
    args = pair(tmp_path, '''
variable "cidr" { default = "10.0.0.0/8" }
resource "aws_security_group" "admin" {
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = [var.cidr]
  }
}
''')
    assert run(*args)["fix"]["status"] == "verified"
    path = Path(args[3], name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value)
    fix = run(*args)["fix"]
    assert fix["status"] == "partial" and fix["decision"] == "REVIEW REQUIRED"
    for fmt in ("pr", "summary"):
        text = run(*args, fmt=fmt)
        assert "does not solve" in text and "Checked fix" not in text
        assert ("--- a/main.tf" in text) == (fmt == "pr")


@pytest.mark.parametrize("changed,strict,decision", [
    (False, False, "SAFE TO MERGE"),
    (True, False, "REVIEW REQUIRED"),
    (False, True, "REVIEW REQUIRED"),
])
def test_git_snapshot_rules(tmp_path, monkeypatch, changed, strict, decision):
    # Supply Git objects locally and exercise snapshot extraction and other_files().
    gap = GAP + ('\nlocals {\n  policy = file("${path.module}/policy.json")\n}\n' if changed else "")
    files = {"main": SAFE + gap, "change": OPEN.replace('Name = "web-server"', 'Name = "new"') + gap}

    def git(repo, args, binary=False):
        if args[0] == "rev-parse":
            known = {"--is-inside-work-tree": "true", "--show-toplevel": str(tmp_path), "--show-prefix": ""}
            return known.get(args[-1], args[-1].split("^")[0])
        if args[0] == "diff-tree":
            return ":000000 100644 0 abc A\0infra/policy.json\0" if changed else ""
        if args[0] == "grep":
            return ""
        if args[0] == "show":
            ref, path = args[1].split(":")
            assert path == "infra/main.tf" and binary
            return files[ref].encode()
        assert args[0] == "ls-tree"
        if "--name-only" in args:
            return "infra/main.tf"
        if changed and args[2] == "change":
            return "100644 blob abc\tinfra/policy.json"
        return ""

    monkeypatch.setattr(gitsource, "_run", git)
    monkeypatch.setattr(gitsource, "base_policy", lambda _: Policy(strict_coverage=strict))
    fix = run("--repo", str(tmp_path), "--base", "main", "--head", "change",
              "--terraform-dir", "infra")["fix"]
    assert fix["decision"] == decision
    assert fix["status"] == "partial"   # the older gap is never called analysed
    text = reports.fix_summary(fix)
    assert ("the change itself is SAFE TO MERGE" in text) == (decision == "SAFE TO MERGE")
    assert ("does not solve" in text) == (decision != "SAFE TO MERGE") and "still SAFE" not in text
    assert fix["diff"].startswith("--- a/infra/main.tf\n+++ b/infra/main.tf")


def test_unresolved_patch_hidden(tmp_path, monkeypatch):
    plan = RemediationPlan(patched_files={"main.tf": OPEN}, diff="hidden patch")
    monkeypatch.setattr(cli, "generate_safer_config", lambda *_, **__: plan)
    comment = tmp_path / "comment"
    fix = run(*DEMO, "--comment-file", str(comment))["fix"]
    assert fix["status"] == "unresolved" and fix["diff"] == plan.diff
    for text in [comment.read_text(encoding="utf-8"), run(*DEMO, fmt="pr"), run(*DEMO, fmt="summary")]:
        assert "does not solve" in text and "owner must review" in text
        assert "Checked fix" not in text and plan.diff not in text


@pytest.mark.parametrize("tail", ["x\n" * 100, "x" * 70000], ids=["lines", "chars"])
def test_hostile_preview(tmp_path, monkeypatch, tail):
    plan = cli.generate_safer_config(DEMO[3])
    plan.diff = "bad\x1b\x00\n\tx\n``````\n</details>\n" + tail + "END"
    monkeypatch.setattr(cli, "generate_safer_config", lambda *_, **__: plan)
    result = run(*DEMO, "--report-dir", str(tmp_path))
    assert result["fix"]["diff"] == plan.diff
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "<details>" in text and len(text) <= 60000
    preview = text.split("```````diff\n")[1].split("\n```````\n")[0]
    assert preview.startswith("bad\n    x\n``````\n</details>")
    assert len(preview) <= 6000 and len(preview.splitlines()) <= 60
    assert "END" not in text and "full diff is in result.json" in text


def test_verification_error_keeps_gate(monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise InputLimitError("private\ninput")

    original = run(*DEMO)
    monkeypatch.setattr(cli, "verify_fix", fail)
    assert run(*DEMO) == {**original, "fix": None}
    assert capsys.readouterr().err.splitlines() == ["warning: patch verification failed (InputLimitError)"]


@pytest.mark.parametrize("flags,expected", [([], 0), (["--fail-on-review"], 1)])
def test_review_exit_unchanged(tmp_path, monkeypatch, flags, expected):
    args = pair(tmp_path)
    for folder in (args[1], args[3]):
        path = Path(folder, "main.tf")
        path.write_text(path.read_text(encoding="utf-8").split('resource "aws_instance"')[0],
                        encoding="utf-8")
    result = run(*args, *flags, expected=expected)
    assert result["decision"] == "REVIEW REQUIRED"
    assert result.pop("fix")["status"] == "verified"
    monkeypatch.setattr(cli, "generate_safer_config", lambda *_, **__: RemediationPlan())
    assert run(*args, *flags, expected=expected) == {**result, "fix": None}


def test_long_comment_keeps_patch_fence_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(reports, "_coverage", lambda _: ("state", [], ["x" * 60000]))
    comment = tmp_path / "comment"
    run(*DEMO, "--comment-file", str(comment))
    text = comment.read_text(encoding="utf-8")
    assert len(text) <= 60000 and "Report truncated" in text
    assert text.endswith("```\n\n</details>")


def test_a_changed_variable_file_is_named_without_its_value(tmp_path):
    args = pair(tmp_path)
    Path(args[3], "main.tf").write_text(SAFE, encoding="utf-8")
    Path(args[3], "terraform.tfvars").write_text('token = "private-value"\n')
    change = reports.responsible_change(Path(args[1]), Path(args[3]))
    assert change == "Only variable files changed: terraform.tfvars"
