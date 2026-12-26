"""What the GitHub comment shows: path, reason and changed lines, with untrusted text made harmless."""

from pathlib import Path

import pytest

from blastradius.server.analysis import analyze_input, file_diff
from blastradius.server.github_comment import MAX_LINE, evidence
from blastradius.server.schemas import AnalysisInput

BLOCK, REVIEW, SAFE = "BLOCK CHANGE", "REVIEW REQUIRED", "SAFE TO MERGE"


def result(before, after, tmp_path, policy=None):
    def files(folder):
        return {p.name: p.read_text(encoding="utf-8") for p in Path(folder).glob("*.tf")}

    payload = AnalysisInput(project_id="p" * 32, before_files=files(before), after_files=files(after))
    return analyze_input(payload, tmp_path, 1000, policy)


def test_a_policy_number_stays_in_the_workspace(tmp_path):
    rules = {"version": 1, "thresholds": {"minimum_security_score": 97}}
    snapshot = {"rules": rules, "source": "workspace", "version": 1}
    folder = tmp_path / "x"
    folder.mkdir()
    before = Path("examples/vulnerable/main.tf").read_text(encoding="utf-8")
    (tmp_path / "after").mkdir()
    (tmp_path / "after" / "main.tf").write_text(before + "# note\n", encoding="utf-8")
    stored = result("examples/vulnerable", tmp_path / "after", folder, snapshot)
    assert "below minimum 97" in stored["headline"]
    text = evidence(stored, stored["decision"])
    assert "is below the minimum of this workspace" in text and "97" not in text


@pytest.mark.parametrize("old, new, lines", [
    ("a\n# x", "a\n# y", ["-# x", "+# y"]), ("a\n}", "a\n}\nb\n", ["+b"]), ("a", "a\n", []), ("", "a\n", ["+a"]),
    ("a\f\nb\n", "a\f\nc\n", ["-b", "+c"]),
], ids=["no-line-end", "line-added", "only-line-end", "new-file", "form-feed"])
def test_a_missing_line_end_does_not_glue_lines_together(old, new, lines):
    diff = file_diff("main.tf", old, new).split("\n")
    assert [line for line in diff[2:] if line[:1] in ("-", "+")] == lines


def change(diff, name="main.tf"):
    return {"file": name, "diff": f"--- a/{name}\n+++ b/{name}\n{diff}"}


def test_a_blocked_change_shows_its_path_and_the_changed_line(tmp_path):
    text = evidence(result("examples/safe", "examples/vulnerable", tmp_path), BLOCK, "infra")
    assert (
        "- Internet → `aws_security_group.web` → `aws_instance.web_server` → `aws_iam_role.app` → "
        "`aws_s3_bucket.customer_data` → **data marked sensitive**"
    ) in text
    assert (
        "**Changed:** `infra/main.tf:28`\n\n```diff\n"
        '- cidr_blocks = ["10.0.0.0/24"]\n+ cidr_blocks = ["0.0.0.0/0"]\n```'
    ) in text


def test_a_change_that_could_not_be_checked_says_why(tmp_path):
    folder = "examples/scenarios/unknown_range"
    text = evidence(result(f"{folder}/before", f"{folder}/after", tmp_path), REVIEW)
    assert "**Could not be checked**\n\n- `aws_security_group.web`: cidr\\_blocks uses a variable or expression without a known value. Check the real value or use plan JSON." in text
    assert "`main.tf:19`" in text and "New path" not in text


def test_a_finding_is_not_repeated_after_the_headline(tmp_path):
    folder = "examples/scenarios/kms_key"
    text = evidence(result(f"{folder}/before", f"{folder}/after", tmp_path), BLOCK)
    assert text.count("can be used by anyone") == 1 and "New exposures" not in text


def test_a_safe_change_stays_short(tmp_path):
    folder = "examples/scenarios/instance_size"
    text = evidence(result(f"{folder}/before", f"{folder}/after", tmp_path), SAFE)
    assert text == "This change introduces no new internet-reachable resources or attack paths."


def test_a_headline_for_another_decision_is_left_out():
    assert evidence({"decision": SAFE, "headline": "No new paths."}, REVIEW) == ""


@pytest.mark.parametrize("stored", [
    {}, {"new_critical_paths": None, "responsible_changes": "x", "diagnostics": [1]},
    {"new_critical_paths": [{"nodes": 5}], "new_findings": [{}], "responsible_changes": [{}]},
], ids=["empty", "wrong-types", "empty-rows"])
def test_an_unexpected_stored_result_does_not_stop_the_comment(stored):
    assert isinstance(evidence(stored, BLOCK), str)


def test_text_from_a_pull_request_stays_text():
    bad = "a`b\n# big @team <img src=x> [x](https://evil.example)\u202e"
    text = evidence({
        "decision": BLOCK, "headline": f"Headline {bad}",
        "new_critical_paths": [{"nodes": ["INTERNET", bad]}],
        "new_findings": [{"title": f"Finding www.evil.example {bad}"}],
        "diagnostics": [{"blocks_analysis": True, "resource": bad, "message": bad}],
        "responsible_changes": [change("@@ -1 +1 @@\n-```\n+````  @team <b>\u202e", "x`\n@y.tf")],
    }, BLOCK)
    assert "\u202e" not in text and "\n# big" not in text
    prose = [line.split("`: ")[-1] for line in text.split("\n") if line.startswith(("Headline", "- Finding", "- `ab"))
             or "`: " in line]
    assert len(prose) == 3
    for line in prose:
        assert "https://" not in line and "www." not in line and "@team" not in line and "<img" not in line
        assert "](" not in line.replace("\\](", "")
    fenced = text[text.index("`````diff"):]
    assert fenced.count("`````") == 2 and fenced.endswith("`````")


@pytest.mark.parametrize("line", ['+  master_password = "hunter2"', '+  api_token = "hunter2"', '-  secret = "hunter2"',
                                  '+  api_key = "hunter2"', '+  apikey = "hunter2"', '+  pwd = "hunter2"',
                                  '+  passphrase = "hunter2"', '+  auth = "hunter2"', '+  key = "hunter2"'])
def test_a_line_that_may_hold_a_secret_is_not_repeated(line):
    text = evidence({"responsible_changes": [change(f"@@ -1 +1 @@\n{line}")]}, BLOCK)
    assert text == "**Changed:** 1 line in `main.tf`" and "hunter2" not in text


def test_large_changes_are_counted_and_lists_are_short():
    many = "\n".join(f"+  line{i}" for i in range(40))
    text = evidence({
        "new_critical_paths": [{"nodes": ["INTERNET", *(f"aws_x.n{i}" for i in range(30)), "sensitive_data.x"]}] * 9,
        "new_findings": [{"title": f"finding {i}"} for i in range(9)],
        "responsible_changes": [change(f"@@ -0,0 +1,40 @@\n{many}", f"f{i}.tf") for i in range(9)],
    }, BLOCK)
    assert text.count("Internet →") == 3 and text.count("6 more in the full report") == 2
    assert "24 more steps" in text and "aws_x.n15" not in text
    assert "360 lines in `f0.tf`, `f1.tf`, `f2.tf` and 6 more files" in text and "line39" not in text
    long = evidence({"responsible_changes": [change("@@ -1 +1 @@\n+" + "x" * 5000)]}, BLOCK)
    assert len(long) < MAX_LINE + 100


def test_the_place_is_the_edited_line_and_not_the_start_of_the_context():
    diff = "@@ -10,5 +10,5 @@\n a\n b\n-old\n+new\n c\n@@ -40,2 +40,3 @@\n d\n+more\n e"
    assert "`main.tf:12`" in evidence({"responsible_changes": [change(diff)]}, BLOCK)


@pytest.mark.parametrize(("root", "name", "place"), [
    ("live/prod", "../../modules/net/main.tf", "modules/net/main.tf"), ("live/prod", "net/main.tf", "live/prod/net/main.tf"),
    (".", "net/main.tf", "net/main.tf"), ("", "main.tf", "main.tf"),
])
def test_a_module_file_is_named_from_the_repository(root, name, place):
    text = evidence({"responsible_changes": [change("@@ -1 +1 @@\n-a = 1\n+a = 2", name)]}, BLOCK, root)
    assert f"**Changed:** `{place}:1`" in text
