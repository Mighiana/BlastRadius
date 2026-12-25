"""A saved plan beside the Terraform files of a pull request, and the reduced plan that carries it."""

import copy
import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from blastradius import plan_export
from blastradius.cli import json_payload, run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser.plan_parser import HIDDEN_VALUES, PlanParseError, load_plan, parse_plan
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import KEPT_ATTRIBUTES, reduce_plan
from blastradius.security.decision import decide
from tests.test_github_context import event_environment
from tests.test_gitsource import _git
from tests.test_incorrect_safe import CASES, plan_document, write_side

PLANS = Path(__file__).parent / "data" / "plans"
SECRET = "hunter2-very-secret"
ROOT = '''
variable "admin_cidr" { default = "10.0.0.0/24" }
module "network" {
  source     = "./network"
  admin_cidr = var.admin_cidr
}
module "app" {
  source   = "./app"
  for_each = toset(["blue"])
}
resource "aws_s3_bucket" "data" {
  for_each = toset(["customers", "logs"])
  bucket   = "acme-${each.key}-example"
}
'''
OPEN_SSH = '''
resource "aws_security_group" "extra" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
'''


def load(name):
    return json.loads((PLANS / f"{name}.json").read_text(encoding="utf-8"))


def quiet():
    """The plan of the module project when nothing changes."""
    plan = load("modules_change")
    plan["planned_values"] = copy.deepcopy(plan["prior_state"]["values"])
    for change in plan["resource_changes"]:
        change["change"] = {"actions": ["no-op"], "after_unknown": {}}
    return plan


def declare(plan, address):
    kind, name = address.split(".")
    plan["configuration"]["root_module"]["resources"].append(
        {"address": address, "mode": "managed", "type": kind, "name": name, "expressions": {}})
    return plan


@pytest.fixture
def change(tmp_path, monkeypatch):
    """Runs the pull request check on two versions of the root file and an optional plan."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")

    def commit(text, message):
        (repo / "main.tf").write_text(text, encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", message)

    def check(head, plan=None, base=ROOT, extra=()):
        commit(base, "base")
        _git(repo, "checkout", "-q", "-b", "feature")
        commit(head + "\n# changed\n", "head")
        for name, value in event_environment(repo, tmp_path).items():
            monkeypatch.setenv(name, value)
        file = tmp_path / "plan.json"
        if plan is not None:
            file.write_text(plan if isinstance(plan, str) else json.dumps(plan), encoding="utf-8")
        out = io.StringIO()
        code = run(["--github-action", "--plan", str(file), "--terraform-dir", ".", "--format", "json",
                    "--fail-on-review", *extra], stream=out)
        return code, json.loads(out.getvalue()) if out.getvalue().startswith("{") else out.getvalue()

    return check


def test_the_plan_answers_what_modules_leave_open(change):
    code, result = change(ROOT.replace("10.0.0.0/24", "10.1.0.0/24"), reduce_plan(quiet()))
    assert (code, result["decision"]) == (0, "SAFE TO MERGE")
    assert result["checked"] == {"terraform_files": "REVIEW REQUIRED", "saved_plan": "SAFE TO MERGE",
                                 "reported": "saved_plan"}


def test_the_plan_finds_a_path_inside_modules(change, tmp_path):
    code, result = change(ROOT.replace("10.0.0.0/24", "0.0.0.0/0"), reduce_plan(load("modules_change")),
                          extra=("--report-dir", str(tmp_path / "reports")))
    assert (code, result["decision"], result["checked"]["reported"]) == (1, "BLOCK CHANGE", "saved_plan")
    assert any("module.network" in node for path in result["new_critical_path_details"] for node in path["nodes"])
    report = (tmp_path / "reports" / "report.md").read_text(encoding="utf-8")
    assert "Decided from the saved plan." in report


def test_a_plan_never_removes_a_block(change):
    safe, risky = (Path("examples", name, "main.tf").read_text(encoding="utf-8") for name in ("safe", "vulnerable"))
    plan = quiet()
    for kind, name in re.findall(r'^resource "(\w+)" "(\w+)"', safe, re.MULTILINE):
        declare(plan, f"{kind}.{name}")
    code, result = change(ROOT + risky, plan, base=ROOT + safe)
    assert (code, result["decision"]) == (1, "BLOCK CHANGE")
    assert result["checked"] == {"terraform_files": "BLOCK CHANGE", "saved_plan": "SAFE TO MERGE",
                                 "reported": "terraform_files"}
    assert "never removes a block" in result["policy_notes"][0]
    assert result["fix"]


def test_a_plan_never_removes_a_finding(change):
    code, result = change(ROOT + OPEN_SSH, declare(quiet(), "aws_security_group.extra"))
    assert (code, result["decision"], result["checked"]["reported"]) == (1, "REVIEW REQUIRED", "terraform_files")
    assert result["checked"]["saved_plan"] == "SAFE TO MERGE"
    assert "never removes one" in result["policy_notes"][0]


def test_a_finding_in_the_files_is_named_when_the_plan_decides(change):
    plan = {**declare(quiet(), "aws_security_group.extra"), "complete": False}
    _, result = change(ROOT + OPEN_SSH, plan)
    assert result["checked"]["reported"] == "saved_plan"
    assert "Terraform files also show" in result["policy_notes"][0] and "SSH" in result["policy_notes"][0]


@pytest.mark.parametrize("text, code", [
    ('{"resource": {"aws_iam_role": {"other": {}}}}', 0),
    ('{"resource": [{"aws_iam_role": [{"other": {}}]}]}', 0),
    ("{}", 2), ("{", 2),
])
def test_declarations_in_json_files_count(text, code, change, tmp_path):
    (tmp_path / "repo" / "more.tf.json").write_text(text, encoding="utf-8")
    assert change(ROOT, declare(quiet(), "aws_iam_role.other"))[0] in ((0, 1) if code == 0 else (2,))


def test_without_a_plan_the_files_decide_and_the_report_says_so(change):
    code, result = change(ROOT.replace("10.0.0.0/24", "10.1.0.0/24"))
    assert (code, result["decision"]) == (1, "REVIEW REQUIRED")
    assert "No saved plan was available" in result["policy_notes"][0] and "checked" not in result


@pytest.mark.parametrize("edit, message", [
    (lambda p: declare(p, "aws_iam_role.other"), "do not declare aws_iam_role.other"),
    (lambda p: p["configuration"]["root_module"]["module_calls"].pop("app"), "lacks module.app"),
    (lambda p: p.pop("configuration"), "lacks"),
    (lambda p: p.update(errored=True), "ended with an error"),
    (lambda p: p["configuration"]["root_module"].update(resources=[None]), "must be objects"),
])
def test_a_plan_of_other_code_or_a_failed_plan_is_an_error(edit, message, change):
    plan = quiet()
    edit(plan)
    code, text = change(ROOT, plan)
    assert code == 2 and message in text


@pytest.mark.parametrize("text", ["", "{", "[]", "{}"])
def test_an_unreadable_plan_is_an_error(text, change):
    assert change(ROOT, text)[0] == 2


def test_a_partial_plan_needs_review(change):
    code, result = change(ROOT, {**quiet(), "complete": False})
    assert (code, result["decision"], result["checked"]["reported"]) == (1, "REVIEW REQUIRED", "saved_plan")


def analysis(plan):
    diff = compare(*[analyze(build_graph(parse_plan(plan, phase, "plan.json")), phase) for phase in ("before", "after")])
    return json_payload(diff, decide(diff))


@pytest.mark.parametrize("path", sorted(PLANS.glob("*.json")) + [Path("examples/plans/ssh_open_plan.json")],
                         ids=lambda p: p.stem)
def test_a_reduced_plan_gives_the_same_result(path):
    plan = json.loads(path.read_text(encoding="utf-8"))
    reduced = reduce_plan(plan)
    assert analysis(reduced) == analysis(plan)
    assert reduce_plan(reduced) == reduced


def values_of(side, directory):
    config = parse_directory(write_side(directory, side))
    return {"root_module": {"resources": [
        {"address": r.address, "mode": "managed", "type": r.type, "name": r.name, "values": r.attributes}
        for r in (*config.resources, *config.exposure_resources)]}}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_known_cases_give_the_same_result_from_a_reduced_plan(case, tmp_path):
    if case.before.plan is None or case.after.plan is None:  # Exists only as Terraform files.
        plan = {"prior_state": {"values": values_of(case.before, tmp_path / "before")},
                "planned_values": values_of(case.after, tmp_path / "after"), "resource_changes": []}
    else:
        plan = json.loads(json.dumps(plan_document(case.before, case.after)))
    assert analysis(reduce_plan(plan)) == analysis(plan)


def test_a_separate_registry_policy_keeps_its_owner():
    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "ecr:BatchGetImage"}]})
    values = {"root_module": {"resources": [
        {"address": f"{kind}.x", "mode": "managed", "type": kind, "name": "x", "values": v} for kind, v in (
            ("aws_ecr_repository", {"id": "prod", "name": "prod"}),
            ("aws_ecr_repository_policy", {"repository": "prod", "policy": policy}))]}}
    plan = {"planned_values": values, "prior_state": {"values": values}, "resource_changes": []}
    assert analysis(plan)["decision"] == "SAFE TO MERGE"
    assert analysis(reduce_plan(plan)) == analysis(plan)


def test_secrets_do_not_survive(tmp_path):
    plan = quiet()
    plan["variables"] = {"password": {"value": SECRET}}
    plan["configuration"]["provider_config"] = {"aws": {"expressions": {"secret_key": {"constant_value": SECRET}}}}
    plan["planned_values"]["outputs"] = {"password": {"value": SECRET, "sensitive": True}}
    plan["output_changes"] = plan["resource_drift"] = plan["a_future_field"] = [SECRET]
    root = plan["configuration"]["root_module"]
    root["variables"] = {"password": {"default": SECRET}}
    root["outputs"] = {"password": {"expression": {"constant_value": SECRET}, "description": SECRET}}
    root["module_calls"]["app"]["expressions"]["password"] = {"constant_value": SECRET}
    root["resources"].append({
        "address": "aws_db_instance.x", "mode": "managed", "type": "aws_db_instance", "name": "x",
        "expressions": {"password": {"constant_value": SECRET}, "engine": {"constant_value": SECRET}},
        "provisioners": [{"expressions": {"inline": {"constant_value": SECRET}}}]})
    values = {"password": SECRET, "user_data": SECRET, "engine": "mysql", "environment": [{"variables": {"K": SECRET}}]}
    for kind, mode in (("aws_db_instance", "managed"), ("random_password", "managed"), ("aws_secretsmanager_secret_version", "data")):
        resource = {"address": f"{kind}.x", "mode": mode, "type": kind, "name": "x"}
        plan["planned_values"]["root_module"].setdefault("resources", []).append(
            {**resource, "values": {**values, "tags": {"Name": SECRET} if kind == "random_password" else {}}})
        plan["resource_changes"].append({**resource, "change": {
            "actions": ["update"], "before": values, "after": values, "after_unknown": {"password": True}}})
    group = {"address": "aws_security_group.x", "mode": "managed", "type": "aws_security_group", "name": "x"}
    plan["planned_values"]["root_module"]["resources"].append({**group, "values": {"ingress": [
        {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": [], "description": SECRET}]}})
    reduced = json.dumps(reduce_plan(plan))
    assert SECRET in json.dumps(plan) and SECRET not in reduced
    assert "aws_db_instance.x" in reduced


def test_a_sensitive_setting_is_left_out_and_needs_review():
    plan = quiet()
    assert analysis(reduce_plan(plan))["decision"] == "SAFE TO MERGE"
    bucket = plan["planned_values"]["root_module"]["resources"][0]
    bucket["values"]["bucket"] = SECRET
    bucket["sensitive_values"] = {"bucket": True, "tags": {}}
    reduced = reduce_plan(plan)
    assert SECRET not in json.dumps(reduced) and reduced[HIDDEN_VALUES] == [bucket["address"]]
    result = analysis(reduced)
    assert result["decision"] == "REVIEW REQUIRED"
    assert "SENSITIVE_PLAN_VALUE" in {d["code"] for d in result["coverage_diagnostics"]}


def test_every_setting_that_a_check_reads_is_kept():
    """A setting that is read but not kept would look unset, and the result could be SAFE by mistake."""
    source = "".join(
        Path("blastradius", name).read_text(encoding="utf-8")
        for name in ("security/exposures.py", "security/rules.py", "security/resource_policy.py",
                     "parser/ingress_rules.py", "graph/graph_builder.py", "parser/plan_defaults.py"))
    read = set(re.findall(r'\b(?:resource|rule|group|database|url|role|values|attributes|r|p)\.get\("([a-z_0-9]+)"', source))
    # Not settings of a planned resource: HCL only, or fields of a plan entry, policy or ingress row.
    other = {"count", "for_each", "dynamic", "provider", "statement", "root_module", "type",
             "protocol", "from_port", "to_port", "cidr_blocks", "ipv6_cidr_blocks", "security_groups",
             "apply_server_side_encryption_by_default",
             "tags_all"}   # only its sensitive markers are kept: test_provider_tags.py
    assert "apply_server_side_encryption_by_default" in plan_export._KEPT_FIELDS["rule"]   # inside `rule`
    assert {"policy", "publicly_accessible", "ingress"} <= read
    assert read - other <= KEPT_ATTRIBUTES
    assert "aws_db_instance" in plan_export.KNOWN_TYPES


@pytest.mark.parametrize("text, code", [(json.dumps(load("close_ssh")), 0), ("{", 2), ("[]", 2), ("{}", 2),
                                        ('{"planned_values": {"root_module": [1]}}', 2),
                                        ('{"planned_values": "x"}', 2),
                                        ('{"a": "' + SECRET, 2)])
def test_the_command_reads_a_pipe_and_does_not_repeat_the_plan(text, code, tmp_path):
    output = tmp_path / "reduced.json"
    done = subprocess.run([sys.executable, "-m", "blastradius.plan_export", "--output", str(output)],
                          input=text, capture_output=True, text=True)
    assert done.returncode == code and output.exists() is (code == 0)
    assert SECRET not in done.stdout + done.stderr and "Traceback" not in done.stderr
    if code == 0:
        load_plan(output)


def test_a_failed_plan_cannot_be_reduced():
    with pytest.raises(PlanParseError):
        reduce_plan({**quiet(), "errored": True})
