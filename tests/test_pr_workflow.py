import re
import io
from pathlib import Path

import yaml
import pytest

from blastradius.cli import run
from blastradius.github_pr import MARKER

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / 'examples/github-action/blastradius-pr-check.yml'


@pytest.mark.parametrize("name", [
    "docs/github-action.yml",
    "docs/github-action-plan.yml",
    "examples/github-action/blastradius-pr-check.yml",
    ".github/workflows/blastradius.yml",
    ".github/workflows/blastradius-hosted-test.yml",
])
def test_merge_gates_refresh_on_base_edits_and_fail_incomplete_reviews(name):
    data = yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))
    assert "edited" in data.get("on", data.get(True))["pull_request"]["types"]
    analysis_steps = [
        step["run"]
        for job in data["jobs"].values()
        for step in job["steps"]
        if "blastradius.cli" in step.get("run", "") and "--repo" in step["run"]
    ]
    assert analysis_steps
    for script in analysis_steps:
        assert script.count("--fail-on-review") == script.count("blastradius.cli")


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))


def test_workflow_uses_trusted_base_and_sha_inputs():
    data = workflow()
    assert 'pull_request' in data.get('on', data.get(True))
    assert 'pull_request_target' not in data.get('on', data.get(True))
    steps = data['jobs']['blast-radius']['steps']
    checkout = next(s for s in steps if s.get('uses', '').startswith('actions/checkout'))
    assert checkout['with']['ref'] == '${{ github.event.pull_request.base.sha }}'
    assert checkout['with']['persist-credentials'] is False
    assert data['env']['HEAD_SHA'] == '${{ github.event.pull_request.head.sha }}'
    scripts = '\n'.join(s.get('run', '') for s in steps)
    assert '${{ github.head_ref }}' not in scripts
    assert '${{ github.base_ref }}' not in scripts
    assert ' -I -m blastradius.' in scripts
    assert 'git checkout' not in scripts
    assert 'working-directory' not in data['jobs']['blast-radius']['defaults']['run']
    assert all(s.get('working-directory') == '${{ runner.temp }}' for s in steps if 'run' in s)


def test_comment_is_best_effort_but_gate_is_not():
    data = workflow()
    steps = data['jobs']['blast-radius']['steps']
    comment = next(s for s in steps if s.get('name') == 'Post or update one PR comment')
    assert comment['continue-on-error'] is True
    assert '--head-sha "$HEAD_SHA"' in comment['run']
    gate = steps[-1]
    assert gate['if'] == 'always()'
    assert 'continue-on-error' not in gate
    assert 'exit 1' in gate['run'] and 'exit 2' in gate['run']
    assert data['concurrency']['cancel-in-progress'] is True


def test_comment_file_generation_preserves_analysis_exit(tmp_path):
    report = tmp_path / 'report.md'
    for before, after, code in [('safe', 'vulnerable', 1), ('vulnerable', 'safe', 0)]:
        assert run(['--before', str(ROOT / 'examples' / before), '--after', str(ROOT / 'examples' / after),
                    '--comment-file', str(report)], stream=io.StringIO()) == code
        assert report.read_text(encoding='utf-8').startswith(MARKER)


def test_hosted_acceptance_uses_pinned_production_path():
    data = yaml.safe_load((ROOT / '.github/workflows/blastradius-hosted-test.yml').read_text(encoding='utf-8'))
    assert len(data['env']['BLASTRADIUS_REVISION']) == 40
    assert 'paths' not in data.get('on', data.get(True))['pull_request']
    assert data['jobs']['blast-radius']['if'] == "startsWith(github.head_ref, 'test/blastradius-hosted-')"
    steps = data['jobs']['blast-radius']['steps']
    checkout = next(s for s in steps if s.get('uses', '').startswith('actions/checkout'))
    assert checkout['with']['ref'] == '${{ github.event.pull_request.base.sha }}'
    scripts = '\n'.join(s.get('run', '') for s in steps)
    assert '--github-action' in scripts
    assert '--terraform-dir examples/hosted-pr' in scripts
    assert ' -I -m blastradius.github_pr' in scripts
    assert steps[-1]['if'] == 'always()'
    assert 'working-directory' not in data['jobs']['blast-radius']['defaults']['run']
    assert all(s.get('working-directory') == '${{ runner.temp }}' for s in steps if 'run' in s)
    ci = yaml.safe_load((ROOT / '.github/workflows/blastradius.yml').read_text(encoding='utf-8'))
    assert any(s.get('run') == 'python scripts/run_tests.py' for s in ci['jobs']['tests']['steps'])


def test_failed_report_write_is_not_a_pass(tmp_path):
    assert run(['--before', str(ROOT / 'examples/safe'), '--after', str(ROOT / 'examples/safe'),
                '--comment-file', str(tmp_path / 'missing' / 'report.md')], stream=io.StringIO()) == 2


def test_every_workflow_copy_pins_the_same_analyzer():
    pins = {}
    for name in ("docs/github-action.yml", "docs/github-action-plan.yml", "docs/github-replay.yml",
                 "examples/github-action/blastradius-pr-check.yml", ".github/workflows/blastradius-hosted-test.yml"):
        line = next(x for x in (ROOT / name).read_text(encoding="utf-8").splitlines()
                    if x.strip().startswith("BLASTRADIUS_REVISION:"))
        pins[name] = re.search(r"\b[0-9a-f]{40}\b", line).group()
    assert len(set(pins.values())) == 1, pins
    pin = pins["docs/github-action.yml"]
    for name in ("README.md", "docs/github-actions.md", "AGENTS.md"):
        assert pin in (ROOT / name).read_text(encoding="utf-8"), name


def test_the_plan_workflow_keeps_the_trusted_job_and_isolates_the_plan():
    plain, planned = (yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))
                      for name in ("docs/github-action.yml", "docs/github-action-plan.yml"))
    assert planned["permissions"] == {"contents": "read"}
    plan, gate = planned["jobs"]["plan"], planned["jobs"]["blast-radius"]
    assert plan["permissions"] == {"contents": "read", "id-token": "write"}
    assert "head.repo.full_name == github.repository" in plan["if"]
    # A maintainer who edits a Dependabot pull request becomes the actor of that run.
    assert "github.actor != 'dependabot[bot]'" in plan["if"]
    assert "github.event.pull_request.user.login != 'dependabot[bot]'" in plan["if"]
    assert plan["env"]["TF_WORKSPACE"] == "${{ vars.BLASTRADIUS_TERRAFORM_WORKSPACE }}"
    scripts = "\n".join(step.get("run", "") for step in plan["steps"])
    assert "github.token" not in str(plan) and "apply" not in scripts
    assert "-lockfile=readonly" in scripts and "show -json" in scripts and "blastradius.plan_export" in scripts
    upload = next(s for s in plan["steps"] if s.get("name") == "Upload reduced plan")
    assert upload["with"]["path"].endswith("/blastradius-plan/plan.json") and upload["with"]["retention-days"] == 1

    # The trusted job is the reviewed one, plus the plan as data.
    assert gate.pop("needs") == "plan" and gate.pop("if") == "${{ !cancelled() }}"
    steps = [s for s in gate["steps"] if s.get("name") != "Download reduced plan"]
    assert len(steps) == len(gate["steps"]) - 1
    analyze = next(s for s in steps if s.get("id") == "analysis")
    line = '  --plan "$RUNNER_TEMP/blastradius-plan/plan.json" \\\n'
    assert line in analyze["run"]
    analyze["run"] = analyze["run"].replace(line, "")
    assert {**gate, "steps": steps} == plain["jobs"]["blast-radius"]


def test_only_the_analysis_decides_the_result_of_a_copied_workflow():
    for name in ("docs/github-action.yml", "docs/github-action-plan.yml", "examples/github-action/blastradius-pr-check.yml"):
        job = yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))["jobs"]["blast-radius"]
        upload = next(s for s in job["steps"] if s.get("name") == "Upload security reports")
        assert upload["continue-on-error"] is True, name
        assert job["outputs"]["exit_code"] == "${{ steps.analysis.outputs.exit_code }}", name


def test_the_replay_workflow_only_reads_and_starts_by_hand():
    data = yaml.safe_load((ROOT / "docs/github-replay.yml").read_text(encoding="utf-8"))
    assert list(data[True]) == ["workflow_dispatch"] and data["permissions"] == {"contents": "read"}
    (job,) = data["jobs"].values()
    assert "permissions" not in job and "secrets." not in str(data) and "github.token" not in str(data)
    checkout = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout"))
    assert checkout["with"]["fetch-depth"] == 0
    assert checkout["with"]["ref"] == "${{ github.event.repository.default_branch }}"
    assert "vars." not in str(data)   # a repository may still name an older version that has no replay
    steps = [s for s in job["steps"] if "run" in s]
    assert all(s["working-directory"] == "${{ runner.temp }}" and "${{" not in s["run"] for s in steps)
    assert '-I -m blastradius.cli replay' in steps[-1]["run"] and steps[-1]["env"] == {"LAST": "${{ inputs.last }}"}
    assert '--last="$LAST"' in steps[-1]["run"] and 'cat replay.md >> "$GITHUB_STEP_SUMMARY"' in steps[-1]["run"]
    assert job["steps"][-1]["with"]["path"].endswith("/replay.md")
