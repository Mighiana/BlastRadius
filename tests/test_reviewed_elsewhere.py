import io
import json
import subprocess
from dataclasses import replace

import pytest

from blastradius.cli import _summary_lines, json_payload, run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.script_files import FileDigests
from blastradius.policy import Policy, PolicyError, load_policy_data
from blastradius.policy_preview import preview
from blastradius.report import build_pr_comment
from blastradius.security.decision import Decision, decide

BASE = 'resource "aws_lb" "existing" { name = "existing" }\n'
OLD = 'resource "fastly_service" "edge" { name = "old" }\n'
NEW = OLD.replace("old", "new")
RULE = {"reviewed_elsewhere": {"services": ["fastly", "datadog"]}}
POLICY = load_policy_data(RULE)


def change(tmp_path, old, new, **kwargs):
    sides = []
    for content in (old, new):
        (tmp_path / "main.tf").write_text(BASE + content)
        sides.append(analyze(build_graph(parse_directory(tmp_path)), str(tmp_path)))
    return compare(*sides, **{"same_files": True, **kwargs})


@pytest.mark.parametrize("services", [
    "fastly", None, ["x"] * 21, ["AWS"], ["aws"], ["awscc"], ["local"], ["http"], ["external"],
    ["fastly_service"], ["fastly.*"], [1], [""],
])
def test_invalid(services):
    with pytest.raises(PolicyError, match="reviewed_elsewhere"):
        load_policy_data({"reviewed_elsewhere": {"services": services}})


def test_unknown_key():
    with pytest.raises(PolicyError, match="Unknown"):
        load_policy_data({"reviewed_elsewhere": {"service": []}})


@pytest.mark.parametrize("old,new", [(OLD, NEW), ("", NEW), (OLD, ""),
                                    (OLD.replace("resource", "data"), NEW.replace("resource", "data"))])
def test_direct_edit(tmp_path, old, new):
    diff = change(tmp_path, old, new)
    original = json_payload(diff, decide(diff))
    assert original["decision"] == Decision.REVIEW.value
    assert original["reviewed_elsewhere"] == []
    result = decide(diff, POLICY)
    assert result.decision is Decision.SAFE
    assert "AWS" in result.headline and "fastly_service.edge" in result.headline
    assert result.headline in _summary_lines(diff, result)
    assert result.headline in build_pr_comment(diff, result).replace("\\", "")
    payload = json_payload(diff, result)
    assert "reviewed_elsewhere.services" in str(payload["policy_notes"])
    assert payload["places_to_look"] == original["places_to_look"]
    assert payload["reviewed_elsewhere"] == ["fastly"]
    assert json_payload(diff, decide(diff)) == original
    assert decide(diff, replace(POLICY, strict_coverage=True)).decision is Decision.REVIEW
    assert "reviewed_elsewhere.services" in preview(Policy(), POLICY, [("case", diff)])["settings"]


@pytest.mark.parametrize("extra", [
    'resource "netlify_site" "other" {}',
    'provider "fastly" { alias = "other" }',
    'module "x" { source = "other/x/aws" }',
    'output "url" { value = fastly_service.edge.name }',
    'resource "fastly_service" "edge" {}',
    'resource "datadog_monitor" "m" { command = "run" }',
    'resource "fastly_service" "other" { provisioner "local-exec" { command = "run" } }',
])
def test_mixed(tmp_path, extra):
    diff = change(tmp_path, OLD, NEW + extra)
    assert decide(diff, POLICY).decision is Decision.REVIEW


@pytest.mark.parametrize("reader", [
    'resource "aws_lb" "web" { name = fastly_service.edge.name }',
    'output "url" { value = fastly_service.edge.name }',
    'resource "datadog_monitor" "m" { name = fastly_service.edge.name }',
])
def test_unchanged_reader(tmp_path, reader):
    assert decide(change(tmp_path, OLD + reader, NEW + reader), POLICY).decision is Decision.REVIEW


@pytest.mark.parametrize("options", [dict(same_values=False), dict(inherit=False)])
def test_other_inputs(tmp_path, options):
    assert decide(change(tmp_path, OLD, NEW, **options), POLICY).decision is Decision.REVIEW


def test_base_only(tmp_path):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                        *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    for i, body in enumerate([OLD, NEW, OLD]):
        (tmp_path / "main.tf").write_text(BASE + body)
        if i == 1:
            (tmp_path / "blastradius.yml").write_text(json.dumps(RULE))
        git("add", "-A")
        git("commit", "-qm", str(i))
        if i:
            out = io.StringIO()
            run(["--repo", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD", "--format", "json"], out)
            result = json.loads(out.getvalue())
            assert result["decision"] == (Decision.REVIEW if i == 1 else Decision.SAFE).value


def test_unowned_gap(tmp_path):
    from blastradius.parser.models import Diagnostic

    diff = change(tmp_path, OLD, NEW)
    for side in (diff.before, diff.after):
        side.diagnostics.append(Diagnostic("UNKNOWN", "No owner", blocks_analysis=True))
    assert decide(diff, POLICY).decision is Decision.REVIEW


def test_server(tmp_path):
    from blastradius.server.analysis import analyze_input
    from blastradius.server.schemas import AnalysisInput, PolicyInput

    payload = AnalysisInput(project_id="x", before_files={"main.tf": BASE + OLD},
                            after_files={"main.tf": BASE + NEW})
    result = analyze_input(payload, tmp_path, 100, {
        "rules": PolicyInput.model_validate(RULE).stored(), "source": "project", "version": 1})
    assert result["decision"] == Decision.SAFE.value
    assert "fastly_service.edge" in result["headline"]
    assert result["headline"] in result["reports"]["markdown"]
    assert "reviewed_elsewhere.services" in str(result["policy_notes"])
    # The worker and the page accept such an answer only with its reason.
    from blastradius.server.results import validate_result
    assert result["reviewed_elsewhere"] == ["fastly"]
    validate_result(result)
    place = result["places_to_look"][0]
    for wrong in (
        {"reviewed_elsewhere": []}, {"reviewed_elsewhere": ["datadog"]}, {"places_to_look": []},
        {"places_to_look": [place, {**place, "provider": ""}]}, {"new_findings": [{"title": "x"}]},
        {"nothing_to_analyze": True}, {"new_public_ingress": [{"outcome": "review"}]},
        {"score": {"before": 100, "after": 90, "delta": -10}, "after": {**result["after"], "score": 90}},
        {"newly_exposed": ["aws_lb.x"]}, {"decision": "REVIEW REQUIRED", "passed": True},
        {"analysis_complete": True}, {"change_analysis_complete": True},
        {"after": {**result["after"], "paths_truncated": True}},
    ):
        with pytest.raises(ValueError, match="inconsistent_result"):
            validate_result({**result, **wrong})
    validate_result({**result, "new_public_ingress": [{"outcome": "note"}]})
    plain = tmp_path / "plain"
    plain.mkdir()
    assert "policy_notes" not in analyze_input(payload, plain, 100)


def test_explanation_names_the_service(tmp_path):
    from blastradius.evidence_text import explain

    diff = change(tmp_path, OLD, NEW)
    for style in ("summary", "technical"):
        text = " ".join(row["sentence"] for row in explain(json_payload(diff, decide(diff, POLICY)), style))
        assert "does not cover the changes of fastly" in text and "applies to this change only" not in text


def test_two_services(tmp_path):
    diff = change(tmp_path, OLD, NEW + 'resource "datadog_webhook" "x" {}')
    result = decide(diff, POLICY)
    assert result.decision is Decision.SAFE
    assert all(part in result.headline for part in ("fastly_service.edge", "datadog_webhook.x"))


def test_block_survives(tmp_path):
    from pathlib import Path

    old, new = (Path(f"examples/{folder}/main.tf").read_text() for folder in ("safe", "vulnerable"))
    diff = change(tmp_path, OLD + old, NEW + new)
    assert decide(diff, POLICY).decision is Decision.BLOCK


def test_already_harmless_monitor(tmp_path):
    diff = change(tmp_path, OLD, NEW + 'resource "datadog_monitor" "x" {}')
    result = decide(diff, POLICY)
    assert result.decision is Decision.SAFE
    assert "datadog" not in result.headline


def test_network_review_survives(tmp_path):
    from blastradius.security.ingress_facts import NewPublicIngress, PublicIngressFact

    diff = change(tmp_path, OLD, NEW)
    fact = PublicIngressFact("aws_security_group.web", "ipv4", "tcp", 22, 22,
                             ("8.8.8.0/23",), 512, True, False, ())
    diff.new_ingress_facts.append(NewPublicIngress(fact, ((0x08080800, 0x080809FF),)))
    assert decide(diff, POLICY).decision is Decision.REVIEW


def test_threshold_survives(tmp_path):
    diff = change(tmp_path, OLD, NEW)
    diff.before.score = diff.after.score = 80
    assert decide(diff, replace(POLICY, minimum_security_score=90)).decision is Decision.BLOCK


@pytest.mark.parametrize("source,ref", [
    ('locals { records = ["old"] }', "local.records"),
    ('variable "records" { default = ["old"] }', "var.records"),
])
def test_service_input(tmp_path, source, ref):
    old = source + f'\nresource "fastly_service" "edge" {{ for_each = toset({ref}) }}'
    diff = change(tmp_path, old, old.replace("old", "new"))
    assert decide(diff).decision is Decision.REVIEW
    assert decide(diff, POLICY).decision is Decision.SAFE


@pytest.mark.parametrize("reader", [
    'resource "aws_lb" "web" { name = local.shared }',
    'module "other" { source = "other/x/aws" name = local.shared }',
    'output "name" { value = local.shared }',
    'resource "fastly_service" "run" { name = local.shared provisioner "local-exec" { command = "run" } }',
])
def test_shared_input(tmp_path, reader):
    old = 'locals { shared = "old" }\nresource "fastly_service" "edge" { name = local.shared }\n' + reader
    assert decide(change(tmp_path, old, old.replace("old", "new")), POLICY).decision is Decision.REVIEW


def test_other_files_and_inherited_note(tmp_path):
    diff = change(tmp_path, OLD, NEW, same_files=False)
    assert decide(diff).decision is Decision.REVIEW
    result = decide(diff, POLICY)
    assert result.decision is Decision.SAFE
    assert any("Already there and not checked" in note and "aws_lb" in note for note in result.policy_notes)
    files = (FileDigests({"unknown.txt": "old"}), FileDigests({"unknown.txt": "new"}))
    reader = 'resource "aws_lb" "web" { name = file(var.path) }'
    diff = change(tmp_path, OLD + reader, NEW + reader, same_files=False, files=files)
    assert diff.files_not_read == ["unknown.txt"]
    assert decide(diff, POLICY).decision is Decision.REVIEW


def test_file_reader(tmp_path):
    reader = 'resource "aws_lb" "web" { name = file("name.txt") }'
    files = (FileDigests({"name.txt": "old"}), FileDigests({"name.txt": "new"}))
    diff = change(tmp_path, OLD + reader, NEW + reader, same_files=False, files=files)
    assert any(place.address == "name.txt" for place in diff.places)
    assert decide(diff, POLICY).decision is Decision.REVIEW
    # Even without file digests, the remaining load balancer cannot inherit its gap.
    diff = change(tmp_path, OLD + reader, NEW + reader, same_files=False)
    assert decide(diff, POLICY).decision is Decision.REVIEW


@pytest.mark.parametrize("extra,expected", [
    ("", Decision.SAFE),
    ('output "name" { value = fastly_tls_subscription.sub.name }', Decision.REVIEW),
    ('resource "aws_lb" "web" { name = local.domain }', Decision.REVIEW),
    ('resource "fastly_service" "run" { name = local.domain command = "run" }', Decision.REVIEW),
])
def test_service_readers(tmp_path, extra, expected):
    readers = ('locals { domain = fastly_service.edge.name }\n'
               'resource "fastly_tls_subscription" "sub" { name = local.domain }\n' + extra)
    diff = change(tmp_path, OLD + readers, NEW + readers)
    assert decide(diff).decision is Decision.REVIEW
    assert decide(diff, POLICY).decision is expected


def test_bounded_headline(tmp_path):
    old = "".join(OLD.replace("edge", f"edge{i}") for i in range(5))
    diff = change(tmp_path, old, old.replace("old", "new"))
    result = decide(diff, POLICY)
    assert result.decision is Decision.SAFE
    assert len(diff.places) == 5
    assert all(p.address in result.headline for p in diff.places[:3])
    assert diff.places[3].address not in result.headline
    assert "and 2 more" in result.headline
